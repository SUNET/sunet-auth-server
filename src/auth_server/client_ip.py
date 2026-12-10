import ipaddress
import logging
from time import monotonic

from starlette.requests import Request

__author__ = "lundberg"

logger = logging.getLogger(__name__)

UNKNOWN_CLIENT = "unknown"
MAX_NAME_LENGTH = 64
CHAIN_LOG_INTERVAL = 60.0  # seconds between errors about an X-Forwarded-For header that does not fit the hops

PRIVATE_WARNING_INTERVAL = 3600.0  # seconds between warnings about a private client address

_last_chain_log: float | None = None
_last_private_warning: float | None = None


def _log_chain_mismatch(hops: int) -> None:
    global _last_chain_log  # noqa: PLW0603
    now = monotonic()
    if _last_chain_log is not None and now - _last_chain_log < CHAIN_LOG_INTERVAL:
        return
    _last_chain_log = now
    logger.error(
        f"X-Forwarded-For does not have exactly user_code_client_ip_hops={hops} valid values, the proxy must "
        "overwrite X-Forwarded-For. Such requests share one limit"
    )


def _key(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """IPv4 as is, IPv4 mapped IPv6 as IPv4 and other IPv6 as its /64 network, which is what one subscriber gets"""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


def _safe_name(name: str) -> str:
    """
    A peer that is no IP address (a unix socket, a test client, or a forged value when uvicorn takes the peer from a
    client controlled header) is only used as key if it is short and plain: the key is stored as a document id and
    logged, so a long or control character value must not reach either.
    """
    if len(name) <= MAX_NAME_LENGTH and name.isascii() and all(c.isalnum() or c in "._-" for c in name):
        return name
    return UNKNOWN_CLIENT


def _parse(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an address, with an optional port: a.b.c.d:port, [v6] or [v6]:port"""
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None
        rest = value[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return None
        value = value[1:end]
    elif value.count(":") == 1:
        value, _, port = value.partition(":")
        if not port.isdigit():
            return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _warn_if_private(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    global _last_private_warning  # noqa: PLW0603
    if address.is_private or address.is_loopback or address.is_link_local:
        now = monotonic()
        if _last_private_warning is not None and now - _last_private_warning < PRIVATE_WARNING_INTERVAL:
            return
        _last_private_warning = now
        logger.warning(
            "client address for user code attempts is a private address, check user_code_client_ip_hops: a wrong "
            "value makes all clients share the address of a proxy"
        )


def client_ip(request: Request, hops: int) -> str:
    """
    Return the key identifying the client of a request, for limiting failed attempts.

    Overwrite model: the proxy in front of the app must REPLACE X-Forwarded-For with the address it saw, so the header
    has exactly `hops` values and the client is the first one (values[-hops]). In the append model the number of values
    is client controlled: a client can pad the header and pick its own key, which disables the limit. Therefore a
    header with another number of values, or a client value that does not parse, is never used: all such requests share
    the key UNKNOWN_CLIENT and an error is logged. request.client.host is not used while the header is present: the
    server may be configured to take the left-most, client controlled, value for it.
    """
    peer = request.client.host if request.client is not None else UNKNOWN_CLIENT
    peer_address = _parse(peer)
    peer_key = _key(peer_address) if peer_address is not None else _safe_name(peer)
    if hops == 0:
        return peer_key
    header = ",".join(request.headers.getlist("x-forwarded-for"))
    if not header.strip():
        if peer_address is not None:
            _warn_if_private(peer_address)
        return peer_key
    values = [value.strip() for value in header.split(",")]
    address = _parse(values[-hops]) if len(values) == hops else None
    if address is None:
        _log_chain_mismatch(hops)
        return UNKNOWN_CLIENT
    _warn_if_private(address)
    return _key(address)
