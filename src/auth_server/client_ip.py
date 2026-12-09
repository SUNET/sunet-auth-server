import ipaddress
import logging
from time import monotonic

from starlette.requests import Request

__author__ = "lundberg"

logger = logging.getLogger(__name__)

UNKNOWN_CLIENT = "unknown"
CHAIN_WARNING_INTERVAL = 60.0  # seconds between warnings about an X-Forwarded-For chain that does not fit the hops

_last_chain_warning: float | None = None
_warned_private = False


def _warn_chain_mismatch(hops: int) -> None:
    global _last_chain_warning  # noqa: PLW0603
    now = monotonic()
    if _last_chain_warning is not None and now - _last_chain_warning < CHAIN_WARNING_INTERVAL:
        return
    _last_chain_warning = now
    logger.warning(f"X-Forwarded-For does not match user_code_client_ip_hops={hops}")


def _key(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """IPv4 as is, IPv4 mapped IPv6 as IPv4 and other IPv6 as its /64 network, which is what one subscriber gets"""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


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
    global _warned_private  # noqa: PLW0603
    if _warned_private:
        return
    if address.is_private or address.is_loopback or address.is_link_local:
        _warned_private = True
        logger.warning(
            "client address for user code attempts is a private address, check user_code_client_ip_hops: a wrong "
            "value makes all clients share the address of a proxy"
        )


def client_ip(request: Request, hops: int) -> str:
    """
    Return the key identifying the client of a request, for limiting failed attempts.

    The address is taken from the X-Forwarded-For header counted from the right, as the values added by the trusted
    proxies are the only ones a client can not choose. request.client.host is not used while the header is present:
    the server may be configured to take the left-most, client controlled, value for it.
    """
    peer = request.client.host if request.client is not None else UNKNOWN_CLIENT
    peer_address = _parse(peer)
    peer_key = _key(peer_address) if peer_address is not None else peer  # a peer that is no IP is used as is
    if hops == 0:
        return peer_key
    header = ",".join(request.headers.getlist("x-forwarded-for"))
    if not header.strip():
        if peer_address is not None:
            _warn_if_private(peer_address)
        return peer_key
    values = [value.strip() for value in header.split(",")]
    address = _parse(values[-hops]) if len(values) >= hops else None
    if address is None:
        # never fall back to the left-most value, the client controls it. The right-most value that parses was
        # added by the proxy closest to the app.
        _warn_chain_mismatch(hops)
        address = next((a for a in map(_parse, reversed(values)) if a is not None), None)
        if address is None:
            return UNKNOWN_CLIENT
    _warn_if_private(address)
    return _key(address)
