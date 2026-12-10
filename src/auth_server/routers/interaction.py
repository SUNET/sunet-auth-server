__author__ = "lundberg"

import logging
import re
import secrets
import unicodedata
from collections.abc import Sequence
from hmac import compare_digest
from time import monotonic
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, BackgroundTasks, Cookie, Form, HTTPException
from pydantic import BaseModel, ConfigDict
from pymongo.errors import PyMongoError
from starlette.responses import HTMLResponse, RedirectResponse, Response

from auth_server.client_ip import client_ip
from auth_server.config import load_config
from auth_server.context import ContextRequest, ContextRequestRoute
from auth_server.db.client import MultipleDocumentsReturned
from auth_server.db.transaction_state import FlowState, TransactionState, get_transaction_state_db
from auth_server.db.user_code_attempts import Reservation, get_user_code_attempt_db, retry_after_seconds
from auth_server.models.gnap import Client, FinishInteractionMethod, HashMethod
from auth_server.templating import templates
from auth_server.utils import get_hex_uuid4, get_interaction_hash, push_interaction_finish

logger = logging.getLogger(__name__)

interaction_router = APIRouter(route_class=ContextRequestRoute, prefix="/interaction")

INTERACTION_SESSION_COOKIE_PREFIX = "interaction_session_"
USER_CODE_CSRF_COOKIE = "user_code_csrf"
USER_CODE_CSRF_MAX_AGE = 3600  # seconds
USER_CODE_CSRF_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")  # secrets.token_urlsafe(32)
MAX_CLIENT_NAME_LENGTH = 100
MAX_CLIENT_URI_LENGTH = 2048


def _interaction_session_cookie_name(transaction_id: str) -> str:
    # one cookie per transaction, so that starting a new interaction does not lock the browser out of an older one
    return f"{INTERACTION_SESSION_COOKIE_PREFIX}{transaction_id}"


@interaction_router.get("/redirect/{transaction_id}")
async def redirect(request: ContextRequest, transaction_id: str) -> Response:
    transaction_db = await get_transaction_state_db()
    if transaction_db is None:
        # if there is no database available no requests should get here
        raise HTTPException(status_code=400, detail="interaction not supported")

    transaction_state = await transaction_db.get_state_by_transaction_id(transaction_id)
    if transaction_state is None:
        raise HTTPException(status_code=404, detail="transaction not found")

    assert isinstance(transaction_state, TransactionState)  # please mypy

    if transaction_state.flow_state is not FlowState.PENDING:
        logger.error(f"transaction flow state is {transaction_state.flow_state}, should be {FlowState.PENDING}")
        raise HTTPException(status_code=400, detail="transaction is in the wrong state")

    started_interaction = False
    if transaction_state.interaction_session_id is None:
        # the first browser to show up starts the interaction and gets bound to the transaction
        interaction_session_id = get_hex_uuid4()
        interaction_csrf_token = get_hex_uuid4()
        started_interaction = await transaction_db.start_interaction(
            transaction_id=transaction_state.transaction_id,
            interaction_session_id=interaction_session_id,
            interaction_csrf_token=interaction_csrf_token,
        )
        if started_interaction:
            transaction_state.interaction_session_id = interaction_session_id
            transaction_state.interaction_csrf_token = interaction_csrf_token
            # start_interaction removed the user code, it is single use
            transaction_state.user_code = None
            if transaction_state.grant_response.interact is not None:
                transaction_state.grant_response.interact.user_code = None
                transaction_state.grant_response.interact.user_code_uri = None
        else:
            # another request bound the transaction first, reload what it stored
            transaction_state = await transaction_db.get_state_by_transaction_id(transaction_id)
            if transaction_state is None:
                raise HTTPException(status_code=404, detail="transaction not found")

    if not started_interaction and not _interaction_session_matches(
        request=request, transaction_state=transaction_state
    ):
        logger.error(f"interaction session mismatch for transaction {transaction_state.transaction_id}")
        raise HTTPException(status_code=403, detail="the interaction was started in another browser")

    # we only support saml2 for user authentication for now
    if not transaction_state.saml_session_info:
        redirect_url = request.url_for("authenticate", transaction_id=transaction_state.transaction_id)
        response: Response = RedirectResponse(redirect_url, status_code=303)
    else:
        # the user is authenticated, ask them to approve the request before the transaction is approved
        try:
            client_display = _client_display_summary(
                transaction_state, logo_allowed_domains=load_config().client_logo_allowed_domains
            )
        except Exception:
            # client provided display data must never break the consent page
            logger.exception(f"failed to summarize client display for transaction {transaction_state.transaction_id}")
            client_display = None
        response = templates.TemplateResponse(
            request=request,
            name="consent.jinja2",
            context={
                "request": request,
                "consent_url": request.url_for("consent", transaction_id=transaction_state.transaction_id),
                "csrf_token": transaction_state.interaction_csrf_token,
                "requested_access": transaction_state.requested_access,
                "requested_subject": _requested_subject_summary(transaction_state),
                "client_display": client_display,
            },
        )

    if started_interaction:
        _set_interaction_session_cookie(request=request, response=response, transaction_state=transaction_state)
    return response


def _set_interaction_session_cookie(
    request: ContextRequest, response: Response, transaction_state: TransactionState
) -> None:
    assert transaction_state.interaction_session_id is not None  # please mypy
    config = load_config()
    response.set_cookie(
        key=_interaction_session_cookie_name(transaction_state.transaction_id),
        value=transaction_state.interaction_session_id,
        max_age=int(config.transaction_state_expires_in.total_seconds()),
        path=f"{config.application_root}/interaction",
        httponly=True,
        # lax is enough, and needed: the browser returns from the IdP through a cross site redirect
        samesite="lax",
        secure=request.url.scheme == "https",
    )


def _interaction_session_matches(request: ContextRequest, transaction_state: TransactionState) -> bool:
    """is this the browser that started the interaction?"""
    interaction_session_id = request.cookies.get(_interaction_session_cookie_name(transaction_state.transaction_id))
    if interaction_session_id is None or transaction_state.interaction_session_id is None:
        return False
    # compare_digest raises TypeError for non-ASCII str
    return compare_digest(interaction_session_id.encode(), transaction_state.interaction_session_id.encode())


@interaction_router.post(
    "/consent/{transaction_id}",
    responses={
        400: {
            "description": "Interaction not supported, wrong transaction state, user not authenticated or the "
            "interaction can not be finished"
        },
        403: {"description": "Interaction started in another browser or consent could not be verified"},
        404: {"description": "Transaction not found"},
    },
)
async def consent(
    request: ContextRequest,
    transaction_id: str,
    background_tasks: BackgroundTasks,
    csrf_token: str = Form(...),
    decision: str = Form(...),
) -> Response:
    transaction_db = await get_transaction_state_db()
    if transaction_db is None:
        # if there is no database available no requests should get here
        raise HTTPException(status_code=400, detail="interaction not supported")

    transaction_state = await transaction_db.get_state_by_transaction_id(transaction_id)
    if transaction_state is None:
        raise HTTPException(status_code=404, detail="transaction not found")

    assert isinstance(transaction_state, TransactionState)  # please mypy

    if decision != "approve":
        decided_flow_state = FlowState.DENIED
        finished_template = "interaction_denied.jinja2"
    else:
        decided_flow_state = FlowState.APPROVED
        finished_template = "interaction_finished.jinja2"

    # the same decision again, e.g. a double submitted consent form, is answered as the first one was
    if transaction_state.flow_state not in (FlowState.PENDING, decided_flow_state):
        logger.error(f"transaction flow state is {transaction_state.flow_state}, should be {FlowState.PENDING}")
        raise HTTPException(status_code=400, detail="transaction is in the wrong state")

    if not transaction_state.saml_session_info:
        logger.error("consent given for a transaction with no authenticated user")
        raise HTTPException(status_code=400, detail="user is not authenticated")

    if not _interaction_session_matches(request=request, transaction_state=transaction_state):
        logger.error(f"interaction session mismatch in consent for transaction {transaction_state.transaction_id}")
        raise HTTPException(status_code=403, detail="the interaction was started in another browser")

    if transaction_state.interaction_csrf_token is None or not compare_digest(
        csrf_token.encode(), transaction_state.interaction_csrf_token.encode()
    ):
        logger.error("csrf token mismatch in consent request")
        raise HTTPException(status_code=403, detail="consent could not be verified")

    logger.info(f"user decision for transaction {transaction_state.transaction_id}: {decided_flow_state}")
    transaction_state.flow_state = decided_flow_state

    return await finish_interaction(
        request=request,
        transaction_state=transaction_state,
        background_tasks=background_tasks,
        finished_template=finished_template,
    )


def _requested_subject_summary(transaction_state: TransactionState) -> list[str]:
    """what the client asked to learn about the user, as a list for the consent screen"""
    requested_subject = transaction_state.requested_subject
    summary: list[str] = []
    if requested_subject.sub_id_formats:
        summary.extend(sub_id_format.value for sub_id_format in requested_subject.sub_id_formats)
    if requested_subject.assertion_formats:
        summary.extend(assertion_format.value for assertion_format in requested_subject.assertion_formats)
    return summary


class ClientDisplaySummary(BaseModel):
    """client provided display data, sanitized for the consent screen"""

    model_config = ConfigDict(frozen=True)

    name: str | None = None
    uri: str | None = None
    uri_host: str | None = None
    logo_uri: str | None = None


# IDNA2003, used by the python idna codec, maps these characters differently than the UTS #46 non-transitional
# processing browsers use, so the host we show could differ from the host the browser connects to
_IDNA_DEVIATION_CHARS = {"\u00df", "\u03c2", "\u200c", "\u200d"}

# what a host may look like after IDNA encoding, a DNS name or an IPv6 literal, nameprep maps some unicode characters
# to ASCII punctuation (e.g. fullwidth \uff3c to a backslash) which browsers would treat as part of the uri structure
_ASCII_DNS_HOST_RE = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")
_ASCII_IPV6_HOST_RE = re.compile(r"[0-9a-f:.]*:[0-9a-f:.]*")


def _ascii_host(hostname: str) -> str | None:
    """the lowercase ASCII (punycode) form of hostname, None if it can not be encoded"""
    if any(c in _IDNA_DEVIATION_CHARS for c in hostname.lower()):
        return None
    try:
        host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not (_ASCII_DNS_HOST_RE.fullmatch(host) or _ASCII_IPV6_HOST_RE.fullmatch(host)):
        return None
    return host


def _host_with_port(host: str, port: int | None) -> str:
    if ":" in host:
        # IPv6 literal
        host = f"[{host}]"
    if port is not None:
        return f"{host}:{port}"
    return host


def _safe_https_uri(uri: str | None) -> str | None:
    """
    return uri, with the host in lowercase ASCII (punycode) form, if it is a plain https uri that is safe to use as a
    link or image source, otherwise None
    """
    if not isinstance(uri, str) or len(uri) > MAX_CLIENT_URI_LENGTH:
        return None
    # no ASCII control characters or whitespace, browsers strip some of them which can hide the real scheme
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in uri):
        return None
    # browsers treat a backslash as a slash in https uris, python does not
    if "\\" in uri:
        return None
    try:
        parts = urlsplit(uri)
        if parts.scheme.lower() != "https" or not parts.hostname:
            return None
        if parts.username is not None or parts.password is not None:
            return None
        port = parts.port
    except ValueError:
        return None
    # no percent encoded hosts, browsers decode them while python does not, userinfo is already rejected above
    if "%" in parts.netloc:
        return None
    host = _ascii_host(parts.hostname)
    if not host:
        return None
    return parts._replace(scheme="https", netloc=_host_with_port(host, port)).geturl()


def _uri_host(uri: str) -> str | None:
    """host, and port if set, of a uri returned by _safe_https_uri"""
    parts = urlsplit(uri)
    if parts.hostname is None:
        return None
    return _host_with_port(parts.hostname, parts.port)


def _logo_domain_allowed(host: str, allowed_domains: Sequence[str]) -> bool:
    """
    match an ASCII lowercase host against allowed domains, "*.example.org" matches any subdomain of example.org but
    not example.org itself, "example.org" only matches example.org
    """
    normalized_host = _ascii_host(host)
    if normalized_host is None:
        return False
    host = normalized_host
    for entry in allowed_domains:
        entry = entry.strip()
        wildcard = entry.startswith("*.")
        if wildcard:
            entry = entry[2:]
        if not entry:
            continue
        domain = _ascii_host(entry)
        if domain is None:
            continue
        if wildcard and host.endswith(f".{domain}"):
            return True
        if not wildcard and host == domain:
            return True
    return False


MAX_COMBINING_MARKS = 4
# zero width joiner and non-joiner, used in emoji sequences and some scripts (e.g. persian)
_JOINER_CHARS = {"\u200c", "\u200d"}
# joiners and text/emoji variation selectors
_DANGLING_SEQUENCE_CHARS = _JOINER_CHARS | {"\ufe0e", "\ufe0f"}


def _is_regional_indicator(c: str) -> bool:
    return "\U0001f1e6" <= c <= "\U0001f1ff"


def _is_skin_tone_modifier(c: str) -> bool:
    return "\U0001f3fb" <= c <= "\U0001f3ff"


def _is_combining(c: str) -> bool:
    return unicodedata.category(c) in ("Mn", "Me") or c in _DANGLING_SEQUENCE_CHARS


def _trim_dangling_sequence(text: str) -> str:
    """remove what is left of a character sequence that was cut at the end of text"""
    while True:
        trimmed = text
        while trimmed and (_is_combining(trimmed[-1]) or _is_skin_tone_modifier(trimmed[-1])):
            trimmed = trimmed[:-1]
        # flags are pairs of regional indicators, an odd trailing run means the last one lost its pair
        regional_indicators = 0
        while regional_indicators < len(trimmed) and _is_regional_indicator(trimmed[-1 - regional_indicators]):
            regional_indicators += 1
        if regional_indicators % 2 == 1:
            trimmed = trimmed[:-1]
        if trimmed == text:
            return trimmed
        text = trimmed


def _clean_client_name(name: str | None) -> str | None:
    if not isinstance(name, str):
        return None
    name = unicodedata.normalize("NFC", name)
    # remove control, format (e.g. bidi overrides) except joiners, surrogate, private use and unassigned characters
    # and cap runs of combining marks and joiners (zalgo text)
    chars: list[str] = []
    marks = 0
    for c in name:
        if unicodedata.category(c)[0] == "C" and c not in _JOINER_CHARS:
            continue
        if _is_combining(c):
            marks += 1
            if marks > MAX_COMBINING_MARKS:
                continue
        else:
            marks = 0
        chars.append(c)
    cleaned = "".join(chars).strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_CLIENT_NAME_LENGTH:
        # do not leave half a character sequence at the end
        cleaned = _trim_dangling_sequence(cleaned[:MAX_CLIENT_NAME_LENGTH])
        cleaned = f"{cleaned.rstrip()}…"
    return cleaned


def _client_display_summary(
    transaction_state: TransactionState, logo_allowed_domains: Sequence[str] = ()
) -> ClientDisplaySummary | None:
    """the client display data from the grant request, sanitized for the consent screen"""
    client = transaction_state.grant_request.client
    if not isinstance(client, Client) or client.display is None:
        return None
    display = client.display

    name = _clean_client_name(display.name)

    uri = _safe_https_uri(display.uri)
    if display.uri is not None and uri is None:
        logger.debug(f"dropped unsafe client display uri for transaction {transaction_state.transaction_id}")
    uri_host = _uri_host(uri) if uri is not None else None

    logo_uri = _safe_https_uri(display.logo_uri)
    if display.logo_uri is not None and logo_uri is None:
        logger.debug(f"dropped unsafe client display logo_uri for transaction {transaction_state.transaction_id}")
    if logo_uri is not None:
        logo_host = urlsplit(logo_uri).hostname
        if logo_host is None or not _logo_domain_allowed(logo_host, logo_allowed_domains):
            logger.debug(
                f"dropped client display logo_uri with host {logo_host} not in client_logo_allowed_domains for "
                f"transaction {transaction_state.transaction_id}"
            )
            logo_uri = None

    if name is None and uri is None and logo_uri is None:
        return None
    return ClientDisplaySummary(name=name, uri=uri, uri_host=uri_host, logo_uri=logo_uri)


def _user_code_form(request: ContextRequest, csrf_token: str, set_cookie: bool = False) -> Response:
    response = templates.TemplateResponse(
        request=request, name="user_code.jinja2", context={"request": request, "csrf_token": csrf_token}
    )
    if set_cookie:
        # the form is posted from a page on this site, so a cross site page can neither read nor send this pair
        response.set_cookie(
            key=USER_CODE_CSRF_COOKIE,
            value=csrf_token,
            max_age=USER_CODE_CSRF_MAX_AGE,
            path=f"{load_config().application_root}/interaction",
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https",
        )
    return response


@interaction_router.get("/code")
async def user_code_input(
    request: ContextRequest, csrf_cookie: str | None = Cookie(None, alias=USER_CODE_CSRF_COOKIE)
) -> Response:
    # the cookie is shared by all tabs of a browser, a new token would break the forms already open in other tabs.
    # Setting the cookie again extends its lifetime.
    if csrf_cookie is not None and USER_CODE_CSRF_TOKEN_PATTERN.fullmatch(csrf_cookie):
        csrf_token = csrf_cookie
    else:
        csrf_token = secrets.token_urlsafe(32)
    return _user_code_form(request, csrf_token=csrf_token, set_cookie=True)


ATTEMPT_DB_ERROR_LOG_INTERVAL = 60.0  # seconds between logged errors of the failed attempt store
_last_attempt_db_error_log: float | None = None


def _log_attempt_db_error(e: Exception) -> None:
    global _last_attempt_db_error_log  # noqa: PLW0603
    now = monotonic()
    if _last_attempt_db_error_log is not None and now - _last_attempt_db_error_log < ATTEMPT_DB_ERROR_LOG_INTERVAL:
        return
    _last_attempt_db_error_log = now
    logger.error(f"user code attempt limiting is not working, continuing without it: {e!r}")


async def _reserve_user_code_attempt(ip: str) -> Reservation | None:
    """
    Reserve an attempt before the code is looked up, so parallel guesses can not all pass a check before being counted.
    Raise 429 if too many attempts have been made from ip. Fails open (returns None) if the attempt store is
    unavailable.
    """
    config = load_config()
    try:
        attempt_db = await get_user_code_attempt_db()
        if attempt_db is None:
            return None
        reservation = await attempt_db.reserve(
            ip, max_failures=config.user_code_max_failures_per_ip, window=config.user_code_failure_window
        )
    except (PyMongoError, RuntimeError) as e:  # store trouble: ensure_indexes raises RuntimeError. Bugs surface
        _log_attempt_db_error(e)
        return None
    if reservation.retry_after is not None:
        # blocked attempts are not counted and the code is not looked up
        raise HTTPException(
            status_code=429,
            detail="too many attempts",
            headers={"Retry-After": str(retry_after_seconds(reservation.retry_after))},
        )
    if reservation.attempts == config.user_code_max_failures_per_ip:
        logger.warning(f"blocking user code attempts from {ip}: {reservation.attempts} attempts")
    return reservation


async def _release_user_code_attempt(ip: str, reservation: Reservation | None) -> None:
    """Give back a reserved attempt that was no guess. Fails open if the attempt store is unavailable."""
    if reservation is None:
        return
    try:
        attempt_db = await get_user_code_attempt_db()
        if attempt_db is not None:
            await attempt_db.release(ip, reservation)
    except (PyMongoError, RuntimeError) as e:
        _log_attempt_db_error(e)


@interaction_router.post(
    "/code",
    responses={
        400: {"description": "Interaction not supported"},
        403: {"description": "Invalid csrf token"},
        404: {"description": "Transaction not found"},
        429: {"description": "Too many failed attempts from this client, see the Retry-After header"},
    },
)
async def user_code_finish(
    request: ContextRequest,
    user_code: str | None = Form(...),
    csrf_token: str | None = Form(None),
    csrf_cookie: str | None = Cookie(None, alias=USER_CODE_CSRF_COOKIE),
) -> Response:
    # a cross site page must not be able to spend the budget of a victim, so this is checked before anything is counted
    if not csrf_token or not csrf_cookie or not compare_digest(csrf_token.encode(), csrf_cookie.encode()):
        logger.info("invalid csrf token in user code request")
        raise HTTPException(status_code=403, detail="invalid csrf token")

    transaction_db = await get_transaction_state_db()
    if transaction_db is None:
        # if there is no database available no requests should get here
        raise HTTPException(status_code=400, detail="interaction not supported")

    config = load_config()
    ip = client_ip(request, hops=config.user_code_client_ip_hops) if config.user_code_block_enabled else None

    if user_code is None:
        # TODO: show error in template
        return _user_code_form(request, csrf_token=csrf_token)

    # normalize user code
    # the AS MUST transform the input string remove invalid characters
    # the AS MUST treat user input as case-insensitive
    user_code = "".join(user_code.split()).lower()
    if not user_code.isalnum():
        # TODO: show error in template
        return _user_code_form(request, csrf_token=csrf_token)

    reservation = await _reserve_user_code_attempt(ip) if ip is not None else None

    try:
        transaction_state = await transaction_db.get_state_by_user_code(user_code)
    except MultipleDocumentsReturned:
        # the unique index should make this impossible, do not guess which transaction the user meant
        logger.error("user code matches more than one transaction")
        transaction_state = None
    if transaction_state is not None and (
        transaction_state.flow_state is not FlowState.PENDING or transaction_state.interaction_session_id is not None
    ):
        # the user code is single use and only opens a transaction waiting for its interaction to be started. It is
        # answered as an unknown code, so that the state of the transaction is not revealed.
        # the code matched a real transaction, so this was no guess
        logger.info(f"user code of transaction {transaction_state.transaction_id} is no longer usable")
        if ip is not None:
            await _release_user_code_attempt(ip, reservation)
        raise HTTPException(status_code=404, detail="transaction not found")
    if transaction_state is None:
        raise HTTPException(status_code=404, detail="transaction not found")

    if ip is not None:
        await _release_user_code_attempt(ip, reservation)

    # now that we have found the transaction state use the redirect endpoint to continue the user authentication
    redirect_url = request.url_for("redirect", transaction_id=transaction_state.transaction_id)
    return RedirectResponse(status_code=303, url=redirect_url)


def _add_query_params(url: str, params: dict[str, str]) -> str:
    """Add params to url, keeping any query string and fragment the client registered"""
    parts = urlsplit(url)
    query = urlencode(parse_qsl(parts.query, keep_blank_values=True) + list(params.items()))
    return urlunsplit(parts._replace(query=query))


async def finish_interaction(
    request: ContextRequest,
    transaction_state: TransactionState,
    background_tasks: BackgroundTasks,
    finished_template: str,
) -> RedirectResponse | HTMLResponse:
    config = load_config()
    transaction_db = await get_transaction_state_db()
    if transaction_db is None:
        # if there is no database available no requests should get here
        raise HTTPException(status_code=400, detail="interaction not supported")

    finish = transaction_state.grant_request.interact.finish if transaction_state.grant_request.interact else None
    if finish is not None and not transaction_state.interaction_reference:
        # the reference was removed because it was shared with another transaction (data from older versions)
        logger.error(f"transaction {transaction_state.transaction_id} has no interaction reference, can not finish")
        raise HTTPException(status_code=400, detail="interaction can not be finished")

    # the caller has set the flow state to the user's decision, persist it before notifying the client. Only the
    # decision is written, and only while the transaction is pending (or already has this decision), bound to this
    # browser and not expired, so that a stale copy can not undo concurrent changes or recreate a revoked transaction.
    assert transaction_state.interaction_session_id is not None  # please mypy, checked by the caller
    previous_flow_state = await transaction_db.set_interaction_result(
        transaction_id=transaction_state.transaction_id,
        interaction_session_id=transaction_state.interaction_session_id,
        flow_state=transaction_state.flow_state,
        expires_in=config.transaction_state_expires_in,
    )
    if previous_flow_state is None:
        logger.error(
            f"transaction {transaction_state.transaction_id} is no longer pending, was decided otherwise, has expired "
            f"or was removed"
        )
        raise HTTPException(status_code=400, detail="transaction is in the wrong state")
    # the client was already notified of this decision, e.g. the consent form was submitted twice
    repeated_decision = previous_flow_state is not FlowState.PENDING

    # notify the client if any finish method was agreed upon
    if transaction_state.grant_request.interact and transaction_state.grant_request.interact.finish:
        assert transaction_state.interaction_reference  # please mypy
        assert transaction_state.grant_response.interact  # please mypy
        assert transaction_state.grant_response.interact.finish  # please mypy

        interact_ref = transaction_state.interaction_reference
        interaction_hash = get_interaction_hash(
            client_nonce=transaction_state.grant_request.interact.finish.nonce,
            as_nonce=transaction_state.grant_response.interact.finish,
            interact_ref=interact_ref,
            transaction_url=str(
                request.url_for("transaction"),
            ),
            hash_method=transaction_state.grant_request.interact.finish.hash_method or HashMethod.SHA_256,
        )

        # TODO: The client instance's URI MUST be protected by HTTPS, be hosted on a
        #       server local to the RO's browser ("localhost"), or use an
        #       application-specific URI scheme that is loaded on the end user's
        #       device.

        # redirect method
        if transaction_state.grant_request.interact.finish.method is FinishInteractionMethod.REDIRECT:
            redirect_url = _add_query_params(
                url=transaction_state.grant_request.interact.finish.uri,
                params={"hash": interaction_hash, "interact_ref": interact_ref},
            )
            return RedirectResponse(redirect_url, status_code=303)
        # push method, the client is only notified of a decision once
        elif transaction_state.grant_request.interact.finish.method is FinishInteractionMethod.PUSH:
            if repeated_decision:
                logger.info(f"transaction {transaction_state.transaction_id} decision repeated, client already pushed")
            else:
                background_tasks.add_task(
                    push_interaction_finish,
                    url=transaction_state.grant_request.interact.finish.uri,
                    interaction_hash=interaction_hash,
                    interaction_reference=interact_ref,
                )
    return templates.TemplateResponse(request=request, name=finished_template, context={"request": request})
