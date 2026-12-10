import logging
import secrets
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from fastapi import APIRouter, Depends, Header
from jwcrypto.jwk import JWK, JWKSet
from starlette.responses import Response

from auth_server.config import AuthServerConfig, load_config
from auth_server.context import ContextRequest, ContextRequestRoute
from auth_server.db.client import MultipleDocumentsReturned
from auth_server.db.transaction_state import (
    FlowState,
    TransactionState,
    TransactionStateDB,
    get_transaction_state_db,
)
from auth_server.errors import GNAPErrorException
from auth_server.flows import (
    SUPPORTED_FINISH_METHODS,
    SUPPORTED_KEY_PROOFS,
    SUPPORTED_START_METHODS,
    BaseAuthFlow,
    NextFlowException,
    StopTransactionException,
)
from auth_server.models.gnap import (
    ContinueRequest,
    ErrorCode,
    GNAPServiceDiscovery,
    GrantRequest,
    GrantResponse,
    SubjectAssertionFormat,
)
from auth_server.models.jose import ECJWK, JWKS, OKPJWK, RSAJWK, SymmetricJWK
from auth_server.utils import get_hex_uuid4, get_signing_key, load_jwks

__author__ = "lundberg"

logger = logging.getLogger(__name__)

root_router = APIRouter(route_class=ContextRequestRoute, prefix="")


@root_router.get("/.well-known/jwks.json", response_model=JWKS, response_model_exclude_unset=True)
async def get_jwks(jwks: JWKSet = Depends(load_jwks)) -> dict:
    jwks = jwks.export(private_keys=False, as_dict=True)
    return jwks


@root_router.get(
    "/.well-known/jwk.json", response_model=OKPJWK | ECJWK | RSAJWK | SymmetricJWK, response_model_exclude_unset=True
)
async def get_jwk(signing_key: JWK = Depends(get_signing_key)) -> dict:
    return signing_key.export(private_key=False, as_dict=True)


@root_router.get("/.well-known/public.pem", responses={200: {"content": {"application/x-pem-file": {}}}})
async def get_public_pem(signing_key: JWK = Depends(get_signing_key)) -> Response:
    data = signing_key.export_to_pem(private_key=False)
    return Response(content=data, media_type="application/x-pem-file")


@root_router.options("/transaction", response_model=GNAPServiceDiscovery, response_model_exclude_none=True)
async def transaction_discovery(request: ContextRequest) -> GNAPServiceDiscovery:
    return GNAPServiceDiscovery(
        grant_request_endpoint=str(request.url_for("transaction")),
        interaction_start_modes_supported=SUPPORTED_START_METHODS,
        interaction_finish_methods_supported=SUPPORTED_FINISH_METHODS,
        key_proofs_supported=SUPPORTED_KEY_PROOFS,
        assertion_formats_supported=[SubjectAssertionFormat.SAML2],
        key_rotation_supported=False,
    )


@root_router.post("/transaction", response_model=GrantResponse, response_model_exclude_none=True)
async def transaction(
    request: ContextRequest,
    grant_req: GrantRequest,
    response: Response,
    client_cert: str | None = Header(None),
    detached_jws: str | None = Header(None),
    config: AuthServerConfig = Depends(load_config),
    signing_key: JWK = Depends(get_signing_key),
) -> GrantResponse:
    # RFC 9635 requires Cache-Control: no-store on all grant responses
    response.headers["Cache-Control"] = "no-store"

    logger.debug(f"grant_req: {grant_req}")
    logger.debug(f"client_cert: {client_cert}")

    request.context.client_cert = client_cert
    request.context.detached_jws = detached_jws

    # Run configured auth flows
    for auth_flow_name, auth_flow in request.app.auth_flows.items():
        if auth_flow.get_version() != 1:
            logger.warning(f"not loading {auth_flow_name} because it is version {auth_flow.version}")
            continue
        logger.debug(f"calling {auth_flow_name}")

        # init a new transaction state
        state = TransactionState(
            flow_name=auth_flow_name,
            grant_request=grant_req.model_copy(deep=True),  # let every flow have their own copy of the grant request,
        )

        flow = auth_flow(request=request, config=config, signing_key=signing_key, state=state.to_dict())
        try:
            res = await flow.transaction()
        except NextFlowException as e:
            logger.info(f"flow {auth_flow_name} stopped: {e.detail}")
            continue
        except StopTransactionException as e:
            logger.error(f"transaction stopped in flow {auth_flow_name} with exception: {e.detail}")
            raise GNAPErrorException(status_code=e.status_code, error_code=e.error_code, description=e.detail)

        if isinstance(res, GrantResponse):
            logger.info(f"flow {auth_flow_name} returned GrantResponse")
            logger.debug(res.dict(exclude_none=True))
            return res

    raise GNAPErrorException(status_code=401, error_code=ErrorCode.REQUEST_DENIED, description="permission denied")


def _parse_gnap_authorization(authorization: str | None) -> str | None:
    """The token of a "GNAP <token>" Authorization header, the scheme is case-insensitive (RFC 9110 11.1)."""
    if authorization is None:
        return None
    scheme, _, token = authorization.partition(" ")
    token = token.lstrip(" ")  # RFC 9110 11.4 allows more than one space after the scheme
    if scheme.lower() != "gnap" or not token.strip():
        return None
    return token


async def _authorize(
    authorization: str | None,
    lookup: Callable[[TransactionStateDB, str], Awaitable[Mapping[str, Any] | None]],
    token_field: str,
    error_code: ErrorCode,
    missing_token: str,
    not_supported: str,
    not_found: str,
    ambiguous_log: str,
) -> Mapping[str, Any]:
    """Load the transaction that lookup finds and check the presented access token against its token_field."""
    token = _parse_gnap_authorization(authorization)
    if token is None:
        raise GNAPErrorException(status_code=401, error_code=error_code, description=missing_token)

    transaction_db = await get_transaction_state_db()
    if transaction_db is None:
        # if there is no database available no clients should try this endpoint
        raise GNAPErrorException(status_code=400, error_code=ErrorCode.INVALID_REQUEST, description=not_supported)

    # load saved transaction state
    try:
        transaction_doc = await lookup(transaction_db, token)
    except MultipleDocumentsReturned:
        # do not guess which transaction the client meant, e.g. a short continue reference stored by an older version
        logger.error(ambiguous_log)
        transaction_doc = None

    if transaction_doc is None:
        raise GNAPErrorException(status_code=404, error_code=error_code, description=not_found)

    stored_token = transaction_doc.get(token_field)
    # compare bytes, compare_digest raises TypeError for non-ASCII str and headers are decoded as latin-1
    if not isinstance(stored_token, str) or not secrets.compare_digest(token.encode(), stored_token.encode()):
        raise GNAPErrorException(status_code=401, error_code=error_code, description="permission denied")

    return transaction_doc


async def _load_continuation_doc(
    continue_req: ContinueRequest | None,
    continue_reference: str | None,
    authorization: str | None,
) -> Mapping[str, Any]:
    async def lookup(transaction_db: TransactionStateDB, token: str) -> Mapping[str, Any] | None:
        if continue_req is not None and continue_req.interact_ref is not None:
            return await transaction_db.get_document_by_interaction_reference(
                interaction_reference=continue_req.interact_ref
            )
        if continue_reference is not None:
            return await transaction_db.get_document_by_continue_reference(continue_reference=continue_reference)
        return await transaction_db.get_document_by_continue_access_token(continue_access_token=token)

    return await _authorize(
        authorization=authorization,
        lookup=lookup,
        token_field="continue_access_token",
        error_code=ErrorCode.INVALID_CONTINUATION,
        missing_token="missing continuation access token",
        not_supported="continuation not supported",
        not_found="transaction not found",
        ambiguous_log="continuation reference matches more than one transaction",
    )


def _load_flow(
    request: ContextRequest,
    config: AuthServerConfig,
    signing_key: JWK,
    flow_name: str,
    transaction_doc: Mapping[str, Any],
) -> BaseAuthFlow:
    """Initialize the flow that handled the original grant request"""
    auth_flow = request.app.auth_flows.get(flow_name)
    if not auth_flow:
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_REQUEST, description="requested flow not loaded"
        )
    return auth_flow(request=request, config=config, signing_key=signing_key, state=dict(**transaction_doc))


async def _require_transaction_db() -> TransactionStateDB:
    """The database of a transaction that has already been loaded from it"""
    transaction_db = await get_transaction_state_db()
    if transaction_db is None:
        logger.error("transaction database no longer available")
        raise GNAPErrorException(
            status_code=500, error_code=ErrorCode.REQUEST_DENIED, description="could not complete the request"
        )
    return transaction_db


async def _validate_proof(
    flow: BaseAuthFlow, continue_request: ContinueRequest, access_token: str | None = None
) -> None:
    """Continuation and token management requests must be signed with the key of the grant request (RFC 9635 7.2)"""
    try:
        await flow.validate_continuation_proof(continue_request=continue_request, access_token=access_token)
    except (NextFlowException, StopTransactionException) as e:
        error_code = getattr(e, "error_code", ErrorCode.INVALID_CLIENT)
        raise GNAPErrorException(status_code=e.status_code, error_code=error_code, description=e.detail)


# TODO: implement PATCH (modify transaction) for continue
@root_router.post("/continue/{continue_reference}", response_model=GrantResponse, response_model_exclude_none=True)
@root_router.post("/continue", response_model=GrantResponse, response_model_exclude_none=True)
async def continue_transaction(
    request: ContextRequest,
    response: Response,
    continue_req: ContinueRequest | None = None,
    continue_reference: str | None = None,
    client_cert: str | None = Header(None),
    detached_jws: str | None = Header(None),
    authorization: str | None = Header(None),  # TODO: should not really be optional?
    config: AuthServerConfig = Depends(load_config),
    signing_key: JWK = Depends(get_signing_key),
) -> GrantResponse:
    # RFC 9635 requires Cache-Control: no-store on all grant responses
    response.headers["Cache-Control"] = "no-store"

    logger.debug(f"client_cert: {client_cert}")

    request.context.client_cert = client_cert
    request.context.detached_jws = detached_jws

    transaction_doc = await _load_continuation_doc(
        continue_req=continue_req, continue_reference=continue_reference, authorization=authorization
    )

    if continue_req is None:
        continue_req = ContinueRequest()

    transaction_state = TransactionState(**transaction_doc)
    # never log the header or the whole state, they hold live tokens
    logger.debug(f"transaction state loaded: {transaction_state.transaction_id}")

    flow = _load_flow(
        request=request,
        config=config,
        signing_key=signing_key,
        flow_name=transaction_state.flow_name,
        transaction_doc=transaction_doc,
    )
    auth_flow_name = transaction_state.flow_name

    if transaction_state.flow_state is FlowState.FINALIZED:
        logger.debug(f"transaction state: {transaction_state.flow_state}. Grant is finalized, can not continue.")
        raise GNAPErrorException(
            status_code=401,
            error_code=ErrorCode.INVALID_CONTINUATION,
            description="grant is finalized and can not be continued",
        )

    if transaction_state.flow_state is FlowState.DENIED:
        logger.debug(f"transaction state: {transaction_state.flow_state}. The user denied the request.")
        raise GNAPErrorException(
            status_code=403,
            error_code=ErrorCode.USER_DENIED,
            description="the user denied the request",
        )

    if transaction_state.flow_state != FlowState.APPROVED:
        logger.debug(f"transaction state: {transaction_state.flow_state}. Can not continue yet.")
        await _validate_proof(flow=flow, continue_request=continue_req)
        # rotate the continuation access token (RFC 9635 5.)
        current_continue_access_token = transaction_state.continue_access_token
        assert current_continue_access_token is not None  # please mypy, matched in _load_continuation_doc
        transaction_db = await _require_transaction_db()
        # only the token is written, and only if it is still the stored one (does not change the lifetime)
        rotated_doc = await transaction_db.rotate_continue_access_token(
            transaction_id=transaction_state.transaction_id,
            current=current_continue_access_token,
            new=get_hex_uuid4(),
        )
        if rotated_doc is None:
            # the user may have denied the request after this request loaded the transaction: the token is not rotated
            # then, so the client can still remove the transaction with it. An expired transaction is not found.
            try:
                current_doc = await transaction_db.get_document_by_continue_access_token(
                    continue_access_token=current_continue_access_token
                )
            except MultipleDocumentsReturned:
                current_doc = None
            if current_doc is not None and current_doc.get("flow_state") == FlowState.DENIED.value:
                raise GNAPErrorException(
                    status_code=403,
                    error_code=ErrorCode.USER_DENIED,
                    description="the user denied the request",
                )
            # another continuation request rotated the token first, or the transaction was revoked or has expired
            logger.error(
                f"continuation access token of transaction {transaction_state.transaction_id} already used, or the "
                f"transaction was removed or has expired"
            )
            raise GNAPErrorException(
                status_code=401,
                error_code=ErrorCode.INVALID_CONTINUATION,
                description="continuation access token already used",
            )
        # respond with the stored transaction, not the copy loaded before the rotation: another request may have
        # changed it in the meantime, e.g. started the interaction and so removed the single use user code
        return flow.load_state(state=rotated_doc).grant_response

    logger.debug(f"transaction state: {transaction_state.flow_state}. Continuing flow")
    # continue the transaction
    try:
        res = await flow.continue_transaction(continue_request=continue_req)
    except (NextFlowException, StopTransactionException) as e:  # there is no next flow when continuing
        logger.error(f"transaction stopped in flow {auth_flow_name} with exception: {e.detail}")
        raise GNAPErrorException(
            status_code=e.status_code,
            error_code=getattr(e, "error_code", ErrorCode.INVALID_REQUEST),
            description=e.detail,
        )

    if isinstance(res, GrantResponse):
        logger.info(f"flow {auth_flow_name} returned GrantResponse")
        logger.debug(res.dict(exclude_none=True))
        return res

    raise GNAPErrorException(status_code=401, error_code=ErrorCode.REQUEST_DENIED, description="permission denied")


@root_router.delete("/continue/{continue_reference}", status_code=204)
@root_router.delete("/continue", status_code=204)
async def delete_transaction(
    request: ContextRequest,
    continue_reference: str | None = None,
    client_cert: str | None = Header(None),
    detached_jws: str | None = Header(None),
    authorization: str | None = Header(None),
    config: AuthServerConfig = Depends(load_config),
    signing_key: JWK = Depends(get_signing_key),
) -> Response:
    request.context.client_cert = client_cert
    request.context.detached_jws = detached_jws

    transaction_doc = await _load_continuation_doc(
        continue_req=None, continue_reference=continue_reference, authorization=authorization
    )
    transaction_state = TransactionState(**transaction_doc)

    flow = _load_flow(
        request=request,
        config=config,
        signing_key=signing_key,
        flow_name=transaction_state.flow_name,
        transaction_doc=transaction_doc,
    )
    await _validate_proof(flow=flow, continue_request=ContinueRequest())

    transaction_db = await _require_transaction_db()
    await transaction_db.remove_state(transaction_id=transaction_state.transaction_id)
    logger.info(f"transaction {transaction_state.transaction_id} revoked by client")
    return Response(status_code=204)


@root_router.delete("/token/{token_reference}", status_code=204, name="token_management")
async def revoke_token(
    request: ContextRequest,
    token_reference: str,
    client_cert: str | None = Header(None),
    detached_jws: str | None = Header(None),
    authorization: str | None = Header(None),
    config: AuthServerConfig = Depends(load_config),
    signing_key: JWK = Depends(get_signing_key),
) -> Response:
    request.context.client_cert = client_cert
    request.context.detached_jws = detached_jws

    async def lookup(transaction_db: TransactionStateDB, token: str) -> Mapping[str, Any] | None:
        return await transaction_db.get_document_by_token_reference(token_reference=token_reference)

    transaction_doc = await _authorize(
        authorization=authorization,
        lookup=lookup,
        token_field="token_management_access_token",
        error_code=ErrorCode.INVALID_REQUEST,
        missing_token="missing token management access token",
        not_supported="token management not supported",
        not_found="token not found",
        ambiguous_log="token reference matches more than one transaction",
    )
    transaction_state = TransactionState(**transaction_doc)

    flow = _load_flow(
        request=request,
        config=config,
        signing_key=signing_key,
        flow_name=transaction_state.flow_name,
        transaction_doc=transaction_doc,
    )
    # the proof covers the management access token, not the continuation access token
    await _validate_proof(
        flow=flow, continue_request=ContinueRequest(), access_token=transaction_state.token_management_access_token
    )

    # NOTE: the JWT stays technically valid until exp as resource servers validate it offline;
    # revocation removes the AS-side state (and with it token management/continuation)
    transaction_db = await _require_transaction_db()
    await transaction_db.remove_state(transaction_id=transaction_state.transaction_id)
    logger.info(f"access token for transaction {transaction_state.transaction_id} revoked by client")
    return Response(status_code=204)


@root_router.post("/token/{token_reference}", name="token_rotation")
async def rotate_token(token_reference: str) -> Response:
    # access token rotation is not supported (RFC 9635 6.1)
    raise GNAPErrorException(
        status_code=400, error_code=ErrorCode.INVALID_ROTATION, description="access token rotation is not supported"
    )
