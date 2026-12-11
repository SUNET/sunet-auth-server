import logging
from base64 import urlsafe_b64encode

from cryptography.hazmat.primitives.hashes import SHA256
from jwcrypto import jwk, jws
from jwcrypto.common import JWException, base64url_decode, base64url_encode
from pydantic import ValidationError

from auth_server.config import load_config
from auth_server.context import ContextRequest
from auth_server.errors import GNAPErrorException
from auth_server.models.gnap import ErrorCode, GNAPJOSEHeader, Key
from auth_server.models.jose import JWK, SupportedJWSType, SupportedJWSTypeLegacy
from auth_server.proof.common import get_target_uri
from auth_server.time_utils import utc_now
from auth_server.utils import hash_with

__author__ = "lundberg"

logger = logging.getLogger(__name__)


async def verify_gnap_jws(
    request: ContextRequest, gnap_key: Key, jws_header: GNAPJOSEHeader, access_token: str | None = None
) -> bool:
    config = load_config()

    # Please mypy
    if not isinstance(gnap_key.jwk, JWK):
        raise RuntimeError("key needs to be of type jose.JWK")

    # The header of the JWS MUST contain the "kid" field of the key bound to this client instance for this request.
    if gnap_key.jwk.kid != jws_header.kid:
        logger.error(f"kid mismatch. grant: {gnap_key.jwk.kid} != header: {jws_header.kid}")
        raise GNAPErrorException(
            status_code=400,
            error_code=ErrorCode.INVALID_CLIENT,
            description="key id is not the same in request as in header",
        )

    # Verify that the request is reasonably fresh
    if utc_now() - jws_header.created > config.proof_jws_max_age:
        logger.error(f"jws is too old: {utc_now() - jws_header.created} > {config.proof_jws_max_age}")
        raise GNAPErrorException(
            status_code=400,
            error_code=ErrorCode.INVALID_CLIENT,
            description=f"jws is too old: >{config.proof_jws_max_age}",
        )
    # a proof dated in the future would stay valid until created + max age
    if jws_header.created - utc_now() > config.proof_jws_clock_skew:
        logger.error(f"jws is created in the future: {jws_header.created - utc_now()} > {config.proof_jws_clock_skew}")
        raise GNAPErrorException(
            status_code=400,
            error_code=ErrorCode.INVALID_CLIENT,
            description=f"jws is created in the future: >{config.proof_jws_clock_skew}",
        )

    # The HTTP Method used to make this request, as an uppercase ASCII string.
    if request.method != jws_header.htm.value:
        logger.error(f"http method mismatch. request: {request.method} != header: {jws_header.htm.value}")
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="http method does not match"
        )

    # The HTTP URI used for this request, including all path and query components.
    target_uri = get_target_uri(request)
    if target_uri != str(jws_header.uri):
        logger.error(f"http uri mismatch. request: {target_uri} != header: {jws_header.uri}")
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="http uri does not match"
        )

    # The hashed access token used for this request
    # The result of Base64url encoding (with no padding) of the SHA-256 digest of the ASCII encoding of the
    # associated access token's value.
    if access_token is not None:
        access_token_hash = hash_with(SHA256(), access_token.encode())
        b64_access_token_hash = urlsafe_b64encode(access_token_hash).decode("utf-8").rstrip("=")
        if b64_access_token_hash != jws_header.ath:
            logger.error(f"ath mismatch. calculated ath: {b64_access_token_hash} != header: {jws_header.ath}")
            raise GNAPErrorException(
                status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="ath does not match"
            )
    return True


async def check_jws_proof(
    request: ContextRequest,
    gnap_key: Key,
    access_token: str | None = None,
) -> bool:
    # Verify jws
    if request.context.jws_obj is None:
        raise GNAPErrorException(status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="No JWS found")

    verify_jws(jws_obj=request.context.jws_obj, gnap_key=gnap_key)

    # Parse jws header
    try:
        jws_header = GNAPJOSEHeader(**request.context.jws_obj.jose_header)
    except ValidationError as e:
        logger.error(f"Invalid JWS header: {e}")
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description=f"Invalid JWS header: {e}"
        )

    if jws_header.typ not in [SupportedJWSType.JWS, SupportedJWSTypeLegacy.JWS]:
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description=f"typ should be {SupportedJWSType.JWS}"
        )

    return await verify_gnap_jws(request=request, gnap_key=gnap_key, jws_header=jws_header, access_token=access_token)


async def check_jwsd_proof(
    request: ContextRequest,
    gnap_key: Key,
    access_token: str | None = None,
) -> bool:
    if request.context.detached_jws is None or request.context.detached_jws_body is None:
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="No detached JWS found"
        )

    # recreate jws
    try:
        header, client_payload_hash, signature = request.context.detached_jws.split(".")
    except ValueError as e:
        logger.error(f"invalid detached jws: {e}")
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="invalid format for detached jws"
        )

    payload = base64url_encode(request.context.detached_jws_body)

    # check hash of payload
    payload_hash = hash_with(SHA256(), request.context.detached_jws_body.encode())
    try:
        decoded_client_hash = base64url_decode(client_payload_hash)
    except ValueError:
        logger.exception("invalid payload hash encoding")
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="invalid format for detached jws"
        )
    if payload_hash != decoded_client_hash:
        logger.error(f"invalid payload hash: {repr(payload_hash)}")
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="invalid payload hash"
        )

    raw_jws = f"{header}.{payload}.{signature}"

    # deserialize jws
    _jws = jws.JWS()
    try:
        _jws.deserialize(raw_jws=raw_jws)
        logger.info("Detached JWS token deserialized")
    except jws.InvalidJWSObject as e:
        logger.error(f"Failed to deserialize detached jws: {e}")
        raise GNAPErrorException(status_code=400, error_code=ErrorCode.INVALID_CLIENT, description=str(e))

    verify_jws(jws_obj=_jws, gnap_key=gnap_key)

    try:
        jws_header = GNAPJOSEHeader(**_jws.jose_header)
    except ValidationError as e:
        logger.error(f"Invalid Detached JWS header: {e}")
        raise GNAPErrorException(status_code=400, error_code=ErrorCode.INVALID_CLIENT, description=str(e))

    if jws_header.typ not in [SupportedJWSType.JWSD, SupportedJWSTypeLegacy.JWSD]:
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description=f"typ should be {SupportedJWSType.JWSD}"
        )

    return await verify_gnap_jws(request=request, gnap_key=gnap_key, jws_header=jws_header, access_token=access_token)


def verify_jws(jws_obj: jws.JWS, client_key: jwk.JWK | None = None, gnap_key: Key | None = None) -> bool:
    if gnap_key is not None and gnap_key.jwk is not None:
        try:
            client_key = jws.JWK(**gnap_key.jwk.dict(exclude_unset=True))
        except (JWException, ValueError) as e:
            # the key passed pydantic validation but is not usable by jwcrypto, e.g. an OKP key without crv
            logger.error(f"registered client key could not be loaded: {e}")
            raise GNAPErrorException(
                status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="client key could not be loaded"
            )
    if client_key is not None:
        try:
            jws_obj.verify(client_key)
            logger.info("JWS token verified")
            return True
        except (JWException, ValueError) as e:  # InvalidJWSSignature, or e.g. an algorithm not usable with the key
            logger.error(f"JWS signature failure: {e}")
            raise GNAPErrorException(
                status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="JWS signature could not be verified"
            )
    else:
        raise GNAPErrorException(
            status_code=400, error_code=ErrorCode.INVALID_CLIENT, description="no client key found"
        )
