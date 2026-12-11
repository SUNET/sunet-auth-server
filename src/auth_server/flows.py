from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any, Self

from fastapi import HTTPException
from jwcrypto import jwt
from jwcrypto.common import JWException
from jwcrypto.jwk import JWK
from pymongo.errors import DuplicateKeyError

from auth_server.cert_utils import (
    cert_signed_by_ca,
    cert_within_validity_period,
    get_issuer_cn,
    get_org_id_from_cert,
    get_subject_c,
    get_subject_cn,
    get_subject_o,
    is_cert_revoked,
    load_pem_from_str,
    rfc8705_fingerprint,
)
from auth_server.config import AuthServerConfig
from auth_server.context import ContextRequest
from auth_server.db.transaction_state import (
    CAState,
    ConfigState,
    FlowState,
    InteractionState,
    MDQState,
    MetadataState,
    TestState,
    TLSFEDState,
    TransactionState,
    get_transaction_state_db,
)
from auth_server.errors import GNAPErrorException
from auth_server.mdq import mdq_data_to_keys, xml_mdq_get
from auth_server.models.claims import (
    CAClaims,
    Claims,
    ConfigClaims,
    Confirmation,
    MDQClaims,
    SAMLAssertionClaims,
    TLSFEDClaims,
)
from auth_server.models.gnap import (
    AccessTokenFlags,
    AccessTokenResponse,
    Client,
    Continue,
    ContinueAccessToken,
    ContinueRequest,
    ErrorCode,
    FinishInteractionMethod,
    GrantRequest,
    GrantResponse,
    InteractionRequest,
    InteractionResponse,
    Key,
    Proof,
    ProofMethod,
    StartInteractionMethod,
    SubjectAssertion,
    SubjectAssertionFormat,
    SubjectResponse,
    TokenManagementInfo,
    UserCodeURI,
)
from auth_server.models.jose import KeyType
from auth_server.proof.common import lookup_client_key_from_config
from auth_server.proof.httpsig import check_httpsig_proof, resolved_httpsig_parameters
from auth_server.proof.jws import check_jws_proof, check_jwsd_proof
from auth_server.proof.mtls import check_mtls_proof
from auth_server.time_utils import utc_now
from auth_server.tls_fed_auth import entity_to_keys, get_entity
from auth_server.utils import get_hex_uuid4, get_values

TransactionStateSubtype = TestState | InteractionState | ConfigState | MetadataState | MDQState | TLSFEDState | CAState

__author__ = "lundberg"

logger = logging.getLogger(__name__)

# JWK members copied into the cnf claim of key-bound access tokens
BOUND_JWK_MEMBERS = frozenset({"kty", "crv", "x", "y", "n", "e"})

SUPPORTED_START_METHODS = [
    StartInteractionMethod.REDIRECT,
    StartInteractionMethod.USER_CODE,
    StartInteractionMethod.USER_CODE_URI,
]
SUPPORTED_FINISH_METHODS = [FinishInteractionMethod.REDIRECT, FinishInteractionMethod.PUSH]
SUPPORTED_KEY_PROOFS = [ProofMethod.MTLS, ProofMethod.JWS, ProofMethod.JWSD, ProofMethod.HTTPSIG]

# attempts to save a new interaction with newly generated references after a unique index collision
INTERACTION_SAVE_ATTEMPTS = 3
# fields of the unique indexes that a collision of the generated interaction references can violate
INTERACTION_REFERENCE_KEYS = ("user_code", "interaction_reference")


# Use this to go to next flow
class NextFlowException(HTTPException):
    pass


# Use this to pause the flow and do a user interaction
class InteractionNeededException(HTTPException):
    pass


# Use this to return an error message to the client
class StopTransactionException(HTTPException):
    def __init__(
        self: Self, status_code: int, detail: str | None = None, error_code: ErrorCode = ErrorCode.INVALID_REQUEST
    ) -> None:
        super().__init__(status_code=status_code, detail=detail)
        self.error_code = error_code


class BaseAuthFlow(ABC):
    def __init__(
        self: Self,
        request: ContextRequest,
        config: AuthServerConfig,
        signing_key: JWK,
        state: Mapping[str, Any],
    ) -> None:
        self.config = config
        self.request = request
        self.signing_key = signing_key
        self.state = self.load_state(state=state)
        # True when self.state is a copy of a stored transaction, later writes then update the stored transaction
        # instead of inserting a new one
        self.state_stored = False

    class Meta:
        version: int = 1

    @classmethod
    def get_version(cls: type[BaseAuthFlow]) -> int:
        return cls.Meta.version

    @classmethod
    def get_name(cls: type[BaseAuthFlow]) -> str:
        return f"{cls.__name__}"

    @staticmethod
    async def steps() -> list[str]:
        # This is the order the methods in the flow will be called
        return [
            "lookup_client",
            "lookup_client_key",
            "validate_proof",
            "handle_access_token",
            "handle_subject_request",
            "handle_interaction",
            "handle_subject_response",
            "create_auth_token",
            "finalize_transaction",
        ]

    async def _run_steps(self: Self, steps: list[str]) -> GrantResponse | None:
        for flow_step in steps:
            m = getattr(self, flow_step)
            self.state.flow_step = flow_step
            logger.debug(f"step {flow_step} in {self.get_name()} will be called")
            res = await m()
            if isinstance(res, GrantResponse):
                logger.info(f"step {flow_step} in {self.get_name()} returned GrantResponse")
                return res
            logger.debug(f"step {flow_step} done, next step will be called")
        return None

    async def validate_continuation_proof(
        self: Self, continue_request: ContinueRequest | None, access_token: str | None = None
    ) -> None:
        # please mypy, should be enforced in previous steps
        assert isinstance(self.state.grant_request.client, Client)
        assert isinstance(self.state.grant_request.client.key, Key)
        # check the client authentication for the continuation request against the same key used for the grant request
        try:
            self.state.proof_ok = await self.check_proof(
                gnap_key=self.state.grant_request.client.key, gnap_request=continue_request, access_token=access_token
            )
        except NextFlowException as e:
            # there is no next flow when continuing, a missing proof is a failed client authentication
            raise StopTransactionException(
                status_code=e.status_code, detail=e.detail, error_code=ErrorCode.INVALID_CLIENT
            )
        if not self.state.proof_ok:
            logger.error("could not validate proof of key possession in continue request, aborting")
            raise StopTransactionException(
                status_code=401,
                detail="could not validate proof of key possession",
                error_code=ErrorCode.INVALID_CLIENT,
            )

    async def continue_transaction(self: Self, continue_request: ContinueRequest | None) -> GrantResponse | None:
        # the state was loaded from the stored transaction that is continued
        self.state_stored = True
        await self.validate_continuation_proof(continue_request=continue_request)

        # run the remaining steps in the flow
        if self.state.flow_step is None:
            # no previous run, cant continue
            raise StopTransactionException(status_code=400, detail="no previous transaction found, cant continue")

        steps = await self.steps()
        continue_steps_index = steps.index(self.state.flow_step)
        continue_steps = steps[continue_steps_index + 1 :]  # remaining steps starts at latest completed step + 1
        return await self._run_steps(steps=continue_steps)

    async def transaction(self: Self) -> GrantResponse | None:
        steps = await self.steps()
        return await self._run_steps(steps=steps)

    async def check_proof(
        self: Self, gnap_key: Key, gnap_request: GrantRequest | ContinueRequest | None, access_token: str | None = None
    ) -> bool:
        if access_token is None:
            access_token = self.state.continue_access_token
        # MTLS
        if gnap_key.proof.method is ProofMethod.MTLS:
            if not self.request.context.client_cert:
                raise NextFlowException(status_code=400, detail="no client certificate found")
            return await check_mtls_proof(gnap_key=gnap_key, cert=self.request.context.client_cert)
        # HTTPSIG
        elif gnap_key.proof.method is ProofMethod.HTTPSIG:
            if "signature" not in self.request.headers or "signature-input" not in self.request.headers:
                raise NextFlowException(status_code=400, detail="no http signature headers found")
            return await check_httpsig_proof(request=self.request, gnap_key=gnap_key, access_token=access_token)
        # JWS
        elif gnap_request and gnap_key.proof.method is ProofMethod.JWS:
            return await check_jws_proof(
                request=self.request,
                gnap_key=gnap_key,
                access_token=access_token,
            )
        # JWSD
        elif gnap_request and gnap_key.proof.method is ProofMethod.JWSD:
            if not self.request.context.detached_jws:
                raise NextFlowException(status_code=400, detail="no detached jws header found")
            return await check_jwsd_proof(
                request=self.request,
                gnap_key=gnap_key,
                access_token=access_token,
            )
        else:
            raise NextFlowException(status_code=400, detail="no supported proof method")

    async def create_claims(self: Self) -> Claims:
        if self.state.auth_source is None:
            logger.error("no auth_source set, aborting")
            raise NextFlowException(status_code=400, detail="no auth source set")

        claims = Claims(
            iss=self.config.auth_token_issuer,
            exp=self.config.auth_token_expires_in,
            aud=self.config.auth_token_audience,
            sub=self.state.key_reference,
            auth_source=self.state.auth_source,
            requested_access=self.state.requested_access,
        )
        if self.state.saml_session_info is not None:
            claims = SAMLAssertionClaims(**claims.dict())
            claims.saml_issuer = self.state.saml_session_info.issuer
            claims.saml_assurance = self.state.saml_session_info.attributes.assurance
            claims.saml_entitlement = self.state.saml_session_info.attributes.entitlement
            # return either eppn, unique_id or targeted_id, in that order
            if self.state.saml_session_info.attributes.eppn:
                claims.saml_eppn = self.state.saml_session_info.attributes.eppn
            elif self.state.saml_session_info.attributes.unique_id:
                claims.saml_unique_id = self.state.saml_session_info.attributes.unique_id
            elif self.state.saml_session_info.attributes.targeted_id:
                claims.saml_targeted_id = self.state.saml_session_info.attributes.targeted_id
        return claims

    @classmethod
    @abstractmethod
    def load_state(cls: type[BaseAuthFlow], state: Mapping[str, Any]) -> TransactionState:
        raise NotImplementedError()

    @abstractmethod
    async def lookup_client(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def lookup_client_key(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def validate_proof(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def handle_access_token(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def handle_subject_request(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def handle_interaction(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def handle_subject_response(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def create_auth_token(self: Self) -> GrantResponse | None:
        raise NotImplementedError()

    @abstractmethod
    async def finalize_transaction(self: Self) -> GrantResponse | None:
        raise NotImplementedError()


class CommonFlow(BaseAuthFlow):
    """
    Gather current flow rules and implementation limitations here
    """

    async def lookup_client(self: Self) -> GrantResponse | None:
        if not isinstance(self.state.grant_request.client, Client):
            raise NextFlowException(status_code=400, detail="client by reference not implemented")
        return None

    async def lookup_client_key(self: Self) -> GrantResponse | None:
        # please mypy, enforced in CommonFlow or previous steps
        assert isinstance(self.state.grant_request.client, Client)

        if not isinstance(self.state.grant_request.client.key, Key):
            raise NextFlowException(status_code=400, detail="key by reference not supported")
        return None

    async def validate_proof(self: Self) -> GrantResponse | None:
        # please mypy, should be enforced in previous steps
        assert isinstance(self.state.grant_request.client, Client)
        assert isinstance(self.state.grant_request.client.key, Key)

        self.state.proof_ok = await self.check_proof(
            gnap_key=self.state.grant_request.client.key,
            gnap_request=self.state.grant_request,
        )
        return None

    async def handle_access_token(self: Self) -> GrantResponse | None:
        if isinstance(self.state.grant_request.access_token, list):
            if len(self.state.grant_request.access_token) > 1:
                raise NextFlowException(status_code=400, detail="multiple access token requests not supported")
            self.state.grant_request.access_token = self.state.grant_request.access_token[0]
        flags = self.state.grant_request.access_token.flags or []
        # a bearer token MUST NOT be issued unless requested (RFC 9635 3.2.1), without the flag the token is key-bound
        self.state.access_token_bound = AccessTokenFlags.BEARER not in flags
        if not self.state.access_token_bound and not self.config.allow_bearer_tokens:
            raise GNAPErrorException(
                status_code=400,
                error_code=ErrorCode.INVALID_FLAG,
                description="bearer access tokens are not allowed, omit the bearer flag to get a key-bound token",
            )
        if self.state.access_token_bound:
            # fail before any user interaction, the key is checked again when the token is created as the final key
            # is not always known until the proof has been validated
            client = self.state.grant_request.client
            if isinstance(client, Client) and isinstance(client.key, Key):
                self._check_key_bindable(client.key, early=True)
        # TODO: How do we want to validate the access request?
        if self.state.grant_request.access_token.access:
            self.state.requested_access = self.state.grant_request.access_token.access
        return None

    async def handle_subject_request(self: Self) -> GrantResponse | None:
        if self.state.grant_request.subject is not None:
            self.state.requested_subject = self.state.grant_request.subject
        return None

    async def handle_interaction(self: Self) -> GrantResponse | None:
        if not isinstance(self.state.grant_request.interact, InteractionRequest):
            # state approved for grant response with auth token as no interaction is requested
            self.state.flow_state = FlowState.APPROVED
            return None

        transaction_state_db = await get_transaction_state_db()
        if transaction_state_db is None:
            raise NextFlowException(status_code=400, detail="interaction not supported")

        interaction_response = InteractionResponse(
            expires_in=int(self.config.transaction_state_expires_in.total_seconds())
        )
        supported_start_methods = SUPPORTED_START_METHODS
        supported_finish_methods = SUPPORTED_FINISH_METHODS
        start_methods = [
            method for method in self.state.grant_request.interact.start if method in supported_start_methods
        ]
        finish_method = None

        if not start_methods:
            # no start interaction methods shared by client and AS
            detail = (
                f"no supported start interaction method found. AS supports "
                f"{[method.value for method in supported_start_methods]}"
            )
            raise NextFlowException(status_code=400, detail=detail)

        if self.state.grant_request.interact.finish is not None:
            if self.state.grant_request.interact.finish.method not in supported_finish_methods:
                # no finish interaction methods shared by client and AS
                detail = (
                    f"no supported finish interaction method found. AS supports "
                    f"{[method.value for method in supported_finish_methods]}"
                )
                raise NextFlowException(status_code=400, detail=detail)
            finish_method = self.state.grant_request.interact.finish.method

        # return all mutually supported interaction methods according to draft
        if StartInteractionMethod.REDIRECT in start_methods:
            interaction_response.redirect = str(
                self.request.url_for("redirect", transaction_id=self.state.transaction_id)
            )
        if finish_method is not None:
            # nonce used to verify finish method redirect and push call
            interaction_response.finish = get_hex_uuid4(length=24)
            wait = None  # the client will be notified when the interaction is complete
        else:
            wait = 30  # I guess it takes at least 30 seconds for a user to authenticate
        self.state.continue_access_token = get_hex_uuid4()
        self.state.flow_state = FlowState.PENDING

        # The user code and interaction reference are unique in the database. A collision makes the save fail with
        # DuplicateKeyError, all references are then generated again and the save retried. insert_state sets the
        # lifetime to now + transaction_state_expires_in, the interact expires_in sent to the client.
        for attempt in range(1, INTERACTION_SAVE_ATTEMPTS + 1):
            self._set_interaction_references(
                interaction_response=interaction_response,
                start_methods=start_methods,
                finish_method=finish_method,
                wait=wait,
            )
            try:
                await transaction_state_db.insert_state(self.state, expires_in=self.config.transaction_state_expires_in)
            except DuplicateKeyError as e:
                # not the error message, it holds the duplicate value, i.e. another transaction's live user code
                key_pattern = e.details.get("keyPattern") if e.details else None
                if not key_pattern or not any(key in key_pattern for key in INTERACTION_REFERENCE_KEYS):
                    # not a collision of the generated references, generating them again would not help
                    raise
                logger.warning(
                    f"interaction reference collision for transaction {self.state.transaction_id} "
                    f"(attempt {attempt}/{INTERACTION_SAVE_ATTEMPTS}) on index key {key_pattern}"
                )
                continue
            self.state_stored = True
            logger.debug(f"state {self.state} saved")
            return self.state.grant_response

        logger.error(
            f"could not save transaction {self.state.transaction_id}: interaction references collided "
            f"{INTERACTION_SAVE_ATTEMPTS} times"
        )
        # GNAP has no server error code, request_denied is the generic one ("denied for an unspecified reason")
        raise StopTransactionException(
            status_code=500,
            detail="could not start the interaction, please try again",
            error_code=ErrorCode.REQUEST_DENIED,
        )

    def _set_interaction_references(
        self: Self,
        interaction_response: InteractionResponse,
        start_methods: list[StartInteractionMethod],
        finish_method: FinishInteractionMethod | None,
        wait: int | None,
    ) -> None:
        """Generate new references for the interaction and the parts of the grant response that carry them"""
        if StartInteractionMethod.USER_CODE in start_methods or StartInteractionMethod.USER_CODE_URI in start_methods:
            # typed by the user, so short
            self.state.user_code = get_hex_uuid4(length=8)
            if StartInteractionMethod.USER_CODE in start_methods:
                interaction_response.user_code = self.state.user_code
            if StartInteractionMethod.USER_CODE_URI in start_methods:
                interaction_response.user_code_uri = UserCodeURI(
                    code=self.state.user_code, uri=str(self.request.url_for("user_code_input"))
                )

        # finish method can be one or zero
        if finish_method is not None:
            # use continue url with no continue id as the client will get the interaction reference
            # in the interaction finish
            self.state.interaction_reference = get_hex_uuid4(length=24)
            continue_url = self.request.url_for("continue_transaction")
        else:
            # as the client doesn't support interaction finish we have to use the continue reference in the
            # continue uri, it is part of a url and not typed by a user, so use the full length
            self.state.continue_reference = get_hex_uuid4()
            continue_url = self.request.url_for(
                "continue_transaction", continue_reference=self.state.continue_reference
            )

        assert self.state.continue_access_token is not None  # please mypy
        self.state.grant_response.continue_ = Continue(
            uri=str(continue_url),
            wait=wait,
            access_token=ContinueAccessToken(value=self.state.continue_access_token),
        )
        self.state.grant_response.interact = interaction_response

    async def handle_subject_response(self: Self) -> GrantResponse | None:
        if self.state.requested_subject is None:
            return None
        if self.state.requested_subject.assertion_formats is not None:
            if (
                SubjectAssertionFormat.SAML2 in self.state.requested_subject.assertion_formats
                and self.state.saml_session_info is not None
            ):
                # saml assertion requested
                # TODO: assertion should be a base64url encoded string of the xml assertion
                # A SAML 2.0 assertion [SAML2], encoded as a single base64url string with no padding.
                # b64_assertion = base64url_encode                              # noqa: ERA001
                #   self.state.saml_session_info.raw_assertion).rstrip("=")     # noqa: ERA001
                # subject_assertion = SubjectAssertion(                         # noqa: ERA001
                #    format=SubjectAssertionFormat.SAML2,                       # noqa: ERA001
                #    value=b64_assertion,                                       # noqa: ERA001
                # )                                                             # noqa: ERA001
                subject_assertion = SubjectAssertion(
                    format=SubjectAssertionFormat.SAML2,
                    value=self.state.saml_session_info.json(by_alias=True, exclude_none=True),
                )
                self.state.grant_response.subject = SubjectResponse(
                    assertions=[subject_assertion], updated_at=utc_now()
                )
        return None

    @staticmethod
    def _check_key_bindable(key: Key, early: bool = False) -> None:
        """
        Check that an access token can be bound to the key.

        With early set only what is known from the request is checked, the key of the flows that look the key up
        is not known until the proof has been validated.
        """
        if key.proof.method not in (ProofMethod.MTLS, ProofMethod.HTTPSIG, ProofMethod.JWS, ProofMethod.JWSD):
            raise StopTransactionException(
                status_code=400, detail="the proof method of the client key can not be used for key-bound access tokens"
            )
        if key.jwk is not None and key.jwk.kty is KeyType.OCT:
            raise StopTransactionException(
                status_code=400, detail="symmetric keys can not be used for key-bound access tokens"
            )
        if not early and key.proof.method is not ProofMethod.MTLS and key.jwk is None:
            raise StopTransactionException(status_code=400, detail="no key to bind the access token to")

    def _client_key(self: Self) -> Key:
        client = self.state.grant_request.client
        key = client.key if isinstance(client, Client) else None
        if not isinstance(key, Key):
            raise StopTransactionException(status_code=400, detail="no client key to bind the access token to")
        return key

    def _build_confirmation(self: Self) -> tuple[Confirmation, Proof]:
        """Build the cnf claim (RFC 7800) for the key the client instance proved possession of."""
        key = self._client_key()
        self._check_key_bindable(key)

        if key.proof.method is ProofMethod.MTLS:
            cert_pem = self.request.context.client_cert
            if not cert_pem:
                raise StopTransactionException(status_code=400, detail="no certificate to bind the access token to")
            try:
                thumbprint = rfc8705_fingerprint(load_pem_from_str(cert_pem))
            except ValueError:
                raise StopTransactionException(status_code=400, detail="could not load certificate to bind to")
            return Confirmation(x5t_S256=thumbprint), key.proof

        if key.jwk is not None:
            try:
                public_jwk = JWK(**key.jwk.model_dump(exclude_none=True, by_alias=True)).export_public(as_dict=True)
            except (JWException, ValueError, TypeError):
                logger.exception("could not export public key")
                raise StopTransactionException(status_code=400, detail="could not use key for key-bound access token")
            # Only key material goes into the signed token. Other public members (kid, alg, x5u, x5c, ...) are
            # client controlled and unvalidated, so they must not be echoed into an AS-signed claim.
            return Confirmation(jwk={k: v for k, v in public_jwk.items() if k in BOUND_JWK_MEMBERS}), key.proof

        raise StopTransactionException(status_code=400, detail="no key to bind the access token to")

    async def create_auth_token(self: Self) -> GrantResponse | None:
        if not self.state.proof_ok:
            logger.error("could not validate proof of key possession, running next flow")
            raise NextFlowException(status_code=401, detail="could not validate proof of key possession")

        # Create claims
        claims = await self.create_claims()
        claims.jti = get_hex_uuid4()
        if self.state.access_token_bound:
            # added here as the flows rebuild the claims in create_claims, and as the key is not final until the
            # proof has been validated for the flows with multiple keys in metadata
            claims.cnf, proof = self._build_confirmation()
            claims.gnap_proof = {"method": proof.method.value}
            # alg and content-digest-alg are only validated for httpsig, for other methods they are unchecked
            # client input and must not be put in a signed token. For httpsig the resolved values are used, as
            # the string form of the proof takes the algorithm from the key (jwk.alg) and the digest from a default.
            if proof.method == ProofMethod.HTTPSIG:
                alg, content_digest_alg = resolved_httpsig_parameters(self._client_key())
                claims.gnap_proof["alg"] = alg
                claims.gnap_proof["content-digest-alg"] = content_digest_alg

        # Create access token
        token = jwt.JWT(header={"alg": "ES256", "kid": self.config.signing_key_id}, claims=claims.to_rfc7519())
        token.make_signed_token(key=self.signing_key)
        expires_in = None
        if claims.exp:
            expires_in = int(claims.exp.total_seconds())
        self.state.grant_response.access_token = AccessTokenResponse(
            flags=None if self.state.access_token_bound else [AccessTokenFlags.BEARER],
            access=self.state.requested_access,
            value=token.serialize(),
            expires_in=expires_in,
        )

        # offer token management if we can save the transaction state (RFC 9635 6.)
        transaction_state_db = await get_transaction_state_db()
        if transaction_state_db is not None:
            self.state.token_reference = get_hex_uuid4()
            self.state.token_management_access_token = get_hex_uuid4()
            self.state.grant_response.access_token.manage = TokenManagementInfo(
                uri=str(self.request.url_for("token_management", token_reference=self.state.token_reference)),
                access_token=AccessTokenResponse(value=self.state.token_management_access_token),
            )

        logger.info(f"OK:{self.state.key_reference}:{self.config.auth_token_audience}")
        logger.debug(f"claims issued: {sorted(claims.model_dump(exclude_none=True))}")  # names only, no values
        return None

    async def finalize_transaction(self: Self) -> GrantResponse | None:
        logger.debug(f"finalizing transaction: {self.state.transaction_id}")
        if self.state.flow_state is not FlowState.APPROVED:
            logger.error(f"transaction flow state is {self.state.flow_state}, should be {FlowState.APPROVED}")
            raise NextFlowException(status_code=400, detail="transaction not approved, can not finalize it")

        # the continuation access token of the stored transaction, finalizing it requires that it is unchanged
        continue_access_token = self.state.continue_access_token
        self.state.flow_state = FlowState.FINALIZED
        # no interaction or continuation is allowed in finalized state
        self.state.grant_response.interact = None
        self.state.grant_response.continue_ = None
        logger.debug(f"transaction flow state set to: {self.state.flow_state}")
        transaction_state_db = await get_transaction_state_db()
        if transaction_state_db is not None:
            # Save transaction state for as long as the token is valid
            # TODO: Maybe we should save data about finalized transactions in some other way
            if not self.state_stored:
                # e.g. no interaction was needed, this is the first write of the transaction
                await transaction_state_db.insert_state(state=self.state, expires_in=self.config.auth_token_expires_in)
            elif continue_access_token is None:
                # every stored transaction that can be continued has a continuation access token, the stored state
                # is broken
                logger.error(
                    f"transaction {self.state.transaction_id} can not be finalized, the stored transaction has no "
                    f"continuation access token"
                )
                # GNAP has no server error code, request_denied is the generic one
                raise StopTransactionException(
                    status_code=500,
                    detail="stored transaction is broken, it has no continuation access token",
                    error_code=ErrorCode.REQUEST_DENIED,
                )
            elif not await transaction_state_db.finalize_state(
                state=self.state,
                continue_access_token=continue_access_token,
                expires_in=self.config.auth_token_expires_in,
            ):
                # another request finalized the transaction first, or it was revoked or has expired. The access
                # token created for this request must not be returned.
                logger.error(
                    f"transaction {self.state.transaction_id} could not be finalized, it was changed or removed"
                )
                raise StopTransactionException(
                    status_code=401,
                    detail="grant is finalized or revoked and can not be continued",
                    error_code=ErrorCode.INVALID_CONTINUATION,
                )

        return self.state.grant_response


class TestFlow(CommonFlow):
    @classmethod
    def load_state(cls: type[TestFlow], state: Mapping[str, Any]) -> TestState:
        return TestState.from_dict(state=state)

    async def check_proof(
        self: Self, gnap_key: Key, gnap_request: GrantRequest | ContinueRequest | None, access_token: str | None = None
    ) -> bool:
        if gnap_key.proof.method is ProofMethod.TEST:
            logger.warning("TEST_MODE - access token will be returned with no proof")
            return True
        else:
            # please mypy, enforced in CommonFlow or previous steps
            assert isinstance(self.state.grant_request.client, Client)
            assert isinstance(self.state.grant_request.client.key, Key)
            # try any other supported proof method, used in tests
            return await super().check_proof(
                gnap_key=self.state.grant_request.client.key, gnap_request=gnap_request, access_token=access_token
            )

    async def create_claims(self: Self) -> Claims:
        claims = await super().create_claims()
        claims.source = "test mode"
        return claims


class InteractionFlow(CommonFlow):
    @classmethod
    def load_state(cls: type[InteractionFlow], state: Mapping[str, Any]) -> InteractionState:
        return InteractionState.from_dict(state=state)

    async def handle_interaction(self: Self) -> GrantResponse | None:
        if not isinstance(self.state.grant_request.interact, InteractionRequest):
            # this flow authenticates the resource owner through an interaction, so a grant request without one
            # can never be approved here. CommonFlow would approve it as there is nothing to wait for.
            raise NextFlowException(status_code=400, detail="interaction is required in this flow")
        return await super().handle_interaction()

    async def create_auth_token(self: Self) -> GrantResponse | None:
        if self.state.saml_session_info is None:
            # the interaction is only approved after a completed authentication, so this should not happen
            logger.error("no authenticated resource owner in interaction flow, aborting")
            raise NextFlowException(status_code=401, detail="no authenticated resource owner")
        return await super().create_auth_token()


class ConfigFlow(CommonFlow):
    @classmethod
    def load_state(cls: type[ConfigFlow], state: Mapping[str, Any]) -> ConfigState:
        return ConfigState.from_dict(state=state)

    async def create_claims(self: Self) -> ConfigClaims:
        assert isinstance(self.state, ConfigState)  # please mypy
        base_claims = await super().create_claims()
        # Update the claims with any claims found in config for this key
        claims_dict = base_claims.dict(exclude_none=True)
        claims_dict.update(self.state.config_claims)
        if "source" not in claims_dict:
            claims_dict["source"] = "config"
        return ConfigClaims(**claims_dict)

    async def lookup_client_key(self: Self) -> GrantResponse | None:
        assert isinstance(self.state, ConfigState)  # please mypy
        # please mypy, enforced in CommonFlow or previous steps
        assert isinstance(self.state.grant_request.client, Client)

        if not isinstance(self.state.grant_request.client.key, str):
            raise NextFlowException(status_code=400, detail="key by reference is mandatory")

        logger.info("Looking up key in config")
        logger.debug(f"key reference: {self.state.grant_request.client.key}")
        key_reference = self.state.grant_request.client.key
        self.state.key_reference = key_reference  # Remember the key reference for later use
        client_key = await lookup_client_key_from_config(key_reference=key_reference)
        if client_key is None:
            raise NextFlowException(status_code=400, detail="no client key found")

        logger.debug("key by reference found")  # not the key itself, it may hold a secret
        self.state.grant_request.client.key = client_key
        # Load any claims associated with the key
        if self.state.key_reference in self.config.client_keys:  # please mypy
            self.state.config_claims = self.config.client_keys[self.state.key_reference].claims
        return None


class OnlyMTLSProofFlow(CommonFlow):
    async def check_proof(
        self: Self, gnap_key: Key, gnap_request: GrantRequest | ContinueRequest | None, access_token: str | None = None
    ) -> bool:
        if gnap_key.proof.method is not ProofMethod.MTLS:
            raise NextFlowException(status_code=400, detail="MTLS is the only supported proof method")
        if self.request.context.client_cert is None:
            raise NextFlowException(status_code=401, detail="no client certificate found")

        # please mypy, enforced in CommonFlow or previous steps
        assert isinstance(self.state.grant_request.client, Client)
        assert isinstance(self.state.grant_request.client.key, Key)
        return await check_mtls_proof(
            gnap_key=self.state.grant_request.client.key, cert=self.request.context.client_cert
        )

    async def validate_proof(self: Self) -> GrantResponse | None:
        await super().validate_proof()
        if not self.state.proof_ok:
            raise NextFlowException(status_code=401, detail="no client certificate found")
        return None

    async def handle_interaction(self: Self) -> GrantResponse | None:
        # No interaction for metadata based client authentications
        self.state.flow_state = FlowState.APPROVED  # automatically approved as there can be no interaction
        return None


class MetadataFlow(OnlyMTLSProofFlow):
    # Used to handle multiple keys in metadata when rolling out new a new key
    async def validate_proof(self: Self) -> GrantResponse | None:
        assert isinstance(self.state, MetadataState)  # please mypy
        # please mypy, enforced in CommonFlow or previous steps
        assert isinstance(self.state.grant_request.client, Client)
        for client_key in self.state.keys_from_metadata:
            self.state.grant_request.client.key = client_key
            try:
                await super().validate_proof()
            except NextFlowException:
                pass
            if self.state.proof_ok:
                break
        if not self.state.proof_ok:
            raise NextFlowException(status_code=401, detail="no client certificate found")
        return None


class MDQFlow(MetadataFlow):
    @classmethod
    def load_state(cls: type[MDQFlow], state: Mapping[str, Any]) -> MDQState:
        return MDQState.from_dict(state=state)

    async def lookup_client_key(self: Self) -> GrantResponse | None:
        assert isinstance(self.state, MDQState)  # please mypy
        # please mypy, enforced in CommonFlow or previous steps
        assert isinstance(self.state.grant_request.client, Client)

        if not isinstance(self.state.grant_request.client.key, str):
            raise NextFlowException(status_code=400, detail="key by reference is mandatory")

        key_id = self.state.grant_request.client.key
        logger.debug(f"key reference: {key_id}")

        if self.config.mdq_server is None:
            logger.error("MDQ server not configured but MDQ flow loaded")
            raise StopTransactionException(status_code=500, detail="bad configuration")

        # Look for a key using mdq
        logger.info("Trying to load key from mdq")
        self.state.mdq_data = await xml_mdq_get(entity_id=key_id, mdq_url=self.config.mdq_server)
        client_keys = await mdq_data_to_keys(self.state.mdq_data)

        if not client_keys:
            raise NextFlowException(status_code=400, detail=f"no client key found for {key_id}")

        self.state.keys_from_metadata = client_keys
        return None

    async def create_claims(self: Self) -> MDQClaims:
        assert isinstance(self.state, MDQState)  # please mypy
        if not self.state.mdq_data:
            raise NextFlowException(status_code=400, detail="missing mdq data")

        # Get data from metadata
        # entity id
        entity_descriptor = list(
            get_values("urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor", self.state.mdq_data.metadata)
        )
        try:
            entity_id = entity_descriptor[0]["@entityID"]
        except (IndexError, KeyError):
            raise NextFlowException(status_code=401, detail="malformed metadata")
        # scopes
        scopes = [
            scope["#text"]
            for scope in get_values("urn:mace:shibboleth:metadata:1.0:Scope", self.state.mdq_data.metadata)
        ]
        # source
        registration_info = list(
            get_values("urn:oasis:names:tc:SAML:metadata:rpi:RegistrationInfo", self.state.mdq_data.metadata)
        )
        try:
            source = registration_info[0]["@registrationAuthority"]
        except (IndexError, KeyError):
            source = self.config.mdq_server  # Default source to mdq server if registrationAuthority is not set

        base_claims = await super().create_claims()
        return MDQClaims(**base_claims.model_dump(exclude_none=True), entity_id=entity_id, scopes=scopes, source=source)


class TLSFEDFlow(MetadataFlow):
    @classmethod
    def load_state(cls: type[TLSFEDFlow], state: Mapping[str, Any]) -> TLSFEDState:
        return TLSFEDState.from_dict(state=state)

    async def lookup_client_key(self: Self) -> GrantResponse | None:
        assert isinstance(self.state, TLSFEDState)  # please mypy
        # please mypy, enforced in CommonFlow or previous steps
        assert isinstance(self.state.grant_request.client, Client)

        if not isinstance(self.state.grant_request.client.key, str):
            raise NextFlowException(status_code=400, detail="key by reference is mandatory")

        key_id = self.state.grant_request.client.key
        logger.debug(f"key reference: {key_id}")

        if not self.config.tls_fed_metadata:
            logger.error("TLS fed auth not configured but TLS fed auth flow loaded")
            raise StopTransactionException(status_code=500, detail="bad configuration")

        # Look for a key in the TLS fed metadata
        logger.info("Trying to load key from TLS fed auth")
        self.state.entity = await get_entity(entity_id=key_id)
        client_keys = await entity_to_keys(self.state.entity)

        if not client_keys:
            raise NextFlowException(status_code=400, detail=f"no client key found for {key_id}")

        self.state.keys_from_metadata = client_keys
        return None

    async def create_claims(self: Self) -> TLSFEDClaims:
        assert isinstance(self.state, TLSFEDState)  # please mypy
        if not self.state.entity:
            raise NextFlowException(status_code=400, detail="missing metadata entity")

        # Get scopes from metadata
        scopes = None
        if self.state.entity.extensions and self.state.entity.extensions.saml_scope:
            scopes = self.state.entity.extensions.saml_scope.scope

        base_claims = await super().create_claims()
        return TLSFEDClaims(
            **base_claims.model_dump(exclude_none=True),
            entity_id=self.state.entity.entity_id,
            scopes=scopes,
            organization_id=self.state.entity.organization_id,
            source=self.state.entity.issuer,
        )


class CAFlow(OnlyMTLSProofFlow):
    @classmethod
    def load_state(cls: type[CAFlow], state: Mapping[str, Any]) -> CAState:
        return CAState.from_dict(state=state)

    async def validate_proof(self: Self) -> GrantResponse | None:
        assert isinstance(self.state, CAState)  # please mypy
        await super().validate_proof()
        if not self.state.proof_ok:
            raise NextFlowException(status_code=401, detail="client certificate does not match grant request")

        assert self.request.context.client_cert is not None  # please mypy, checked in check_proof
        client_cert = load_pem_from_str(self.request.context.client_cert)

        ca_name = cert_signed_by_ca(cert=client_cert)
        if ca_name is None:
            # the certificate is not from a CA we know, so this is not a client of this flow
            raise NextFlowException(status_code=401, detail="client certificate not signed by CA")

        if not cert_within_validity_period(cert=client_cert):
            # enforce valid timestamps for certs used in this flow
            raise StopTransactionException(status_code=401, detail="client certificate expired or not yet valid")

        if await is_cert_revoked(cert=client_cert):
            # a revoked certificate must not get another chance in a flow that accepts a self asserted key
            raise StopTransactionException(status_code=401, detail="client certificate revoked")

        # set client CN and issuer CN in state for use in claims
        self.state.client_common_name = get_subject_cn(cert=client_cert)
        self.state.issuer_common_name = get_issuer_cn(ca_name=ca_name)
        # try to get an organization id from the client certificate
        self.state.organization_id = get_org_id_from_cert(cert=client_cert, ca_name=ca_name)
        # add extra claims from client certificate
        self.state.client_organization_name = get_subject_o(cert=client_cert)
        self.state.client_country_code = get_subject_c(cert=client_cert)
        return None

    async def create_claims(self: Self) -> CAClaims:
        assert isinstance(self.state, CAState)  # please mypy

        if self.config.ca_certs_mandatory_org_id and self.state.organization_id is None:
            raise StopTransactionException(status_code=401, detail="missing organization id in client certificate")

        base_claims = await super().create_claims()
        return CAClaims(
            **base_claims.model_dump(exclude_none=True),
            organization_id=self.state.organization_id,
            common_name=self.state.client_common_name,
            organization_name=self.state.client_organization_name,
            country_code=self.state.client_country_code,
            source=self.state.issuer_common_name,
        )
