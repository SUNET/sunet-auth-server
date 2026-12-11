from datetime import datetime
from enum import StrEnum
from typing import Self, cast

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)

from auth_server.models.jose import (
    ECJWK,
    OKPJWK,
    RSAJWK,
    JOSEHeader,
    SupportedAlgorithms,
    SupportedHTTPMethods,
    SupportedJWSType,
    SupportedJWSTypeLegacy,
    SymmetricJWK,
)

__author__ = "lundberg"


# Data models for GNAP
# https://datatracker.ietf.org/doc/html/rfc9635


class GnapBaseModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)


class ProofMethod(StrEnum):
    HTTPSIG = "httpsig"
    MTLS = "mtls"
    JWSD = "jwsd"
    JWS = "jws"
    TEST = "test"


class Proof(GnapBaseModel):
    method: ProofMethod
    # httpsig object form (RFC 9635 7.3.1): alg is an RFC 9421 algorithm name, content-digest-alg an RFC 9530 one
    alg: str | None = None
    content_digest_alg: str | None = Field(default=None, alias="content-digest-alg")

    @model_validator(mode="before")
    @classmethod
    def expand_proof(cls: type["Proof"], v: object) -> object:
        # If additional parameters are not required or used for a specific method,
        # the method MAY be passed as a string instead of an object.
        if isinstance(v, str):
            return {"method": v}
        # alg is REQUIRED when httpsig is given in object form
        if isinstance(v, dict) and v.get("method") == ProofMethod.HTTPSIG and not v.get("alg"):
            raise ValueError("alg is required for the httpsig proof method in object form")
        return v

    @model_serializer(mode="wrap")
    def serialize_proof(self: Self, handler: SerializerFunctionWrapHandler) -> dict[str, object] | str:
        # An httpsig proof without alg is the string form, keep it that way when stored so that it is not mistaken
        # for an object form missing the required alg when it is loaded again.
        if self.method is ProofMethod.HTTPSIG and self.alg is None and self.content_digest_alg is None:
            return self.method.value
        return cast(dict[str, object], handler(self))


class Key(GnapBaseModel):
    proof: Proof
    jwk: OKPJWK | ECJWK | RSAJWK | SymmetricJWK | None = None
    cert: str | None = None
    cert_S256: str | None = Field(default=None, alias="cert#S256")


class Access(GnapBaseModel):
    # The value of the "type" field is under the control of the AS.  This
    # field MUST be compared using an exact byte match of the string value
    # against known types by the AS.  The AS MUST ensure that there is no
    # collision between different authorization data types that it
    # supports.  The AS MUST NOT do any collation or normalization of data
    # types during comparison.  It is RECOMMENDED that designers of
    # general-purpose APIs use a URI for this field to avoid collisions
    # between multiple API types protected by a single AS.
    type: str
    # The types of actions the client instance will take at the RS as an
    # array of strings.  For example, a client instance asking for a
    # combination of "read" and "write" access.
    actions: list[str] | None = None
    # The location of the RS as an array of strings. These strings are
    # typically URIs identifying the location of the RS.
    locations: list[str] | None = None
    # The kinds of data available to the client instance at the RS's API
    # as an array of strings.  For example, a client instance asking for
    # access to raw "image" data and "metadata" at a photograph API.
    datatypes: list[str] | None = None
    # A string identifier indicating a specific resource at the RS. For
    # example, a patient identifier for a medical API or a bank account
    # number for a financial API.
    identifier: str | None = None
    # The types or levels of privilege being requested at the resource.
    # For example, a client instance asking for administrative level
    # access, or access when the resource owner is no longer online.
    privileges: list[str] | None = None
    # Sunet addition for requesting access to a specified scope
    scope: str | None = None


class AccessTokenFlags(StrEnum):
    BEARER = "bearer"
    DURABLE = "durable"


class AccessTokenRequest(GnapBaseModel):
    access: list[str | Access] | None = None
    # TODO: label is REQUIRED if used as part of a multiple access token request
    label: str | None = None
    flags: list[AccessTokenFlags] | None = None


class SubjectIdentifierFormat(StrEnum):
    ACCOUNT = "account"
    ALIASES = "aliases"
    DID = "did"
    EMAIL = "email"
    ISS_SUB = "iss_sub"
    OPAQUE = "opaque"
    PHONE_NUMBER = "phone_number"


class SubjectAssertionFormat(StrEnum):
    ID_TOKEN = "id_token"
    SAML2 = "saml2"


class SubjectRequest(GnapBaseModel):
    sub_id_formats: list[SubjectIdentifierFormat] | None = None
    assertion_formats: list[SubjectAssertionFormat] | None = None
    authentication_context: list[str] | None = None


class Display(GnapBaseModel):
    name: str | None = None
    uri: str | None = None
    logo_uri: str | None = None


class Client(GnapBaseModel):
    key: str | Key
    class_id: str | None = None
    display: Display | None = None


class SubjectIdentifier(GnapBaseModel):
    # sub_ids should contain objects as {"format": "opaque", "id": "J2G8G8O4AZ"} or
    # {"format": "email", "email": "user@example.com"} #  noqa: ERA001
    # see ietf-secevent-subject-identifiers
    format: SubjectIdentifierFormat
    model_config = ConfigDict(extra="allow")


class SubjectAssertion(GnapBaseModel):
    format: SubjectAssertionFormat
    value: str


class User(GnapBaseModel):
    sub_ids: list[SubjectIdentifier] | None = None
    # An object containing assertions as values keyed on the assertion type.
    # Possible keys include "id_token" for an [OIDC] ID Token and "saml2" for a SAML 2 assertion.
    assertions: list[SubjectAssertion] | None = None


class TokenManagementInfo(GnapBaseModel):
    # The token management access token MUST be bound to the client instance's key and MUST NOT be a bearer
    # token (no bearer flag, no key field set)
    uri: str
    access_token: "AccessTokenResponse"


class StartInteractionMethod(StrEnum):
    REDIRECT = "redirect"
    APP = "app"
    USER_CODE = "user_code"  # for use with a stable URI
    USER_CODE_URI = "user_code_uri"  # for use with a dynamic URI


class FinishInteractionMethod(StrEnum):
    REDIRECT = "redirect"
    PUSH = "push"


class HashMethod(StrEnum):
    # Hash names has to match https://www.iana.org/assignments/named-information/named-information.xhtml#hash-alg
    SHA_256 = "sha-256"
    SHA_384 = "sha-384"
    SHA_512 = "sha-512"
    SHA3_224 = "sha3-224"
    SHA3_256 = "sha3-256"
    SHA3_384 = "sha3-384"
    SHA3_512 = "sha3-512"
    BLAKE2S_256 = "blake2s-256"
    BLAKE2B_512 = "blake2b-512"


class FinishInteraction(GnapBaseModel):
    method: FinishInteractionMethod
    uri: str
    nonce: str
    hash_method: HashMethod | None = None


class Hints(GnapBaseModel):
    ui_locales: list[str] | None = None


class InteractionRequest(GnapBaseModel):
    start: list[StartInteractionMethod]
    finish: FinishInteraction | None = None
    hints: Hints | None = None


class GrantRequest(GnapBaseModel):
    access_token: AccessTokenRequest | list[AccessTokenRequest]
    subject: SubjectRequest | None = None
    client: str | Client
    user: str | User | None = None
    interact: InteractionRequest | None = None


class ContinueAccessToken(GnapBaseModel):
    bound: bool = True
    value: str


class Continue(GnapBaseModel):
    uri: str
    wait: int | None = None
    access_token: ContinueAccessToken


class UserCodeURI(GnapBaseModel):
    code: str
    uri: str


class InteractionResponse(GnapBaseModel):
    redirect: str | None = None
    app: str | None = None
    user_code: str | None = None
    user_code_uri: UserCodeURI | None = None
    finish: str | None = None
    expires_in: int | None = None


class AccessTokenResponse(GnapBaseModel):
    value: str
    label: str | None = None
    manage: TokenManagementInfo | None = None
    access: list[str | Access] | None = None
    expires_in: int | None = Field(default=None, description="seconds until expiry")
    key: str | Key | None = None
    flags: list[AccessTokenFlags] | None = None


TokenManagementInfo.model_rebuild()


class SubjectResponse(GnapBaseModel):
    sub_ids: list[SubjectIdentifier] | None = None
    assertions: list[SubjectAssertion] | None = None
    updated_at: datetime | None = Field(default=None, description="ISO8610 date string")


class ErrorCode(StrEnum):
    INVALID_REQUEST = "invalid_request"
    INVALID_CLIENT = "invalid_client"
    INVALID_INTERACTION = "invalid_interaction"
    INVALID_FLAG = "invalid_flag"
    INVALID_ROTATION = "invalid_rotation"
    KEY_ROTATION_NOT_SUPPORTED = "key_rotation_not_supported"
    INVALID_CONTINUATION = "invalid_continuation"
    USER_DENIED = "user_denied"
    REQUEST_DENIED = "request_denied"
    UNKNOWN_USER = "unknown_user"
    UNKNOWN_INTERACTION = "unknown_interaction"
    TOO_FAST = "too_fast"
    TOO_MANY_ATTEMPTS = "too_many_attempts"


class GNAPErrorDetail(GnapBaseModel):
    code: ErrorCode
    description: str | None = None


class ContinueRequest(GnapBaseModel):
    interact_ref: str | None = None


class GrantResponse(GnapBaseModel):
    continue_: Continue | None = Field(default=None, alias="continue")
    access_token: AccessTokenResponse | None = None
    interact: InteractionResponse | None = None
    subject: SubjectResponse | None = None
    instance_id: str | None = None
    user_handle: str | None = None
    error: GNAPErrorDetail | None = None


class GNAPServiceDiscovery(GnapBaseModel):
    grant_request_endpoint: str
    interaction_start_modes_supported: list[StartInteractionMethod] | None = None
    interaction_finish_methods_supported: list[FinishInteractionMethod] | None = None
    key_proofs_supported: list[ProofMethod] | None = None
    sub_id_formats_supported: list[SubjectIdentifierFormat] | None = None
    assertion_formats_supported: list[SubjectAssertionFormat] | None = None
    key_rotation_supported: bool = False


class GNAPJOSEHeader(JOSEHeader):
    kid: str
    alg: SupportedAlgorithms
    typ: SupportedJWSType | SupportedJWSTypeLegacy
    htm: SupportedHTTPMethods
    # The HTTP URI used for this request, including all path and query components.
    uri: str
    # A timestamp of when the signature was created. Without a timezone it can not be compared with the current time.
    created: AwareDatetime
    # When a request is bound to an access token, the access token hash value. The value MUST be the result of
    # Base64url encoding (with no padding) the SHA-256 digest of the ASCII encoding of the associated access
    # token's value.  REQUIRED if the request protects an access token.
    ath: str | None = None
