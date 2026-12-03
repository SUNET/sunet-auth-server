from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from auth_server.models.gnap import Access
from auth_server.models.jose import RegisteredClaims

__author__ = "lundberg"


class Confirmation(BaseModel):
    """
    Confirmation claim (RFC 7800) binding an access token to the key of the client instance.
    jwk holds a public JWK (httpsig, jws, jwsd), x5t#S256 the RFC 8705 certificate thumbprint (mtls).
    """

    model_config = ConfigDict(populate_by_name=True)

    jwk: dict[str, Any] | None = None
    x5t_S256: str | None = Field(default=None, alias="x5t#S256")


class Claims(RegisteredClaims):
    version: int = 1
    auth_source: str
    source: str | None = None
    origins: list[str] | None = None  # What should we use this for?
    requested_access: list[str | Access] | None = None
    # key binding of the access token, set in create_auth_token for key-bound tokens
    cnf: Confirmation | None = None
    # GNAP proof method (and parameters) the client instance has to use together with the token at the RS
    gnap_proof: dict[str, str] | None = None


class ConfigClaims(Claims):
    model_config = ConfigDict(extra="allow")


class CAClaims(Claims):
    common_name: str
    organization_name: str | None = None
    country_code: str | None = None
    organization_id: str | None = None


class MDQClaims(Claims):
    entity_id: str
    scopes: list[str] | None = None


class TLSFEDClaims(MDQClaims):
    organization_id: str | None = None


class SAMLAssertionClaims(Claims):
    saml_issuer: str | None = None
    saml_assurance: list[str] | None = None
    saml_entitlement: list[str] | None = None
    saml_eppn: str | None = None
    saml_unique_id: str | None = None
    saml_targeted_id: str | None = None
