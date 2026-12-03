__author__ = "lundberg"

from typing import Self
from unittest import TestCase

from auth_server.models.claims import (
    CAClaims,
    Claims,
    ConfigClaims,
    MDQClaims,
    SAMLAssertionClaims,
    TLSFEDClaims,
)
from auth_server.models.jose import RegisteredClaims

REGISTERED = {"aud", "exp", "iat", "iss", "jti", "nbf", "sub"}
BASE = REGISTERED | {"auth_source", "cnf", "gnap_proof", "origins", "requested_access", "source", "version"}

# Claim names are consumed by resource servers. RegisteredClaims.to_rfc7519 dumps by alias, so an alias on any of
# these fields would rename a claim in issued tokens. Changing a set below is a change of the token contract.
EXPECTED_CLAIMS: dict[type[RegisteredClaims], set[str]] = {
    RegisteredClaims: REGISTERED,
    Claims: BASE,
    ConfigClaims: BASE,
    CAClaims: BASE | {"common_name", "country_code", "organization_id", "organization_name"},
    MDQClaims: BASE | {"entity_id", "scopes"},
    TLSFEDClaims: BASE | {"entity_id", "scopes", "organization_id"},
    SAMLAssertionClaims: BASE
    | {
        "saml_assurance",
        "saml_entitlement",
        "saml_eppn",
        "saml_issuer",
        "saml_targeted_id",
        "saml_unique_id",
    },
}


class TestClaimNames(TestCase):
    def test_claim_names_are_pinned(self: Self) -> None:
        for model, expected in EXPECTED_CLAIMS.items():
            with self.subTest(model=model.__name__):
                assert set(model.model_fields) == expected

    def test_claims_have_no_alias(self: Self) -> None:
        for model in EXPECTED_CLAIMS:
            with self.subTest(model=model.__name__):
                aliased = {name: f.alias for name, f in model.model_fields.items() if f.alias is not None}
                assert aliased == {}
