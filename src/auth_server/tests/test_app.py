import asyncio
import base64
import json
import re
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from os import environ
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Self
from unittest import IsolatedAsyncioTestCase, TestCase, mock
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qs, urlparse

import httpx
import yaml
from cryptography import x509
from cryptography.hazmat.primitives.hashes import SHA256
from jwcrypto import jwk, jws, jwt
from jwcrypto.common import base64url_encode
from pydantic import ValidationError
from pymongo.errors import AutoReconnect, DuplicateKeyError
from starlette.testclient import TestClient
from starlette.types import Message

from auth_server.api import init_auth_server_api
from auth_server.cert_utils import (
    cert_within_validity_period,
    rfc8705_fingerprint,
    serialize_certificate,
    wrong_rfc8705_fingerprint,
)
from auth_server.config import AuthServerConfig, ClientKey, load_config
from auth_server.db.client import MultipleDocumentsReturned
from auth_server.db.transaction_state import (
    AuthSource,
    FlowState,
    TestState,
    TransactionState,
    TransactionStateDB,
    get_transaction_state_db,
)
from auth_server.errors import GNAPErrorException
from auth_server.flows import StopTransactionException, TestFlow
from auth_server.middleware import JOSEPreparer
from auth_server.models.claims import Claims, Confirmation
from auth_server.models.gnap import (
    AccessTokenFlags,
    AccessTokenRequest,
    AccessTokenResponse,
    Client,
    ContinueRequest,
    Display,
    FinishInteraction,
    FinishInteractionMethod,
    GrantRequest,
    HashMethod,
    InteractionRequest,
    Key,
    Proof,
    ProofMethod,
    StartInteractionMethod,
)
from auth_server.models.jose import (
    ECJWK,
    OKPJWK,
    SupportedAlgorithms,
    SupportedHTTPMethods,
    SupportedJWSType,
    SupportedJWSTypeLegacy,
    SymmetricJWK,
)
from auth_server.models.status import Status
from auth_server.proof.jws import check_jwsd_proof
from auth_server.routers import interaction
from auth_server.routers.interaction import (
    MAX_CLIENT_NAME_LENGTH,
    MAX_CLIENT_URI_LENGTH,
    MAX_COMBINING_MARKS,
    _client_display_summary,
    _logo_domain_allowed,
    _safe_https_uri,
)
from auth_server.routers.root import _parse_gnap_authorization
from auth_server.saml2 import AuthnInfo, NameID, SAMLAttributes, SessionInfo, clear_saml2_sp
from auth_server.testing import MongoTemporaryInstance
from auth_server.tests.utils import create_cert, create_tls_fed_metadata, tls_fed_metadata_to_jws
from auth_server.time_utils import utc_now
from auth_server.tls_fed_auth import clear_tls_fed_metadata_cache
from auth_server.utils import (
    SUPPORTED_HASH_ALGS,
    get_hash_by_name,
    get_hex_uuid4,
    get_interaction_hash,
    get_signing_key,
    hash_with,
    load_jwks,
)

__author__ = "lundberg"


class MockResponse:
    def __init__(
        self: Self, content: bytes = b"", status_code: int = 200, url: str = "", history: tuple[Any, ...] = ()
    ) -> None:
        self._content = content
        self.url = url
        self.history = history
        self._status_code = status_code
        self.accessed_status = 0

    @property
    def content(self: Self) -> bytes:
        return self._content

    @property
    def status(self: Self) -> int:
        self.accessed_status += 1
        return self._status_code

    async def text(self: Self) -> str:
        return self._content.decode("utf-8")


def _key_material(key: jwk.JWK) -> dict[str, Any]:
    """The only JWK members that may end up in the cnf claim"""
    return {k: v for k, v in key.export_public(as_dict=True).items() if k in {"kty", "crv", "x", "y", "n", "e"}}


class TestAuthServer(TestCase):
    def setUp(self: Self) -> None:
        self.datadir = Path(__file__).with_name("data")
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.config: dict[str, Any] = {
            "testing": "true",
            "log_level": "DEBUG",
            "keystore_path": f"{self.datadir}/testing_jwks.json",
            "signing_key_id": "test-kid",
            "mdq_server": "http://localhost/mdq",
            "auth_token_issuer": "http://testserver",
            "auth_token_audience": "some_audience",
            "auth_flows": json.dumps(["TestFlow"]),
            "mongo_uri": self.mongo_db.uri,
            "logging_config": json.dumps(
                {
                    "loggers": {
                        "saml2": {"level": "WARNING"},
                        "xmlsec": {"level": "INFO"},
                        "urllib3": {"level": "INFO"},
                        "pymongo.serverSelection": {"level": "INFO"},
                        "pymongo.command": {"level": "INFO"},
                        "pymongo.connection": {"level": "INFO"},
                    }
                }
            ),
        }
        environ.update(self.config)
        self.app = init_auth_server_api()
        self.client = TestClient(self.app)
        self.transaction_states = self.mongo_db.conn["auth_server"]["transaction_states"]
        self.user_code_attempts = self.mongo_db.conn["auth_server"]["user_code_attempts"]
        self.user_code_attempts.drop()

        with open(f"{self.datadir}/test.cert", "rb") as f:
            self.client_cert = x509.load_pem_x509_certificate(data=f.read())
        self.client_cert_str = serialize_certificate(cert=self.client_cert)
        with open(f"{self.datadir}/test_mdq.xml", "rb") as f:
            self.mdq_response = f.read()
        self.client_jwk = jwk.JWK.generate(kid="default", kty="EC", crv="P-256")

    def _update_app_config(self: Self, config: dict | None = None) -> None:
        if config is not None:
            environ.clear()
            environ.update(config)
        self._clear_lru_cache()
        self.app = init_auth_server_api()
        self.client = TestClient(self.app)

    @staticmethod
    def _clear_lru_cache() -> None:
        # Clear lru_cache to allow config update
        load_config.cache_clear()
        load_jwks.cache_clear()
        get_signing_key.cache_clear()
        clear_tls_fed_metadata_cache()
        clear_saml2_sp()

    def tearDown(self: Self) -> None:
        self.app = None  # type: ignore
        self.client = None  # type: ignore
        self._clear_lru_cache()
        # clear transaction state db
        self.transaction_states.drop()
        self.user_code_attempts.drop()
        # Clear environment variables
        environ.clear()

    def _get_access_token_claims(self: Self, access_token: dict, client: TestClient | None) -> dict[str, Any]:
        if client is None:
            client = self.client
        response = client.get("/.well-known/jwk.json")
        assert response.status_code == 200
        token = jwt.JWT(key=jwk.JWK(**response.json()), jwt=access_token["value"])
        assert json.loads(token.header)["kid"] == response.json()["kid"]
        return json.loads(token.claims)

    def _get_transaction_state_by_id(self: Self, transaction_id: str) -> TransactionState:
        doc = self.transaction_states.find_one({"transaction_id": transaction_id})
        assert doc is not None  # please mypy
        assert isinstance(doc, Mapping) is True  # please mypy
        return TransactionState(**doc)

    def _save_transaction_state(self: Self, transaction_state: TransactionState) -> None:
        self.transaction_states.replace_one(
            {"transaction_id": transaction_state.transaction_id}, transaction_state.dict(exclude_none=True)
        )

    def _fake_saml_authentication(self: Self, transaction_id: str) -> None:
        transaction_state = self._get_transaction_state_by_id(transaction_id)
        # seems like mypy no longer understands allow_population_by_field_name
        attributes = SAMLAttributes(
            eppn="test@example.com",
            unique_id="test@example.com",
            targeted_id="idp!sp!unique",
            assurance=[
                "http://www.swamid.se/policy/assurance/al1",
                "http://www.swamid.se/policy/assurance/al2",
                "https://refeds.org/assurance",
                "https://refeds.org/assurance/ID/unique",
                "https://refeds.org/assurance/ID/eppn-unique-no-reassign",
                "https://refeds.org/assurance/IAP/low",
                "https://refeds.org/assurance/IAP/medium",
            ],
            entitlement=["some-entitlement"],
        )
        name_id = NameID(
            format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            sp_name_qualifier="http://test.localhost/saml2-metadata",
            id="some_id",
            name_qualifier="some_name_qualifer",
            sp_provided_id="some_other_id",
        )
        authn_info = [
            AuthnInfo(authn_class="https://refeds.org/profile/mfa", authn_authority=[], authn_instant=utc_now())
        ]
        transaction_state.saml_session_info = SessionInfo(
            issuer="https://idp.example.com",
            attributes=attributes,
            name_id=name_id,
            authn_info=authn_info,
        )
        self._save_transaction_state(transaction_state)

    @staticmethod
    def _get_csrf_token(consent_page: str) -> str:
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', consent_page)
        assert match is not None, "no csrf token found in the consent page"
        return match.group(1)

    def _do_consent(
        self: Self, transaction_id: str, decision: str = "approve", follow_redirects: bool = False
    ) -> httpx.Response:
        """load the consent screen and answer it the way a user would"""
        response = self.client.get(f"/interaction/redirect/{transaction_id}")
        assert response.status_code == 200
        return self.client.post(
            f"/interaction/consent/{transaction_id}",
            data={"csrf_token": self._get_csrf_token(response.text), "decision": decision},
            follow_redirects=follow_redirects,
        )

    def test_get_status_healty(self: Self) -> None:
        response = self.client.get("/status/healthy")
        assert response.status_code == 200
        assert "status" in response.json()
        assert response.json()["status"] == Status.OK.value

    def test_read_jwks(self: Self) -> None:
        response = self.client.get("/.well-known/jwks.json")
        assert response.status_code == 200
        assert "keys" in response.json()
        keys = response.json()["keys"]
        assert len(keys) == 1
        assert ECJWK(**keys[0]).dict(exclude_none=True) == keys[0]

    def test_read_jwk(self: Self) -> None:
        response = self.client.get("/.well-known/jwk.json")
        assert response.status_code == 200
        jwk = ECJWK(**response.json())
        assert jwk.dict(exclude_none=True) == response.json()
        assert jwk.kty == "EC"
        assert jwk.kid == "test-kid"
        assert jwk.crv == "P-256"
        assert jwk.x == "RQ4UriZV8y1g97KSZEDzrEAHeN0K0yvfiNjyNjBsqo8"
        assert jwk.y == "eRmcA40T-NIFxostV1E7-GDsavCZ3PVAmzDou-uIpvo"

    def test_read_pem(self: Self) -> None:
        response = self.client.get("/.well-known/public.pem")
        assert response.status_code == 200

    def test_transaction_test_mode(self: Self) -> None:
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        response = self.client.post("/transaction", json=req.dict(exclude_none=True))
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST
        assert claims["aud"] == "some_audience"

    def _post_jws_grant(
        self: Self, req: GrantRequest, signing_key: jwk.JWK | None = None, alg: str = "ES256"
    ) -> httpx.Response:
        signing_key = signing_key or self.client_jwk
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": alg,
            "kid": signing_key.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        _jws = jws.JWS(payload=req.json(exclude_unset=True))
        _jws.add_signature(key=signing_key, protected=json.dumps(jws_header))
        return self.client.post(
            "/transaction", content=_jws.serialize(compact=True), headers={"Content-Type": "application/jose"}
        )

    def _assert_bound_token(self: Self, access_token: dict[str, Any]) -> dict[str, Any]:
        # a key-bound token has no bearer flag and no key, the binding is in the token itself
        assert "flags" not in access_token
        assert "key" not in access_token
        assert "durable" not in json.dumps(access_token)
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["jti"]
        return claims

    def test_transaction_without_bearer_flag_test_proof_denied(self: Self) -> None:
        # the test proof has no key material to bind a token to
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=[AccessTokenRequest()],
        )
        response = self.client.post("/transaction", json=req.dict(exclude_none=True))
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_request"

    def test_transaction_bearer_has_no_cnf(self: Self) -> None:
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        response = self.client.post("/transaction", json=req.dict(exclude_none=True))
        assert response.status_code == 200
        access_token = response.json()["access_token"]
        assert access_token["flags"] == ["bearer"]
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert "cnf" not in claims
        assert "gnap_proof" not in claims

    def test_transaction_bearer_not_allowed(self: Self) -> None:
        self.config["allow_bearer_tokens"] = "false"
        self._update_app_config(config=self.config)
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        response = self.client.post("/transaction", json=req.dict(exclude_none=True))
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_flag"

    def test_transaction_jws_bound_token_cnf_only_key_material(self: Self) -> None:
        # client controlled public members must not be echoed into the signed token
        public = self.client_jwk.export_public(as_dict=True)
        public.update({"alg": "ES256", "x5u": "http://169.254.169.254/", "x5c": "A" * 100})
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=ECJWK(**public))),
            access_token=[AccessTokenRequest()],
        )
        response = self._post_jws_grant(req)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert set(claims["cnf"]["jwk"]) == {"kty", "crv", "x", "y"}

    def test_transaction_jws_bound_token_gnap_proof_ignores_alg(self: Self) -> None:
        # alg and content-digest-alg are only meaningful (and validated) for httpsig
        req = GrantRequest(
            client=Client(
                key=Key(
                    proof=Proof(method=ProofMethod.JWS, alg="HS256", content_digest_alg="md5"),
                    jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)),
                )
            ),
            access_token=[AccessTokenRequest()],
        )
        response = self._post_jws_grant(req)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["gnap_proof"] == {"method": "jws"}

    def test_transaction_jws_bound_token(self: Self) -> None:
        # the client sends its private key, only the public part may end up in the token
        private_jwk = ECJWK(**self.client_jwk.export(as_dict=True))
        assert private_jwk.d is not None
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=private_jwk)),
            access_token=[AccessTokenRequest()],
        )
        response = self._post_jws_grant(req)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["cnf"] == {"jwk": _key_material(self.client_jwk)}
        assert "d" not in claims["cnf"]["jwk"]
        assert claims["gnap_proof"] == {"method": "jws"}
        assert claims["auth_source"] == AuthSource.TEST

    def test_transaction_jwsd_bound_token(self: Self) -> None:
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest()],
        )
        jws_header = {
            "typ": SupportedJWSType.JWSD,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        payload = req.model_dump_json(exclude_unset=True)
        payload_hash = base64url_encode(hash_with(SHA256(), payload.encode()))
        _jws = jws.JWS(payload=payload)
        _jws.add_signature(key=self.client_jwk, protected=json.dumps(jws_header))
        header, _, signature = _jws.serialize(compact=True).split(".")
        client_header = {"Content-Type": "application/json", "Detached-JWS": f"{header}.{payload_hash}.{signature}"}
        response = self.client.post("/transaction", content=payload, headers=client_header)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["cnf"] == {"jwk": _key_material(self.client_jwk)}
        assert claims["gnap_proof"] == {"method": "jwsd"}

    def test_transaction_mtls_bound_token(self: Self) -> None:
        # a client supplied cert#S256 is never copied, the thumbprint is calculated from the certificate
        for key in [
            Key(proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str),
            Key(proof=Proof(method=ProofMethod.MTLS), cert_S256=wrong_rfc8705_fingerprint(self.client_cert)),
        ]:
            req = GrantRequest(client=Client(key=key), access_token=[AccessTokenRequest()])
            response = self.client.post(
                "/transaction", json=req.dict(exclude_none=True), headers={"Client-Cert": self.client_cert_str}
            )
            assert response.status_code == 200, response.text
            claims = self._assert_bound_token(response.json()["access_token"])
            assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(self.client_cert)}
            assert claims["gnap_proof"] == {"method": "mtls"}

    def test_config_flow_bound_token(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow", "ConfigFlow"])
        client_key = ClientKey(
            proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str, claims={"test_claim": "test_claim_value"}
        )
        self.config["client_keys"] = json.dumps({"test_key_ref": client_key.dict(exclude_unset=True)})
        self._update_app_config(config=self.config)

        req = GrantRequest(client=Client(key="test_key_ref"), access_token=[AccessTokenRequest()])
        response = self.client.post(
            "/transaction", json=req.dict(exclude_none=True), headers={"Client-Cert": self.client_cert_str}
        )
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        # the claims are rebuilt by the flow, the binding must survive that
        assert claims["auth_source"] == AuthSource.CONFIG
        assert claims["test_claim"] == "test_claim_value"
        assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(self.client_cert)}
        assert claims["gnap_proof"] == {"method": "mtls"}

    def test_symmetric_key_not_bound(self: Self) -> None:
        # the jws proof does not accept symmetric keys, but the binding must refuse them on its own as well
        oct_key = jwk.JWK.generate(kty="oct", size=256, kid="oct-key")
        key = Key(proof=Proof(method=ProofMethod.JWS), jwk=SymmetricJWK(**oct_key.export(as_dict=True)))
        state = TestState(
            grant_request=GrantRequest(client=Client(key=key), access_token=[AccessTokenRequest()]),
            flow_name="TestFlow",
        )
        flow = TestFlow(
            request=mock.MagicMock(), config=load_config(), signing_key=self.client_jwk, state=state.to_dict()
        )
        with self.assertRaises(StopTransactionException) as cm:
            flow._build_confirmation()
        assert cm.exception.status_code == 400

    def _flow_for_key(self: Self, key: Key) -> TestFlow:
        state = TestState(
            grant_request=GrantRequest(client=Client(key=key), access_token=[AccessTokenRequest()]),
            flow_name="TestFlow",
        )
        return TestFlow(
            request=mock.MagicMock(), config=load_config(), signing_key=self.client_jwk, state=state.to_dict()
        )

    def test_symmetric_key_bound_token_rejected_early(self: Self) -> None:
        # rejected when the access token request is handled, before any proof is checked or user interaction
        oct_key = jwk.JWK.generate(kty="oct", size=256, kid="oct-key")
        flow = self._flow_for_key(
            Key(proof=Proof(method=ProofMethod.JWS), jwk=SymmetricJWK(**oct_key.export(as_dict=True)))
        )
        coroutine = flow.handle_access_token()
        with self.assertRaises(StopTransactionException) as cm:
            asyncio.run(coroutine)
        assert cm.exception.status_code == 400
        assert cm.exception.detail == "symmetric keys can not be used for key-bound access tokens"

    def _mtls_flow(self: Self, client_cert: str | None) -> TestFlow:
        key = Key(proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str)
        state = TestState(
            grant_request=GrantRequest(client=Client(key=key), access_token=[AccessTokenRequest()]),
            flow_name="TestFlow",
        )
        request = mock.MagicMock()
        request.context.client_cert = client_cert
        return TestFlow(request=request, config=load_config(), signing_key=self.client_jwk, state=state.to_dict())

    def test_mtls_no_certificate_to_bind(self: Self) -> None:
        flow = self._mtls_flow(client_cert=None)
        with self.assertRaises(StopTransactionException) as cm:
            flow._build_confirmation()
        assert cm.exception.status_code == 400
        assert cm.exception.detail == "no certificate to bind the access token to"

    def test_mtls_unloadable_certificate_to_bind(self: Self) -> None:
        flow = self._mtls_flow(client_cert="not a certificate")
        with self.assertRaises(StopTransactionException) as cm:
            flow._build_confirmation()
        assert cm.exception.status_code == 400
        assert cm.exception.detail == "could not load certificate to bind to"

    def test_mtls_build_confirmation(self: Self) -> None:
        confirmation, proof = self._mtls_flow(client_cert=self.client_cert_str)._build_confirmation()
        assert confirmation.x5t_S256 == rfc8705_fingerprint(self.client_cert)
        assert proof.method is ProofMethod.MTLS

    def test_unbindable_key_rejected_early(self: Self) -> None:
        # a request that can never be bound is rejected when the access token is handled, not after interaction
        flow = self._flow_for_key(Key(proof=Proof(method=ProofMethod.TEST)))
        coroutine = flow.handle_access_token()
        with self.assertRaises(StopTransactionException) as cm:
            asyncio.run(coroutine)
        assert cm.exception.status_code == 400
        assert cm.exception.detail == "the proof method of the client key can not be used for key-bound access tokens"

    def test_interaction_flow_bound_token(self: Self) -> None:
        continue_response, jws_header, client_header = self._jws_interaction_grant(bearer=False)
        transaction_id = self.transaction_states.find_one(
            {"continue_access_token": continue_response["access_token"]["value"]}
        )[  # type: ignore[index]
            "transaction_id"
        ]
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200

        jws_header = {**jws_header, "uri": continue_response["uri"], "created": int(utc_now().timestamp())}
        access_token_hash = hash_with(SHA256(), continue_response["access_token"]["value"].encode())
        jws_header["ath"] = base64.urlsafe_b64encode(access_token_hash).decode("ascii").rstrip("=")
        _jws = jws.JWS(payload="{}")
        _jws.add_signature(key=self.client_jwk, protected=json.dumps(jws_header))
        headers = {**client_header, "Authorization": f"GNAP {continue_response['access_token']['value']}"}
        response = self.client.post(continue_response["uri"], content=_jws.serialize(compact=True), headers=headers)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["auth_source"] == AuthSource.INTERACTION
        assert claims["saml_eppn"] == "test@example.com"
        assert claims["cnf"] == {"jwk": _key_material(self.client_jwk)}
        assert claims["gnap_proof"] == {"method": "jws"}
        assert self._get_transaction_state_by_id(transaction_id).access_token_bound is True

    def _bound_jws_token_management(self: Self) -> dict[str, Any]:
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWS), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest()],
        )
        response = self._post_jws_grant(req)
        assert response.status_code == 200, response.text
        return response.json()["access_token"]["manage"]

    def _jws_delete_token(
        self: Self, manage: dict[str, Any], key: jwk.JWK, header: dict[str, Any] | None = None
    ) -> httpx.Response:
        mgmt_token = manage["access_token"]["value"]
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.DELETE.value,
            "uri": manage["uri"],
            "created": int(utc_now().timestamp()),
            "ath": base64.urlsafe_b64encode(hash_with(SHA256(), mgmt_token.encode())).decode("ascii").rstrip("="),
        }
        _jws = jws.JWS(payload=b"")
        _jws.add_signature(key=key, protected=json.dumps(jws_header))
        return self.client.request(
            "DELETE",
            manage["uri"],
            content=_jws.serialize(compact=True),
            headers={"Content-Type": "application/jose", "Authorization": f"GNAP {mgmt_token}"},
        )

    def test_bound_token_revoke_jws(self: Self) -> None:
        manage = self._bound_jws_token_management()
        # signed by another key
        other_key = jwk.JWK.generate(kid=self.client_jwk.key_id, kty="EC", crv="P-256")
        response = self._jws_delete_token(manage, key=other_key)
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_client"
        response = self._jws_delete_token(manage, key=self.client_jwk)
        assert response.status_code == 204, response.text

    def test_malformed_detached_jws_hash_is_invalid_client(self: Self) -> None:
        request = MagicMock()
        request.context.detached_jws = "a.b.c"  # a one character segment is not valid base64
        request.context.detached_jws_body = "{}"
        with self.assertRaises(GNAPErrorException) as ctx:
            asyncio.run(check_jwsd_proof(request=request, gnap_key=MagicMock()))
        assert ctx.exception.status_code == 400

    def test_authorization_scheme_may_be_followed_by_several_spaces(self: Self) -> None:
        assert _parse_gnap_authorization("GNAP   abc") == "abc"
        assert _parse_gnap_authorization("GNAP    ") is None

    def test_bound_token_revoke_jwsd(self: Self) -> None:
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest()],
        )
        jws_header = {
            "typ": SupportedJWSType.JWSD,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        payload = req.model_dump_json(exclude_unset=True)
        _jws = jws.JWS(payload=payload)
        _jws.add_signature(key=self.client_jwk, protected=json.dumps(jws_header))
        header, _, signature = _jws.serialize(compact=True).split(".")
        payload_hash = base64url_encode(hash_with(SHA256(), payload.encode()))
        response = self.client.post(
            "/transaction",
            content=payload,
            headers={"Content-Type": "application/json", "Detached-JWS": f"{header}.{payload_hash}.{signature}"},
        )
        assert response.status_code == 200, response.text
        manage = response.json()["access_token"]["manage"]
        mgmt_token = manage["access_token"]["value"]

        def delete(key: jwk.JWK, scheme: str = "GNAP") -> httpx.Response:
            delete_header = {
                **jws_header,
                "htm": SupportedHTTPMethods.DELETE.value,
                "uri": manage["uri"],
                "created": int(utc_now().timestamp()),
                "ath": base64.urlsafe_b64encode(hash_with(SHA256(), mgmt_token.encode())).decode("ascii").rstrip("="),
            }
            # no body, the payload of a detached JWS is empty
            delete_jws = jws.JWS(payload=b"")
            delete_jws.add_signature(key=key, protected=json.dumps(delete_header))
            h, _, s = delete_jws.serialize(compact=True).split(".")
            empty_hash = base64url_encode(hash_with(SHA256(), b""))
            return self.client.request(
                "DELETE",
                manage["uri"],
                headers={"Detached-JWS": f"{h}.{empty_hash}.{s}", "Authorization": f"{scheme} {mgmt_token}"},
            )

        response = delete(jwk.JWK.generate(kid=self.client_jwk.key_id, kty="EC", crv="P-256"))
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_client"
        # the authorization scheme is case-insensitive
        response = delete(self.client_jwk, scheme="gnap")
        assert response.status_code == 204, response.text

    def test_claims_confirmation_serialization(self: Self) -> None:
        claims = Claims(
            auth_source="test",
            cnf=Confirmation(x5t_S256="abc"),
            gnap_proof={"method": "httpsig", "content-digest-alg": "sha-256"},
        )
        d = claims.to_rfc7519()
        assert d["cnf"] == {"x5t#S256": "abc"}
        assert d["gnap_proof"] == {"method": "httpsig", "content-digest-alg": "sha-256"}

    def test_grant_response_cache_control(self: Self) -> None:
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        response = self.client.post("/transaction", json=req.dict(exclude_none=True))
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"

    def test_config_from_yaml(self: Self) -> None:
        # Set absolute path to testing_jwks.json
        config_file_path = f"{self.datadir}/test_config.yaml"
        with open(config_file_path) as f:
            config = yaml.safe_load(f)
        with NamedTemporaryFile(mode="w") as tf:
            config["auth_server"]["keystore_path"] = f"{self.datadir}/testing_jwks.json"
            yaml.dump(config, tf)

            environ["config_file"] = f"{tf.name}"
            environ["config_ns"] = "auth_server"
            self._update_app_config()

        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        response = self.client.post("/transaction", json=req.dict(exclude_none=True))
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST
        assert claims["aud"] == "another_audience"
        assert claims["iss"] == "authserver.local"

    def test_transaction_mtls(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self._update_app_config(config=self.config)

        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None
        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST

    def test_transaction_mtls_new_and_old_fingerprint(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self._update_app_config(config=self.config)

        old_fingerprint = wrong_rfc8705_fingerprint(self.client_cert)
        new_fingerprint = rfc8705_fingerprint(self.client_cert)

        for fingerprint in [old_fingerprint, new_fingerprint]:
            req = GrantRequest(
                client=Client(key=Key(proof=Proof(method=ProofMethod.MTLS), cert_S256=fingerprint)),
                access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            )
            client_header = {"Client-Cert": self.client_cert_str}
            response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
            assert response.status_code == 200
            assert "access_token" in response.json()

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_transaction_mtls_mdq_with_key_reference(self: Self, mock_mdq: AsyncMock) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow", "MDQFlow"])
        self._update_app_config(config=self.config)

        mock_mdq.return_value = MockResponse(content=self.mdq_response)

        req = GrantRequest(
            client=Client(key="test.localhost"),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None
        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.MDQ

    def test_transaction_jws(self: Self) -> None:
        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        _jws = jws.JWS(payload=req.json(exclude_unset=True))
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        data = _jws.serialize(compact=True)

        client_header = {"Content-Type": "application/jose"}
        response = self.client.post("/transaction", content=data, headers=client_header)

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None
        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST

    def test_transaction_jws_eddsa(self: Self) -> None:
        ed_jwk = jwk.JWK.generate(kid="ed25519", kty="OKP", crv="Ed25519")
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWS), jwk=OKPJWK(**ed_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": SupportedAlgorithms.EDDSA.value,
            "kid": ed_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        _jws = jws.JWS(payload=req.json(exclude_unset=True))
        _jws.add_signature(key=ed_jwk, protected=json.dumps(jws_header))
        data = _jws.serialize(compact=True)

        response = self.client.post("/transaction", content=data, headers={"Content-Type": "application/jose"})

        assert response.status_code == 200
        assert response.json()["access_token"]["value"] is not None

    def test_transaction_jwsd_eddsa(self: Self) -> None:
        ed_jwk = jwk.JWK.generate(kid="ed25519", kty="OKP", crv="Ed25519")
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=OKPJWK(**ed_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        jws_header = {
            "typ": SupportedJWSType.JWSD,
            "alg": SupportedAlgorithms.EDDSA.value,
            "kid": ed_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        payload = req.model_dump_json(exclude_unset=True)
        payload_hash = base64url_encode(hash_with(SHA256(), payload.encode()))
        _jws = jws.JWS(payload=payload)
        _jws.add_signature(key=ed_jwk, protected=json.dumps(jws_header))
        header, _, signature = _jws.serialize(compact=True).split(".")
        client_header = {"Content-Type": "application/json", "Detached-JWS": f"{header}.{payload_hash}.{signature}"}

        response = self.client.post("/transaction", content=payload, headers=client_header)

        assert response.status_code == 200
        assert response.json()["access_token"]["value"] is not None

    def _post_forged_jws(self: Self, registered_jwk: jwk.JWK, jwk_model: ECJWK | OKPJWK, alg: str) -> httpx.Response:
        """post a JWS whose header alg does not fit the registered key; the signature can't be valid"""
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=jwk_model)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": alg,
            "kid": registered_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        # jwcrypto refuses to sign with a mismatching alg/key pair, so build the compact serialization by hand
        header = base64url_encode(json.dumps(jws_header).encode())
        payload = base64url_encode(req.model_dump_json(exclude_unset=True).encode())
        signature = base64url_encode(bytes(64))
        return self.client.post(
            "/transaction",
            content=f"{header}.{payload}.{signature}",
            headers={"Content-Type": "application/jose"},
        )

    def test_transaction_jws_eddsa_header_with_ec_key_rejected(self: Self) -> None:
        response = self._post_forged_jws(
            registered_jwk=self.client_jwk,
            jwk_model=ECJWK(**self.client_jwk.export_public(as_dict=True)),
            alg=SupportedAlgorithms.EDDSA.value,
        )
        assert response.status_code == 400

    def test_transaction_jws_es256_header_with_okp_key_rejected(self: Self) -> None:
        ed_jwk = jwk.JWK.generate(kid="ed25519", kty="OKP", crv="Ed25519")
        response = self._post_forged_jws(
            registered_jwk=ed_jwk,
            jwk_model=OKPJWK(**ed_jwk.export_public(as_dict=True)),
            alg=SupportedAlgorithms.ES256.value,
        )
        assert response.status_code == 400

    def test_transaction_jws_unloadable_key_rejected(self: Self) -> None:
        # pydantic accepts an OKP key without crv, jwcrypto does not
        ed_jwk = jwk.JWK.generate(kid="ed25519", kty="OKP", crv="Ed25519")
        public = ed_jwk.export_public(as_dict=True)
        del public["crv"]
        response = self._post_forged_jws(
            registered_jwk=ed_jwk, jwk_model=OKPJWK(**public), alg=SupportedAlgorithms.EDDSA.value
        )
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_client"

    def test_transaction_jws_ed25519_alg(self: Self) -> None:
        """fully-specified Ed25519 alg (RFC 9864), as an alternative to the deprecated EdDSA"""
        ed_jwk = jwk.JWK.generate(kid="ed25519", kty="OKP", crv="Ed25519")
        for method, typ in ((ProofMethod.JWS, SupportedJWSType.JWS), (ProofMethod.JWSD, SupportedJWSType.JWSD)):
            with self.subTest(method=method):
                req = GrantRequest(
                    client=Client(
                        key=Key(proof=Proof(method=method), jwk=OKPJWK(**ed_jwk.export_public(as_dict=True)))
                    ),
                    access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
                )
                jws_header = {
                    "typ": typ,
                    "alg": SupportedAlgorithms.ED25519.value,
                    "kid": ed_jwk.key_id,
                    "htm": SupportedHTTPMethods.POST.value,
                    "uri": "http://testserver/transaction",
                    "created": int(utc_now().timestamp()),
                }
                payload = req.model_dump_json(exclude_unset=True)
                _jws = jws.JWS(payload=payload)
                _jws.add_signature(key=ed_jwk, protected=json.dumps(jws_header))
                data = _jws.serialize(compact=True)
                if method is ProofMethod.JWS:
                    response = self.client.post(
                        "/transaction", content=data, headers={"Content-Type": "application/jose"}
                    )
                else:
                    header, _, signature = data.split(".")
                    payload_hash = base64url_encode(hash_with(SHA256(), payload.encode()))
                    response = self.client.post(
                        "/transaction",
                        content=payload,
                        headers={
                            "Content-Type": "application/json",
                            "Detached-JWS": f"{header}.{payload_hash}.{signature}",
                        },
                    )
                assert response.status_code == 200
                assert response.json()["access_token"]["value"] is not None

    def test_transaction_jws_legacy_typ(self: Self) -> None:
        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        jws_header = {
            "typ": SupportedJWSTypeLegacy.JWS,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        _jws = jws.JWS(payload=req.json(exclude_unset=True))
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        data = _jws.serialize(compact=True)

        client_header = {"Content-Type": "application/jose"}
        response = self.client.post("/transaction", content=data, headers=client_header)

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None
        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST

    def test_deserialize_bad_jws(self: Self) -> None:
        client_header = {"Content-Type": "application/jose"}
        response = self.client.post("/transaction", content=b"bogus_jws", headers=client_header)
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_client"
        assert response.json()["error"]["description"] == "JWS could not be deserialized"
        assert response.headers["cache-control"] == "no-store"

    def test_transaction_jwsd(self: Self) -> None:
        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        jws_header = {
            "typ": SupportedJWSType.JWSD,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }

        payload = req.model_dump_json(exclude_unset=True)

        # create a hash of payload to send in payload place
        payload_digest = hash_with(SHA256(), payload.encode())
        payload_hash = base64url_encode(payload_digest)

        # create detached jws
        _jws = jws.JWS(payload=payload)
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        data = _jws.serialize(compact=True)

        # Remove payload from serialized jws
        header, _, signature = data.split(".")
        client_header = {"Content-Type": "application/json", "Detached-JWS": f"{header}.{payload_hash}.{signature}"}

        response = self.client.post(
            "/transaction", content=req.model_dump_json(exclude_unset=True), headers=client_header
        )

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None
        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST

    def test_transaction_jwsd_legacy_typ(self: Self) -> None:
        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        jws_header = {
            "typ": SupportedJWSTypeLegacy.JWSD,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }

        payload = req.model_dump_json(exclude_unset=True)

        # create a hash of payload to send in payload place
        payload_digest = hash_with(SHA256(), payload.encode())
        payload_hash = base64url_encode(payload_digest)

        # create detached jws
        _jws = jws.JWS(payload=payload)
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        data = _jws.serialize(compact=True)

        # Remove payload from serialized jws
        header, _, signature = data.split(".")
        client_header = {"Content-Type": "application/json", "Detached-JWS": f"{header}.{payload_hash}.{signature}"}

        response = self.client.post(
            "/transaction", content=req.model_dump_json(exclude_unset=True), headers=client_header
        )

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None
        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_mdq_flow(self: Self, mock_mdq: AsyncMock) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow", "MDQFlow"])
        self._update_app_config(config=self.config)

        mock_mdq.return_value = MockResponse(content=self.mdq_response)

        req = GrantRequest(
            client=Client(key="test.localhost"),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.MDQ
        assert claims["entity_id"] == "https://test.localhost"
        assert claims["scopes"] == ["localhost"]
        assert claims["source"] == "http://www.swamid.se/"

    def _setup_remote_tls_fed_test(
        self: Self, entity_id: str, scopes: list[str] | None = None, client_certs: list[str] | None = None
    ) -> bytes:
        if scopes is None:
            scopes = ["test.localhost"]
        if client_certs is None:
            client_certs = [self.client_cert_str]

        self.config["auth_flows"] = json.dumps(["TestFlow", "TLSFEDFlow"])
        self.config["tls_fed_metadata"] = json.dumps(
            [{"remote": "https://metadata.example.com/metadata.jws", "jwks": f"{self.datadir}/tls_fed_jwks.json"}]
        )
        self._update_app_config(config=self.config)

        # Create metadata jws and set it as mock response
        with open(f"{self.datadir}/tls_fed_jwks.json") as f:
            tls_fed_jwks = jwk.JWKSet()
            tls_fed_jwks.import_keyset(f.read())

        metadata = create_tls_fed_metadata(
            entity_id=entity_id,
            scopes=scopes,
            client_certs=client_certs,
            issuer="metadata.example.com",
            expires=timedelta(days=14),
        )
        metadata_jws = tls_fed_metadata_to_jws(
            metadata,
            key=tls_fed_jwks.get_key("metadata_signing_key_id"),
            issuer="metadata.example.com",
            expires=timedelta(days=14),
            alg=SupportedAlgorithms.ES256,
        )
        return metadata_jws

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_tls_fed_flow_remote_metadata(self: Self, mock_metadata: AsyncMock) -> None:
        entity_id = "https://test.localhost"
        metadata_jws = self._setup_remote_tls_fed_test(entity_id=entity_id)
        mock_metadata.return_value = MockResponse(content=metadata_jws)

        # Start transaction
        req = GrantRequest(
            client=Client(key=entity_id),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TLSFED
        assert claims["entity_id"] == "https://test.localhost"
        assert claims["scopes"] == ["test.localhost"]
        assert claims["organization_id"] == "SE0123456789"
        assert claims["source"] == "metadata.example.com"

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_tls_fed_flow_remote_metadata_multi_certs(self: Self, mock_metadata: AsyncMock) -> None:
        entity_id = "https://test.localhost"
        new_client_key, new_client_cert = create_cert(common_name="test.localhost")
        new_client_cert_str = serialize_certificate(cert=new_client_cert)
        client_certs = [new_client_cert_str, self.client_cert_str]
        metadata_jws = self._setup_remote_tls_fed_test(entity_id=entity_id, client_certs=client_certs)
        mock_metadata.return_value = MockResponse(content=metadata_jws)

        # Start transaction
        req = GrantRequest(
            client=Client(key=entity_id),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": new_client_cert_str}
        response = self.client.post("/transaction", json=req.model_dump(exclude_none=True), headers=client_header)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TLSFED
        assert claims["entity_id"] == "https://test.localhost"
        assert claims["scopes"] == ["test.localhost"]
        assert claims["organization_id"] == "SE0123456789"
        assert claims["source"] == "metadata.example.com"

    def _post_bound_mtls_grant(self: Self, entity_id: str, client_cert_str: str) -> httpx.Response:
        req = GrantRequest(client=Client(key=entity_id), access_token=[AccessTokenRequest()])
        return self.client.post(
            "/transaction", json=req.model_dump(exclude_none=True), headers={"Client-Cert": client_cert_str}
        )

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_tls_fed_flow_bound_token(self: Self, mock_metadata: AsyncMock) -> None:
        entity_id = "https://test.localhost"
        metadata_jws = self._setup_remote_tls_fed_test(entity_id=entity_id)
        mock_metadata.return_value = MockResponse(content=metadata_jws)

        response = self._post_bound_mtls_grant(entity_id=entity_id, client_cert_str=self.client_cert_str)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["auth_source"] == AuthSource.TLSFED
        assert claims["entity_id"] == entity_id
        assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(self.client_cert)}
        assert claims["gnap_proof"] == {"method": "mtls"}

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_tls_fed_flow_multi_certs_bound_token(self: Self, mock_metadata: AsyncMock) -> None:
        entity_id = "https://test.localhost"
        _, new_client_cert = create_cert(common_name="test.localhost")
        new_client_cert_str = serialize_certificate(cert=new_client_cert)
        metadata_jws = self._setup_remote_tls_fed_test(
            entity_id=entity_id, client_certs=[new_client_cert_str, self.client_cert_str]
        )
        mock_metadata.return_value = MockResponse(content=metadata_jws)

        # each certificate in the metadata gets a token bound to that certificate
        for cert in [new_client_cert, self.client_cert]:
            response = self._post_bound_mtls_grant(entity_id=entity_id, client_cert_str=serialize_certificate(cert))
            assert response.status_code == 200, response.text
            claims = self._assert_bound_token(response.json()["access_token"])
            assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(cert)}
            assert claims["gnap_proof"] == {"method": "mtls"}

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_tls_fed_flow_only_second_key_verifies_bound_token(self: Self, mock_metadata: AsyncMock) -> None:
        # the first key in the metadata is tried and fails, the token must be bound to the key that matched
        entity_id = "https://test.localhost"
        _, other_cert = create_cert(common_name="test.localhost")
        metadata_jws = self._setup_remote_tls_fed_test(
            entity_id=entity_id, client_certs=[serialize_certificate(other_cert), self.client_cert_str]
        )
        mock_metadata.return_value = MockResponse(content=metadata_jws)

        response = self._post_bound_mtls_grant(entity_id=entity_id, client_cert_str=self.client_cert_str)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(self.client_cert)}
        assert claims["cnf"]["x5t#S256"] != rfc8705_fingerprint(other_cert)

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_mdq_flow_bound_token(self: Self, mock_mdq: AsyncMock) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow", "MDQFlow"])
        self._update_app_config(config=self.config)
        mock_mdq.return_value = MockResponse(content=self.mdq_response)

        response = self._post_bound_mtls_grant(entity_id="test.localhost", client_cert_str=self.client_cert_str)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["auth_source"] == AuthSource.MDQ
        assert claims["entity_id"] == "https://test.localhost"
        assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(self.client_cert)}
        assert claims["gnap_proof"] == {"method": "mtls"}

    @mock.patch("auth_server.flows.mdq_data_to_keys", new_callable=AsyncMock)
    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_mdq_flow_only_second_key_verifies_bound_token(
        self: Self, mock_mdq: AsyncMock, mock_keys: AsyncMock
    ) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow", "MDQFlow"])
        self._update_app_config(config=self.config)
        mock_mdq.return_value = MockResponse(content=self.mdq_response)
        _, other_cert = create_cert(common_name="test.localhost")
        mock_keys.return_value = [
            Key(proof=Proof(method=ProofMethod.MTLS), cert_S256=rfc8705_fingerprint(other_cert)),
            Key(proof=Proof(method=ProofMethod.MTLS), cert_S256=rfc8705_fingerprint(self.client_cert)),
        ]

        response = self._post_bound_mtls_grant(entity_id="test.localhost", client_cert_str=self.client_cert_str)
        assert response.status_code == 200, response.text
        claims = self._assert_bound_token(response.json()["access_token"])
        assert claims["auth_source"] == AuthSource.MDQ
        assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(self.client_cert)}
        assert claims["cnf"]["x5t#S256"] != rfc8705_fingerprint(other_cert)

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_tls_fed_flow_remote_metadata_expired_client_cert(self: Self, mock_metadata: AsyncMock) -> None:
        # the metadata is what this flow trusts, so certificate validity is not enforced here
        entity_id = "https://test.localhost"
        _, expired_client_cert = create_cert(
            common_name="test.localhost", days_valid=1, valid_from=utc_now() - timedelta(days=2)
        )
        assert cert_within_validity_period(cert=expired_client_cert) is False
        expired_client_cert_str = serialize_certificate(cert=expired_client_cert)
        metadata_jws = self._setup_remote_tls_fed_test(entity_id=entity_id, client_certs=[expired_client_cert_str])
        mock_metadata.return_value = MockResponse(content=metadata_jws)

        # Start transaction
        req = GrantRequest(
            client=Client(key=entity_id),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": expired_client_cert_str}
        response = self.client.post("/transaction", json=req.model_dump(exclude_none=True), headers=client_header)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert access_token["value"] is not None

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TLSFED
        assert claims["entity_id"] == entity_id

    def test_tls_fed_flow_local_metadata(self: Self) -> None:
        # Create metadata jws and save it as a temporary file
        with open(f"{self.datadir}/tls_fed_jwks.json") as f:
            tls_fed_jwks = jwk.JWKSet()
            tls_fed_jwks.import_keyset(f.read())

        entity_id = "https://test.localhost"
        metadata = create_tls_fed_metadata(
            entity_id=entity_id,
            scopes=["test.localhost"],
            client_certs=[self.client_cert_str],
            issuer="metadata.example.com",
            expires=timedelta(days=14),
        )
        metadata_jws = tls_fed_metadata_to_jws(
            metadata,
            key=tls_fed_jwks.get_key("metadata_signing_key_id"),
            issuer="metadata.example.com",
            expires=timedelta(days=14),
            alg=SupportedAlgorithms.ES256,
            compact=False,
        )

        with NamedTemporaryFile() as f:
            f.write(metadata_jws)
            f.flush()
            self.config["auth_flows"] = json.dumps(["TestFlow", "TLSFEDFlow"])
            self.config["tls_fed_metadata"] = json.dumps(
                [{"local": f"{f.name}", "jwks": f"{self.datadir}/tls_fed_jwks.json"}]
            )
            self._update_app_config(config=self.config)

            # Start transaction
            req = GrantRequest(
                client=Client(key=entity_id),
                access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            )
            client_header = {"Client-Cert": self.client_cert_str}
            response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
            assert response.status_code == 200
            assert "access_token" in response.json()
            access_token = response.json()["access_token"]
            assert AccessTokenFlags.BEARER.value in access_token["flags"]
            assert access_token["value"] is not None

            # Verify token and check claims
            claims = self._get_access_token_claims(access_token=access_token, client=self.client)
            assert claims["auth_source"] == AuthSource.TLSFED
            assert claims["entity_id"] == "https://test.localhost"
            assert claims["scopes"] == ["test.localhost"]
            assert claims["organization_id"] == "SE0123456789"
            assert claims["source"] == "metadata.example.com"

    @mock.patch("aiohttp.ClientSession.get", new_callable=AsyncMock)
    def test_tls_fed_flow_expired_entity(self: Self, mock_metadata: AsyncMock) -> None:
        self.config["auth_flows"] = json.dumps(["TLSFEDFlow"])
        self.config["tls_fed_metadata"] = json.dumps(
            [{"remote": "https://metadata.example.com/metadata.jws", "jwks": f"{self.datadir}/tls_fed_jwks.json"}]
        )
        self._update_app_config(config=self.config)

        # Create metadata jws and set it as mock response
        with open(f"{self.datadir}/tls_fed_jwks.json") as f:
            tls_fed_jwks = jwk.JWKSet()
            tls_fed_jwks.import_keyset(f.read())

        entity_id = "https://test.localhost"
        metadata = create_tls_fed_metadata(
            entity_id=entity_id,
            client_certs=[self.client_cert_str],
            issuer="metadata.example.com",
            expires=timedelta(days=-1),
        )
        metadata_jws = tls_fed_metadata_to_jws(
            metadata,
            key=tls_fed_jwks.get_key("metadata_signing_key_id"),
            issuer="metadata.example.com",
            expires=timedelta(days=-1),
            alg=SupportedAlgorithms.ES256,
        )
        mock_metadata.return_value = MockResponse(content=metadata_jws)

        # clear metadata cache
        clear_tls_fed_metadata_cache()
        # Start transaction
        req = GrantRequest(
            client=Client(key=entity_id),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.model_dump(exclude_none=True), headers=client_header)
        assert response.status_code == 401

    def test_config_flow(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow", "ConfigFlow"])
        del self.config["auth_token_audience"]  # auth_token_audience defaults to None
        client_key = ClientKey(
            proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str, claims={"test_claim": "test_claim_value"}
        )
        key_reference = "test_key_ref"
        self.config["client_keys"] = json.dumps({key_reference: client_key.dict(exclude_unset=True)})
        self._update_app_config(config=self.config)

        req = GrantRequest(
            client=Client(key=key_reference),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.CONFIG
        assert claims["sub"] == key_reference
        assert claims["test_claim"] == "test_claim_value"
        assert claims["source"] == "config"
        assert "aud" not in claims

    def test_requested_access_in_jwt(self: Self) -> None:
        grant_request = {
            "access_token": {
                "flags": ["bearer"],
                "access": ["test_access_string", {"type": "test_access", "scope": "a_scope"}],
            },
            "client": {"key": {"proof": "test"}},
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]
        assert "access" in access_token
        assert "test_access_string" in access_token["access"]
        for item in access_token["access"]:
            if isinstance(item, dict):
                assert "scope" in item
                assert item["scope"] == "a_scope"

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["aud"] == "some_audience"
        assert "requested_access" in claims
        assert "test_access_string" in claims["requested_access"]
        for item in claims["requested_access"]:
            if isinstance(item, dict):
                assert "scope" in item
                assert item["scope"] == "a_scope"

    def test_transaction_interact_start(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect", "user_code"]},
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200

        # interact response
        assert "interact" in response.json()
        interaction_response = response.json()["interact"]
        assert interaction_response["redirect"].startswith("http://testserver/interaction/redirect/") is True
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]
        transaction_state = self._get_transaction_state_by_id(transaction_id)
        assert interaction_response["user_code"] == transaction_state.user_code

        # continue response
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        continue_reference = continue_response["uri"].split("http://testserver/continue/")[1]
        assert continue_reference == transaction_state.continue_reference
        assert continue_response["access_token"]["bound"] is True
        assert continue_response["access_token"]["value"] == transaction_state.continue_access_token

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

    def test_interaction_requires_consent_after_authentication(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"], "access": ["some_access"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # start the interaction and authenticate
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        self._fake_saml_authentication(transaction_id=transaction_id)

        # returning after authentication must show a consent screen, not finish the interaction
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 200
        assert "<h1>Approve access</h1>" in response.text
        assert "some_access" in response.text

        # authentication alone must not approve the transaction
        assert self._get_transaction_state_by_id(transaction_id).flow_state is FlowState.PENDING

    def _consent_page_for(
        self: Self,
        client: dict[str, Any],
        config: dict[str, Any] | None = None,
        access: list[str] | None = None,
    ) -> str:
        """run a redirect interaction for the client up to the consent screen and return the page"""
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        if config is not None:
            self.config.update(config)
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"], "access": access if access is not None else ["some_access"]},
            "client": client,
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        self._fake_saml_authentication(transaction_id=transaction_id)

        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 200
        assert "<h1>Approve access</h1>" in response.text
        return response.text

    def test_consent_shows_client_display(self: Self) -> None:
        page = self._consent_page_for(
            client={
                "key": {"proof": "test"},
                "display": {
                    "name": "Example App",
                    "uri": "https://app.example.com/about",
                    "logo_uri": "https://static.sunet.se/logo.png",
                },
            }
        )
        assert '<p class="client-name">Example App</p>' in page
        assert 'href="https://app.example.com/about"' in page
        assert ">app.example.com</a>" in page
        assert 'src="https://static.sunet.se/logo.png"' in page
        assert 'referrerpolicy="no-referrer"' in page
        assert "have not been verified" in page

    def test_consent_lead_does_not_use_client_name(self: Self) -> None:
        page = self._consent_page_for(client={"key": {"proof": "test"}, "display": {"name": "Example App"}})
        assert '<p class="lead">An application is requesting access to your identity.</p>' in page
        assert "Example App is requesting" not in page
        assert page.count("Example App") == 1

    def test_consent_without_client_display(self: Self) -> None:
        page = self._consent_page_for(client={"key": {"proof": "test"}})
        assert "client-name" not in page
        assert "client-logo" not in page
        assert "An application is requesting access to your identity." in page

    def test_consent_escapes_client_display_name(self: Self) -> None:
        page = self._consent_page_for(
            client={"key": {"proof": "test"}, "display": {"name": "<script>alert(1)</script>"}}
        )
        assert "<script>alert(1)</script>" not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page

    def test_consent_escapes_requested_access(self: Self) -> None:
        page = self._consent_page_for(client={"key": {"proof": "test"}}, access=["<img src=x onerror=alert(1)>"])
        assert "<img src=x onerror=alert(1)>" not in page
        assert "&lt;img src=x onerror=alert(1)&gt;" in page

    def test_consent_client_uri_punycode(self: Self) -> None:
        # the first letter is a cyrillic \u0435
        page = self._consent_page_for(
            client={"key": {"proof": "test"}, "display": {"name": "Example App", "uri": "https://\u0435duid.se/about"}}
        )
        expected_host = "\u0435duid.se".encode("idna").decode("ascii")
        assert expected_host.startswith("xn--")
        assert f'href="https://{expected_host}/about"' in page
        assert f">{expected_host}</a>" in page
        assert "\u0435duid.se" not in page

    def test_consent_client_uri_port_shown(self: Self) -> None:
        page = self._consent_page_for(
            client={
                "key": {"proof": "test"},
                "display": {"name": "Example App", "uri": "https://app.example.com:8443/"},
            }
        )
        assert 'href="https://app.example.com:8443/"' in page
        assert ">app.example.com:8443</a>" in page

    def test_consent_drops_unsafe_client_uris(self: Self) -> None:
        unsafe_uris = [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "data:text/html,x",
            "http://app.example.com",
            "https://trusted.example@evil.example/",
            "//evil.example",
            "https://",
            "java\tscript:alert(1)",
            "https:\\\\evil.example/",
            "https://app.example.com\\@evil.example/",
            "https://app.example.com:99999/",
        ]
        for unsafe_uri in unsafe_uris:
            with self.subTest(uri=unsafe_uri):
                page = self._consent_page_for(
                    client={
                        "key": {"proof": "test"},
                        "display": {"name": "Example App", "uri": unsafe_uri, "logo_uri": unsafe_uri},
                    },
                    config={"client_logo_allowed_domains": json.dumps(["*.example.com", "evil.example"])},
                )
                assert '<p class="client-name">Example App</p>' in page
                assert "client-uri" not in page
                assert "client-logo" not in page
                assert "evil.example" not in page
                assert "app.example.com" not in page
                assert "script:" not in page.lower()
                assert "data:text" not in page
                self.transaction_states.drop()

    def test_consent_client_logo_allowlist(self: Self) -> None:
        client = {
            "key": {"proof": "test"},
            "display": {"name": "Example App", "logo_uri": "https://app.example.com/logo.png"},
        }
        # not allowed by the default allowlist
        page = self._consent_page_for(client=client)
        assert '<p class="client-name">Example App</p>' in page
        assert "client-logo" not in page
        assert "https://app.example.com/logo.png" not in page
        self.transaction_states.drop()

        page = self._consent_page_for(
            client=client, config={"client_logo_allowed_domains": json.dumps(["*.sunet.se", "app.example.com"])}
        )
        assert 'src="https://app.example.com/logo.png"' in page
        self.transaction_states.drop()

        # the default allowlist allows sunet.se itself
        self.config.pop("client_logo_allowed_domains")
        page = self._consent_page_for(
            client={
                "key": {"proof": "test"},
                "display": {"name": "Example App", "logo_uri": "https://sunet.se/logo.png"},
            },
        )
        assert 'src="https://sunet.se/logo.png"' in page
        self.transaction_states.drop()

        # an empty allowlist disables logos
        sunet_client = {
            "key": {"proof": "test"},
            "display": {"name": "Example App", "logo_uri": "https://static.sunet.se/logo.png"},
        }
        page = self._consent_page_for(client=sunet_client, config={"client_logo_allowed_domains": "[]"})
        assert '<p class="client-name">Example App</p>' in page
        assert "client-logo" not in page

    def test_interaction_consent_approve(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        self.client.get(interaction_response["redirect"], follow_redirects=False)
        self._fake_saml_authentication(transaction_id=transaction_id)

        response = self._do_consent(transaction_id=transaction_id, decision="approve")
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text
        assert self._get_transaction_state_by_id(transaction_id).flow_state is FlowState.APPROVED

    def test_interaction_consent_deny(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        continue_response = response.json()["continue"]
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        self.client.get(interaction_response["redirect"], follow_redirects=False)
        self._fake_saml_authentication(transaction_id=transaction_id)

        response = self._do_consent(transaction_id=transaction_id, decision="deny")
        assert response.status_code == 200
        assert "<h1>Access denied</h1>" in response.text
        assert self._get_transaction_state_by_id(transaction_id).flow_state is FlowState.DENIED

        # the client must be told the user said no instead of being kept polling
        response = self.client.post(
            continue_response["uri"],
            json={},
            headers={"Authorization": f"GNAP {continue_response['access_token']['value']}"},
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "user_denied"

    def test_tokens_are_not_logged(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)
        # secrets submitted by the client must not be logged either
        submitted_key = "submitted-symmetric-key-sentinel"
        submitted_nonce = "submitted-finish-nonce-sentinel"
        # a client certificate holds personal data
        headers = {"Client-Cert": "client-cert-sentinel"}
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test", "jwk": {"kty": "oct", "kid": "test", "k": submitted_key}}},
        }
        interact = {
            "start": ["redirect"],
            "finish": {"method": "redirect", "uri": "https://client.example.com/cb", "nonce": submitted_nonce},
        }

        with self.assertLogs("auth_server", level="DEBUG") as logs:
            issued = self.client.post("/transaction", json=grant_request, headers=headers).json()
            pending = self.client.post("/transaction", json={**grant_request, "interact": interact}, headers=headers)
            continue_token = pending.json()["continue"]["access_token"]["value"]
            polled = self.client.post(
                pending.json()["continue"]["uri"], headers={**headers, "Authorization": f"GNAP {continue_token}"}
            )

        assert polled.status_code == 200
        secrets_issued = [
            issued["access_token"]["value"],
            continue_token,
            polled.json()["continue"]["access_token"]["value"],
            submitted_key,
            submitted_nonce,
            headers["Client-Cert"],
        ]
        for secret in secrets_issued:
            assert not [line for line in logs.output if secret in line]

    def test_interaction_consent_rejects_wrong_csrf_token(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        self.client.get(interaction_response["redirect"], follow_redirects=False)
        self._fake_saml_authentication(transaction_id=transaction_id)
        # load the consent screen so a csrf token exists to get wrong
        assert self.client.get(interaction_response["redirect"]).status_code == 200

        # a non-ASCII token must be refused, not raise in the constant time comparison
        for wrong_token in ("not_the_csrf_token", "tök"):
            response = self.client.post(
                f"/interaction/consent/{transaction_id}",
                data={"csrf_token": wrong_token, "decision": "approve"},
                follow_redirects=False,
            )
            assert response.status_code == 403
            assert self._get_transaction_state_by_id(transaction_id).flow_state is FlowState.PENDING

    def test_interaction_consent_rejects_other_browser(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        self.client.get(interaction_response["redirect"], follow_redirects=False)
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self.client.get(interaction_response["redirect"])
        assert response.status_code == 200
        csrf_token = self._get_csrf_token(response.text)

        # a browser that did not start the interaction must not be able to see or answer the consent screen,
        # even if it knows the transaction id and the csrf token
        other_browser = TestClient(self.app)
        response = other_browser.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 403

        response = other_browser.post(
            f"/interaction/consent/{transaction_id}",
            data={"csrf_token": csrf_token, "decision": "approve"},
            follow_redirects=False,
        )
        assert response.status_code == 403
        assert self._get_transaction_state_by_id(transaction_id).flow_state is FlowState.PENDING

    def test_interaction_consent_two_transactions_in_one_browser(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }

        transaction_ids = []
        for _ in range(2):
            response = self.client.post("/transaction", json=grant_request)
            assert response.status_code == 200
            redirect_url = response.json()["interact"]["redirect"]
            transaction_id = redirect_url.split("http://testserver/interaction/redirect/")[1]
            transaction_ids.append(transaction_id)
            # start both interactions in the same browser before finishing either of them
            assert self.client.get(redirect_url, follow_redirects=False).status_code == 303
            self._fake_saml_authentication(transaction_id=transaction_id)

        # starting a second interaction must not lock the browser out of the first one
        for transaction_id in transaction_ids:
            response = self._do_consent(transaction_id=transaction_id)
            assert response.status_code == 200
            assert "<h1>Interaction finished</h1>" in response.text
            assert self._get_transaction_state_by_id(transaction_id).flow_state is FlowState.APPROVED

    def test_transaction_interact_redirect_finish(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {
                "start": ["redirect", "user_code"],
                "finish": {"method": "redirect", "uri": "https://example.com/redirect", "nonce": "abc123"},
            },
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"] == "http://testserver/continue"

        assert "interact" in response.json()
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 303

    @mock.patch("aiohttp.ClientSession.post", new_callable=AsyncMock)
    def test_transaction_interact_push_finish(self: Self, mock_response: AsyncMock) -> None:
        mock_response.return_value = MockResponse()  # mock response to background push task
        assert mock_response.return_value.accessed_status == 0

        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {
                "start": ["redirect", "user_code"],
                "finish": {"method": "push", "uri": "https://example.com/push", "nonce": "abc123"},
            },
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"] == "http://testserver/continue"

        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert mock_response.return_value.accessed_status == 1

    def test_transaction_interact_user_code_start(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code"]},
        }

        response = self.client.post("/transaction", json=grant_request)
        interaction_response = response.json()["interact"]

        response = self.client.get("/interaction/code")
        assert response.status_code == 200
        assert '<label for="user-code">Input your code</label>' in response.text

        response = self.client.post(
            "/interaction/code",
            data={"user_code": interaction_response["user_code"], "csrf_token": self._csrf_token(response)},
            follow_redirects=False,
        )
        assert response.status_code == 303

        transaction_id = response.headers["location"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(response.headers["location"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # the user is sent back to the interaction endpoint after a successful SAML authentication
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

    def test_transaction_interact_user_code_uri_start(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code_uri"]},
        }

        response = self.client.post("/transaction", json=grant_request)
        interaction_response = response.json()["interact"]

        response = self.client.get(interaction_response["user_code_uri"]["uri"])
        assert response.status_code == 200
        assert '<label for="user-code">Input your code</label>' in response.text

        response = self.client.post(
            "/interaction/code",
            data={
                "user_code": interaction_response["user_code_uri"]["code"],
                "csrf_token": self._csrf_token(response),
            },
            follow_redirects=False,
        )
        assert response.status_code == 303

        transaction_id = response.headers["location"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(response.headers["location"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

    def _new_user_code(self: Self) -> str:
        response = self.client.post(
            "/transaction",
            json={
                "access_token": {"flags": ["bearer"]},
                "client": {"key": {"proof": "test"}},
                "interact": {"start": ["user_code"]},
            },
        )
        assert response.status_code == 200
        return response.json()["interact"]["user_code"]

    @staticmethod
    def _csrf_token(response: httpx.Response) -> str:
        match = re.search(r'<input type="hidden" name="csrf_token" value="([^"]+)">', response.text)
        assert match is not None
        return match.group(1)

    def _post_user_code(self: Self, user_code: str, ip: str | None = "8.8.8.8") -> httpx.Response:
        headers = {"X-Forwarded-For": ip} if ip is not None else {}
        # the GET sets the csrf cookie in the client and returns the matching token
        csrf_token = self._csrf_token(self.client.get("/interaction/code"))
        return self.client.post(
            "/interaction/code",
            data={"user_code": user_code, "csrf_token": csrf_token},
            headers=headers,
            follow_redirects=False,
        )

    def test_user_code_form_has_csrf_token_and_cookie(self: Self) -> None:
        self._interaction_config()
        response = self.client.get("/interaction/code")
        assert response.status_code == 200
        token = self._csrf_token(response)
        assert self.client.cookies.get("user_code_csrf") == token
        set_cookie = response.headers["set-cookie"].lower()
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie
        assert "path=/interaction" in set_cookie
        # the token is kept, so forms in other tabs stay valid
        assert token == self._csrf_token(self.client.get("/interaction/code"))
        # without the cookie, or with a value we did not create, a new token is issued
        self.client.cookies.clear()
        new_token = self._csrf_token(self.client.get("/interaction/code"))
        assert new_token != token
        self.client.cookies.clear()
        self.client.cookies.set("user_code_csrf", "not-our-token")
        assert self._csrf_token(self.client.get("/interaction/code")) != "not-our-token"

    def test_user_code_form_still_works_after_opening_another_tab(self: Self) -> None:
        self._interaction_config()
        user_code = self._new_user_code()
        first_tab_token = self._csrf_token(self.client.get("/interaction/code"))
        self.client.get("/interaction/code")  # second tab
        response = self.client.post(
            "/interaction/code",
            data={"user_code": user_code, "csrf_token": first_tab_token},
            follow_redirects=False,
        )
        assert response.status_code == 303

    def test_user_code_invalid_csrf_is_not_counted_or_looked_up(self: Self) -> None:
        self._interaction_config()
        user_code = self._new_user_code()
        token = self._csrf_token(self.client.get("/interaction/code"))
        headers = {"X-Forwarded-For": "7.7.7.7"}
        lookup = AsyncMock()
        with patch.object(TransactionStateDB, "get_state_by_user_code", lookup):
            # no token
            response = self.client.post(
                "/interaction/code", data={"user_code": user_code}, headers=headers, follow_redirects=False
            )
            assert response.status_code == 403
            # mismatching token
            response = self.client.post(
                "/interaction/code",
                data={"user_code": user_code, "csrf_token": token + "x"},
                headers=headers,
                follow_redirects=False,
            )
            assert response.status_code == 403
            # no cookie
            self.client.cookies.clear()
            response = self.client.post(
                "/interaction/code",
                data={"user_code": user_code, "csrf_token": token},
                headers=headers,
                follow_redirects=False,
            )
            assert response.status_code == 403
            # a cookie without a token in the form
            self.client.cookies.set("user_code_csrf", token, path="/interaction")
            response = self.client.post(
                "/interaction/code", data={"user_code": user_code}, headers=headers, follow_redirects=False
            )
            assert response.status_code == 403
        lookup.assert_not_awaited()
        assert self.user_code_attempts.count_documents({}) == 0

    def test_user_code_rerendered_form_has_valid_token(self: Self) -> None:
        self._interaction_config()
        token = self._csrf_token(self.client.get("/interaction/code"))
        user_code = self._new_user_code()
        response = self.client.post(
            "/interaction/code", data={"user_code": "not alnum!", "csrf_token": token}, follow_redirects=False
        )
        assert response.status_code == 200
        new_token = self._csrf_token(response)
        assert new_token == token
        response = self.client.post(
            "/interaction/code", data={"user_code": user_code, "csrf_token": new_token}, follow_redirects=False
        )
        assert response.status_code == 303

    def _fail_user_code(self: Self, count: int, ip: str = "8.8.8.8") -> None:
        for _ in range(count):
            assert self._post_user_code("doesnotexist", ip=ip).status_code == 404

    def test_user_code_failures_block_ip(self: Self) -> None:
        self._interaction_config()
        user_code = self._new_user_code()
        max_failures = load_config().user_code_max_failures_per_ip
        self._fail_user_code(max_failures)

        response = self._post_user_code(user_code)
        assert response.status_code == 429
        assert 1 <= int(response.headers["Retry-After"]) <= 600

        # another client is not affected
        assert self._post_user_code("doesnotexist", ip="8.8.4.4").status_code == 404

    def test_user_code_block_logs_ip_not_code(self: Self) -> None:
        self._interaction_config()
        max_failures = load_config().user_code_max_failures_per_ip
        with self.assertLogs("auth_server.routers.interaction", level="WARNING") as logs:
            self._fail_user_code(max_failures)
        assert len(logs.output) == 1
        assert "8.8.8.8" in logs.output[0]
        assert "doesnotexist" not in logs.output[0]

    def test_user_code_block_not_evaded_by_padded_rotating_values(self: Self) -> None:
        self._interaction_config()
        max_failures = load_config().user_code_max_failures_per_ip
        # the client pads X-Forwarded-For with a fresh value each time: all land in the shared "unknown" key
        for i in range(max_failures):
            response = self._post_user_code("doesnotexist", ip=f"10.9.9.{i}, 8.8.8.8")
            assert response.status_code == 404
        for i in range(20):
            response = self._post_user_code("doesnotexist", ip=f"10.9.8.{i}, 8.8.8.8")
            assert response.status_code == 429

    def test_user_code_unparseable_value_shares_unknown_key(self: Self) -> None:
        self._interaction_config()
        max_failures = load_config().user_code_max_failures_per_ip
        for i in range(max_failures):
            assert self._post_user_code("doesnotexist", ip=f"garbage{i}").status_code == 404
        assert self._post_user_code("doesnotexist", ip="garbage-other").status_code == 429
        # a well formed single value is a different client
        assert self._post_user_code("doesnotexist", ip="8.8.4.4").status_code == 404

    def test_user_code_blocked_attempts_are_not_counted(self: Self) -> None:
        self._interaction_config()
        max_failures = load_config().user_code_max_failures_per_ip
        self._fail_user_code(max_failures)
        for _ in range(3):
            assert self._post_user_code("doesnotexist").status_code == 429
        doc = self.user_code_attempts.find_one({"_id": "8.8.8.8"})
        assert doc is not None
        assert doc["count"] == max_failures

    def test_user_code_block_lifted_after_window(self: Self) -> None:
        self._interaction_config()
        user_code = self._new_user_code()
        max_failures = load_config().user_code_max_failures_per_ip
        self._fail_user_code(max_failures)
        assert self._post_user_code(user_code).status_code == 429

        # move the clock, never write an expiry in the past as the TTL monitor would remove the document
        later = utc_now() + load_config().user_code_failure_window + timedelta(seconds=1)
        with patch("auth_server.db.user_code_attempts.utc_now", return_value=later):
            assert self._post_user_code(user_code).status_code == 303

    def test_user_code_unusable_code_is_not_counted(self: Self) -> None:
        self._interaction_config()
        used_code = self._new_user_code()
        assert self._post_user_code(used_code, ip="4.4.4.1").status_code == 303
        # a code of a transaction that is not pending is not usable, but it is no guess: the reservation is released
        self.transaction_states.update_one({"user_code": used_code}, {"$set": {"flow_state": "approved"}})
        with self.assertLogs("auth_server.routers.interaction", level="INFO") as logs:
            assert self._post_user_code(used_code, ip="4.4.4.2").status_code == 404
        assert [r.levelname for r in logs.records] == ["INFO"]
        doc = self.user_code_attempts.find_one({"_id": "4.4.4.2"})
        assert doc is not None
        assert doc["count"] == 0
        # input without a lookup does not touch the counter
        assert self._post_user_code("not alnum!", ip="4.4.4.3").status_code == 200
        assert self.user_code_attempts.find_one({"_id": "4.4.4.3"}) is None

    def test_user_code_unknown_code_is_counted(self: Self) -> None:
        self._interaction_config()
        assert self._post_user_code("doesnotexist", ip="4.4.4.4").status_code == 404
        doc = self.user_code_attempts.find_one({"_id": "4.4.4.4"})
        assert doc is not None
        assert doc["count"] == 1

    def test_user_code_multiple_documents_is_counted(self: Self) -> None:
        self._interaction_config()
        with patch(
            "auth_server.db.transaction_state.TransactionStateDB.get_state_by_user_code",
            AsyncMock(side_effect=MultipleDocumentsReturned("multiple")),
        ):
            assert self._post_user_code("abc123").status_code == 404
        doc = self.user_code_attempts.find_one({"_id": "8.8.8.8"})
        assert doc is not None
        assert doc["count"] == 1

    def test_user_code_parallel_guesses_do_not_exceed_limit(self: Self) -> None:
        self._interaction_config()
        max_failures = load_config().user_code_max_failures_per_ip
        original = TransactionStateDB.get_state_by_user_code
        lookups = []

        async def counting(db: TransactionStateDB, user_code: str) -> TransactionState | None:
            lookups.append(user_code)
            return await original(db, user_code)

        with patch.object(TransactionStateDB, "get_state_by_user_code", counting):
            with ThreadPoolExecutor(max_workers=16) as pool:
                # one token for all requests, a new form would replace the cookie of the others
                csrf_token = self._csrf_token(self.client.get("/interaction/code"))
                responses = list(
                    pool.map(
                        lambda i: self.client.post(
                            "/interaction/code",
                            data={"user_code": f"nope{i}", "csrf_token": csrf_token},
                            headers={"X-Forwarded-For": "8.8.8.8"},
                            follow_redirects=False,
                        ),
                        range(50),
                    )
                )
        assert len(lookups) == max_failures
        assert sorted(r.status_code for r in responses).count(404) == max_failures
        assert sorted(r.status_code for r in responses).count(429) == 50 - max_failures

    def test_user_code_success_does_not_reset_failures(self: Self) -> None:
        self._interaction_config()
        user_code = self._new_user_code()
        self._fail_user_code(2)
        assert self._post_user_code(user_code).status_code == 303
        doc = self.user_code_attempts.find_one({"_id": "8.8.8.8"})
        assert doc is not None
        assert doc["count"] == 2

    def test_user_code_block_disabled(self: Self) -> None:
        self.config["user_code_block_enabled"] = "false"
        self._interaction_config()
        user_code = self._new_user_code()
        self._fail_user_code(load_config().user_code_max_failures_per_ip + 2)
        assert self._post_user_code(user_code).status_code == 303
        assert self.user_code_attempts.count_documents({}) == 0

    def test_user_code_block_fails_open(self: Self) -> None:
        self._interaction_config()
        user_code = self._new_user_code()
        for error in (AutoReconnect("down"), RuntimeError("index setup failed")):
            with (
                patch.object(interaction, "_last_attempt_db_error_log", None),
                patch("auth_server.db.user_code_attempts.UserCodeAttemptDB.reserve", AsyncMock(side_effect=error)),
                patch("auth_server.db.user_code_attempts.UserCodeAttemptDB.release", AsyncMock(side_effect=error)),
            ):
                with self.assertLogs("auth_server.routers.interaction", level="ERROR") as logs:
                    assert self._post_user_code("doesnotexist").status_code == 404
                assert "doesnotexist" not in logs.output[0]
                assert self._post_user_code(user_code).status_code == 303

    def test_user_code_limiter_bug_is_not_swallowed(self: Self) -> None:
        # store trouble fails open, a programming error in the limiter must surface instead of hiding
        self._interaction_config()
        user_code = self._new_user_code()
        with (
            patch("auth_server.db.user_code_attempts.UserCodeAttemptDB.reserve", AsyncMock(side_effect=KeyError("x"))),
            self.assertRaises(KeyError),
        ):
            self._post_user_code(user_code)

    def test_user_code_failed_reservation_is_not_released(self: Self) -> None:
        # if the reservation failed nothing was counted, so a store that recovers during the lookup must not give
        # back an attempt that belongs to another request
        self._interaction_config()
        user_code = self._new_user_code()
        release = AsyncMock()
        with (
            patch(
                "auth_server.db.user_code_attempts.UserCodeAttemptDB.reserve", AsyncMock(side_effect=AutoReconnect("x"))
            ),
            patch("auth_server.db.user_code_attempts.UserCodeAttemptDB.release", release),
        ):
            assert self._post_user_code(user_code).status_code == 303
        release.assert_not_awaited()

    def test_user_code_config_validation(self: Self) -> None:
        for bad in (
            {"user_code_max_failures_per_ip": 0},
            {"user_code_failure_window": timedelta(0)},
            {"user_code_client_ip_hops": -1},
        ):
            with self.assertRaises(ValidationError):
                AuthServerConfig(**bad)

    def _interaction_config(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

    @staticmethod
    def _colliding_user_codes(*user_codes: str) -> mock.Mock:
        """get_hex_uuid4 replacement that returns user_codes for the first user code requests (length 8)"""
        queued = list(user_codes)

        def fake_get_hex_uuid4(length: int = 32) -> str:
            if length == 8 and queued:
                return queued.pop(0)
            return get_hex_uuid4(length=length)

        return mock.Mock(side_effect=fake_get_hex_uuid4)

    def test_interaction_user_code_collision_is_retried(self: Self) -> None:
        self._interaction_config()
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code"]},
        }
        # an existing transaction holds the user code that will be generated first
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        taken_user_code = response.json()["interact"]["user_code"]

        with (
            patch("auth_server.flows.get_hex_uuid4", self._colliding_user_codes(taken_user_code, taken_user_code)),
            self.assertLogs("auth_server.flows", level="WARNING") as logs,
        ):
            response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        # the warning names the index key, not the duplicate value, which is another transaction's live user code
        collision_logs = [line for line in logs.output if "collision" in line]
        assert len(collision_logs) == 2
        for line in collision_logs:
            assert "user_code" in line
            assert taken_user_code not in line
        user_code = response.json()["interact"]["user_code"]
        assert user_code != taken_user_code
        assert self.transaction_states.count_documents({"user_code": taken_user_code}) == 1
        doc = self.transaction_states.find_one({"user_code": user_code})
        assert doc is not None
        state = TransactionState(**doc)
        assert state.grant_response.interact is not None
        assert state.grant_response.interact.user_code == user_code
        assert state.continue_reference is not None
        assert response.json()["continue"]["uri"] == f"http://testserver/continue/{state.continue_reference}"
        # the failed saves did not extend the lifetime of the transaction
        expires_in = load_config().transaction_state_expires_in
        assert abs((state.expires_at - state.created_at) - expires_in) <= timedelta(seconds=1)

    def test_interaction_user_code_collisions_exhaust_retries(self: Self) -> None:
        self._interaction_config()
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        taken_user_code = response.json()["interact"]["user_code"]

        with patch("auth_server.flows.get_hex_uuid4", self._colliding_user_codes(*[taken_user_code] * 3)):
            response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 500
        assert response.json()["error"]["code"] == "request_denied"
        assert self.transaction_states.count_documents({}) == 1

    def test_interaction_other_duplicate_key_is_not_retried(self: Self) -> None:
        # only a collision of the generated user code or interaction reference is worth generating them again
        self._interaction_config()
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code"]},
        }
        error = DuplicateKeyError(
            "E11000 duplicate key error", code=11000, details={"keyPattern": {"transaction_id": 1}}
        )
        client = TestClient(self.app, raise_server_exceptions=False)
        with (
            patch(
                "auth_server.db.transaction_state.TransactionStateDB.insert_state", AsyncMock(side_effect=error)
            ) as insert_state,
            patch("auth_server.flows.logger") as flows_logger,
        ):
            response = client.post("/transaction", json=grant_request)
        assert response.status_code == 500
        assert insert_state.await_count == 1
        for call in flows_logger.warning.call_args_list:
            assert "collision" not in str(call)
        for call in flows_logger.error.call_args_list:
            assert "collided" not in str(call)

    def test_interaction_expires_in_counts_days(self: Self) -> None:
        self._interaction_config()
        self.config["transaction_state_expires_in"] = "P2DT1H"
        self._update_app_config(config=self.config)
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        assert response.json()["interact"]["expires_in"] == 2 * 24 * 3600 + 3600
        # the stored lifetime is the one sent to the client
        doc = self.transaction_states.find_one({})
        assert doc is not None
        expected = utc_now() + timedelta(seconds=response.json()["interact"]["expires_in"])
        assert abs(self._aware(doc["expires_at"]) - expected) < timedelta(seconds=5)

    def test_continue_reference_is_full_length(self: Self) -> None:
        self._interaction_config()
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        continue_reference = response.json()["continue"]["uri"].removeprefix("http://testserver/continue/")
        assert len(continue_reference) == 32
        # the user code is typed by the user and stays short
        assert len(response.json()["interact"]["user_code"]) == 8

    def test_user_code_is_single_use(self: Self) -> None:
        self._interaction_config()
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["user_code"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        user_code = response.json()["interact"]["user_code"]
        response = self._post_user_code(user_code, ip=None)
        assert response.status_code == 303
        response = self.client.get(response.headers["location"], follow_redirects=False)
        assert response.status_code == 303
        # the interaction is started, the code can not be used again
        response = self._post_user_code(user_code, ip=None)
        assert response.status_code == 404

    def _insert_duplicates(self: Self, **fields: str) -> None:
        """Insert two transactions with the same references, as if the unique indexes were missing"""
        for i in range(2):
            self.transaction_states.insert_one(
                {"transaction_id": f"duplicate-{i}", "expires_at": utc_now() + timedelta(minutes=10), **fields}
            )

    def test_duplicate_user_code_gives_404(self: Self) -> None:
        self._interaction_config()
        self._insert_duplicates(user_code="abcd1234")
        # the index setup would fail on the duplicates, skip it
        with patch("auth_server.db.transaction_state.ensure_indexes", AsyncMock()):
            response = self._post_user_code("abcd1234", ip=None)
        assert response.status_code == 404

    def test_duplicate_continuation_references_give_404(self: Self) -> None:
        self._interaction_config()
        self._insert_duplicates(
            continue_reference="dup-continue-reference",
            interaction_reference="dup-interaction-reference",
            continue_access_token="dup-token",
        )
        headers = {"Authorization": "GNAP dup-token"}
        with patch("auth_server.db.transaction_state.ensure_indexes", AsyncMock()):
            responses = [
                self.client.post("/continue/dup-continue-reference", json={}, headers=headers),
                self.client.post("/continue", json={"interact_ref": "dup-interaction-reference"}, headers=headers),
                self.client.post("/continue", json={}, headers=headers),
                self.client.delete("/continue/dup-continue-reference", headers=headers),
            ]
        for response in responses:
            assert response.status_code == 404
            assert response.json()["error"]["code"] == "invalid_continuation"

    def test_duplicate_token_reference_gives_404(self: Self) -> None:
        self._interaction_config()
        self._insert_duplicates(token_reference="dup-token-reference")
        with patch("auth_server.db.transaction_state.ensure_indexes", AsyncMock()):
            response = self.client.delete("/token/dup-token-reference", headers={"Authorization": "GNAP token"})
        assert response.status_code == 404

    def test_transaction_continue(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

        # continue request after interaction is completed
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": authorization_header})

        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST
        assert claims["aud"] == "some_audience"
        assert claims["saml_issuer"] == "https://idp.example.com"
        assert claims["saml_eppn"] == "test@example.com"
        assert claims["saml_assurance"] is not None
        assert claims["saml_entitlement"] is not None

    def test_transaction_continue_replay_after_finalize(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200

        continue_response = response.json()["continue"]
        assert continue_response["access_token"]["value"] is not None

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

        # continue request after interaction is completed -> grant finalized
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": authorization_header})
        assert response.status_code == 200
        assert "access_token" in response.json()

        # replay the same continuation request against the now-finalized transaction
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": authorization_header})
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_continuation"

    def test_transaction_continue_check_progress(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None

        # do continue request before interaction is done
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": authorization_header})
        # expect the same continue response as the first time
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

        # continue request after interaction is completed
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": authorization_header})

        # TODO: temporary end of test (same as test for test flow)
        #   this tests need to see if we correctly validate proof
        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["aud"] == "some_audience"
        assert claims["saml_issuer"] == "https://idp.example.com"
        assert claims["saml_eppn"] == "test@example.com"

    def test_continue_access_token_rotates_on_poll(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        continue_response = response.json()["continue"]
        first_token = continue_response["access_token"]["value"]

        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]
        expires_at_before_poll = self._get_transaction_state_by_id(transaction_id).expires_at

        # poll before interaction completes -> pending response with a rotated token
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {first_token}"})
        assert response.status_code == 200
        second_token = response.json()["continue"]["access_token"]["value"]
        assert second_token != first_token

        # polling must not extend the transaction's expiry (finding: unbounded TTL growth)
        expires_at_after_poll = self._get_transaction_state_by_id(transaction_id).expires_at
        assert expires_at_after_poll == expires_at_before_poll

        # the used token must no longer be accepted
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {first_token}"})
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_continuation"

        # the rotated token works
        response = self.client.post(
            continue_response["uri"], json={}, headers={"Authorization": f"GNAP {second_token}"}
        )
        assert response.status_code == 200

    def test_delete_continue_revokes_grant(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        continue_response = response.json()["continue"]
        token = continue_response["access_token"]["value"]

        # revoke the grant
        response = self.client.delete(continue_response["uri"], headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 204

        # the transaction is gone
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "invalid_continuation"

    def _start_stale_write_transaction(self: Self, start: list[str] | None = None) -> tuple[str, dict[str, Any]]:
        """start an interaction, returns (transaction_id, continue response)"""
        self._interaction_config()
        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": start or ["redirect"]},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        transaction_id = response.json()["interact"]["redirect"].split("http://testserver/interaction/redirect/")[1]
        return transaction_id, response.json()

    def _get_transaction_doc(self: Self, transaction_id: str) -> dict[str, Any]:
        doc = self.transaction_states.find_one({"transaction_id": transaction_id})
        assert doc is not None
        return doc

    @staticmethod
    def _stale_continuation(snapshot: Mapping[str, Any]) -> AbstractContextManager[Any]:
        """the continuation request loads snapshot, as if another request changed the transaction after the load"""
        return patch("auth_server.routers.root._load_continuation_doc", AsyncMock(return_value=snapshot))

    @staticmethod
    def _stale_interaction(snapshot: Mapping[str, Any]) -> AbstractContextManager[Any]:
        """the interaction request loads snapshot, as if another request changed the transaction after the load"""
        return patch(
            "auth_server.db.transaction_state.TransactionStateDB.get_state_by_transaction_id",
            AsyncMock(return_value=TransactionState(**snapshot)),
        )

    def _approve_interaction(self: Self, transaction_id: str) -> None:
        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 303
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

    def test_stale_poll_does_not_undo_interaction_start(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction(start=["redirect", "user_code"])
        continue_response = grant_response["continue"]
        user_code = grant_response["interact"]["user_code"]
        # the poll loads the transaction before the browser starts the interaction
        snapshot = self._get_transaction_doc(transaction_id)

        # the browser starts the interaction, it is bound to the transaction and the user code is used up
        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 303
        started = self._get_transaction_doc(transaction_id)
        assert started["interaction_session_id"] is not None
        assert started["interaction_csrf_token"] is not None

        # the poll writes after the browser
        old_token = continue_response["access_token"]["value"]
        with self._stale_continuation(snapshot):
            response = self.client.post(
                continue_response["uri"], json={}, headers={"Authorization": f"GNAP {old_token}"}
            )
        assert response.status_code == 200
        new_token = response.json()["continue"]["access_token"]["value"]
        assert new_token != old_token
        # the response is built from the stored transaction, not the stale copy: the used user code is not returned
        assert "user_code" not in response.json()["interact"]
        assert "user_code_uri" not in response.json()["interact"]
        assert response.json()["interact"]["redirect"] == grant_response["interact"]["redirect"]
        assert response.json()["continue"]["uri"] == continue_response["uri"]

        doc = self._get_transaction_doc(transaction_id)
        # the binding of the browser is kept
        assert doc["interaction_session_id"] == started["interaction_session_id"]
        assert doc["interaction_csrf_token"] == started["interaction_csrf_token"]
        # the user code is not restored
        assert "user_code" not in doc
        assert "user_code" not in doc["grant_response"]["interact"]
        assert "user_code_uri" not in doc["grant_response"]["interact"]
        # the token was rotated
        assert doc["continue_access_token"] == new_token
        assert doc["grant_response"]["continue_"]["access_token"]["value"] == new_token
        # and the used user code does not open the transaction again
        response = self._post_user_code(user_code, ip=None)
        assert response.status_code == 404

    def test_stale_poll_with_rotated_token_is_rejected(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        old_token = continue_response["access_token"]["value"]
        snapshot = self._get_transaction_doc(transaction_id)

        # another poll rotates the token first
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {old_token}"})
        assert response.status_code == 200
        new_token = response.json()["continue"]["access_token"]["value"]

        # a concurrent poll with the same token loaded the transaction before the rotation
        with self._stale_continuation(snapshot):
            response = self.client.post(
                continue_response["uri"], json={}, headers={"Authorization": f"GNAP {old_token}"}
            )
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_continuation"
        assert "continue" not in response.json()
        assert self._get_transaction_doc(transaction_id)["continue_access_token"] == new_token

    def test_stale_poll_after_deny_returns_user_denied(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        token = continue_response["access_token"]["value"]
        snapshot = self._get_transaction_doc(transaction_id)

        # the user denies after the poll loaded the pending transaction
        self.transaction_states.update_one(
            {"transaction_id": transaction_id}, {"$set": {"flow_state": FlowState.DENIED.value}}
        )
        with self._stale_continuation(snapshot):
            response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "user_denied"
        assert "continue" not in response.json()
        # the token was not consumed, so the client can still remove the transaction
        assert self._get_transaction_doc(transaction_id)["continue_access_token"] == token
        response = self.client.delete(continue_response["uri"], headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 204
        assert self.transaction_states.count_documents({}) == 0

    def test_stale_poll_does_not_recreate_revoked_transaction(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        token = continue_response["access_token"]["value"]
        snapshot = self._get_transaction_doc(transaction_id)

        response = self.client.delete(continue_response["uri"], headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 204

        with self._stale_continuation(snapshot):
            response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_continuation"
        assert self.transaction_states.count_documents({}) == 0

    def test_stale_consent_does_not_undo_rotation(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 303
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self.client.get(f"/interaction/redirect/{transaction_id}")
        assert response.status_code == 200
        csrf_token = self._get_csrf_token(response.text)
        # the consent loads the transaction before a poll rotates the token
        snapshot = self._get_transaction_doc(transaction_id)

        old_token = continue_response["access_token"]["value"]
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {old_token}"})
        assert response.status_code == 200
        new_token = response.json()["continue"]["access_token"]["value"]

        with self._stale_interaction(snapshot):
            response = self.client.post(
                f"/interaction/consent/{transaction_id}", data={"csrf_token": csrf_token, "decision": "approve"}
            )
        assert response.status_code == 200
        doc = self._get_transaction_doc(transaction_id)
        assert doc["flow_state"] == FlowState.APPROVED.value
        assert doc["continue_access_token"] == new_token
        assert doc["grant_response"]["continue_"]["access_token"]["value"] == new_token

        # the rotated token finalizes the grant, the old one does not
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {old_token}"})
        assert response.status_code == 401
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {new_token}"})
        assert response.status_code == 200
        assert "access_token" in response.json()

    def test_stale_consent_does_not_recreate_revoked_transaction(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction(
            start=["redirect"],
        )
        continue_response = grant_response["continue"]
        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 303
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self.client.get(f"/interaction/redirect/{transaction_id}")
        assert response.status_code == 200
        csrf_token = self._get_csrf_token(response.text)
        snapshot = self._get_transaction_doc(transaction_id)

        token = continue_response["access_token"]["value"]
        response = self.client.delete(continue_response["uri"], headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 204

        with self._stale_interaction(snapshot):
            response = self.client.post(
                f"/interaction/consent/{transaction_id}", data={"csrf_token": csrf_token, "decision": "approve"}
            )
        assert response.status_code == 400
        assert self.transaction_states.count_documents({}) == 0

    def test_stale_consent_does_not_notify_the_client(self: Self) -> None:
        transaction_id, _ = self._start_interaction(
            finish={"method": "redirect", "uri": "https://client.example.com/callback", "nonce": "abc123"}
        )
        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 303
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self.client.get(f"/interaction/redirect/{transaction_id}")
        assert response.status_code == 200
        csrf_token = self._get_csrf_token(response.text)
        snapshot = self._get_transaction_doc(transaction_id)
        # another request decided first
        self.transaction_states.update_one(
            {"transaction_id": transaction_id}, {"$set": {"flow_state": FlowState.DENIED.value}}
        )

        with self._stale_interaction(snapshot):
            response = self.client.post(
                f"/interaction/consent/{transaction_id}",
                data={"csrf_token": csrf_token, "decision": "approve"},
                follow_redirects=False,
            )
        # no redirect to the client
        assert response.status_code == 400
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.DENIED.value

    def test_concurrent_finalize_issues_one_token(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        self._approve_interaction(transaction_id)
        token = continue_response["access_token"]["value"]
        # both requests load the approved transaction
        snapshot = self._get_transaction_doc(transaction_id)

        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 200
        assert "access_token" in response.json()
        finalized = self._get_transaction_doc(transaction_id)

        with self._stale_continuation(snapshot):
            response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_continuation"
        assert "access_token" not in response.json()
        doc = self._get_transaction_doc(transaction_id)
        assert doc["token_reference"] == finalized["token_reference"]
        assert doc["token_management_access_token"] == finalized["token_management_access_token"]
        assert doc["grant_response"]["access_token"] == finalized["grant_response"]["access_token"]

    def test_late_finalize_does_not_recreate_revoked_transaction(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        self._approve_interaction(transaction_id)
        token = continue_response["access_token"]["value"]
        snapshot = self._get_transaction_doc(transaction_id)

        response = self.client.delete(continue_response["uri"], headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 204

        with self._stale_continuation(snapshot):
            response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 401
        assert "access_token" not in response.json()
        assert self.transaction_states.count_documents({}) == 0

    def test_finalize_writes_what_a_full_save_would(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        self._approve_interaction(transaction_id)
        approved = self._get_transaction_doc(transaction_id)
        token = continue_response["access_token"]["value"]

        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 200
        access_token = response.json()["access_token"]
        doc = self._get_transaction_doc(transaction_id)

        # rebuild what writing the whole state would have stored: the approved state with the finalized fields
        expected = TransactionState(**approved)
        expected.flow_state = FlowState.FINALIZED
        expected.flow_step = "finalize_transaction"
        expected.proof_ok = True
        expected.token_reference = doc["token_reference"]
        expected.token_management_access_token = doc["token_management_access_token"]
        expected.grant_response.access_token = AccessTokenResponse(**access_token)
        expected.grant_response.interact = None
        expected.grant_response.continue_ = None
        # the lifetime is counted from now, not added to the stored one
        assert abs(self._aware(doc["expires_at"]) - (utc_now() + load_config().auth_token_expires_in)) < timedelta(
            seconds=5
        )
        expected.expires_at = doc["expires_at"]
        assert TransactionState(**doc) == expected
        assert "interact" not in doc["grant_response"]
        assert "continue_" not in doc["grant_response"]

    def test_finalize_without_interaction_inserts_the_transaction(self: Self) -> None:
        response = self.client.post(
            "/transaction", json={"access_token": {"flags": ["bearer"]}, "client": {"key": {"proof": "test"}}}
        )
        assert response.status_code == 200
        assert "access_token" in response.json()
        doc = self.transaction_states.find_one({})
        assert doc is not None
        assert doc["flow_state"] == FlowState.FINALIZED.value
        assert (
            doc["token_management_access_token"] == response.json()["access_token"]["manage"]["access_token"]["value"]
        )
        # stored for as long as the access token is valid, counted from now
        expected = utc_now() + load_config().auth_token_expires_in
        assert abs(self._aware(doc["expires_at"]) - expected) < timedelta(seconds=5)

    @staticmethod
    def _aware(dt: datetime) -> datetime:
        """the test connection is not timezone aware, the stored datetimes are UTC"""
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)

    def _expire_transaction(self: Self, transaction_id: str) -> datetime:
        """
        expire the transaction, as if the TTL monitor has not removed it yet

        The stored expiry stays in the future, so that the TTL monitor can not remove the document during the test,
        and the clock of the transaction store is moved past it until the end of the test. Returns the stored expiry.
        """
        expires_at = self._aware(self._get_transaction_doc(transaction_id)["expires_at"])
        patcher = patch("auth_server.db.transaction_state.utc_now", return_value=expires_at + timedelta(seconds=1))
        patcher.start()
        self.addCleanup(patcher.stop)
        return expires_at

    def _authenticated_consent_page(self: Self, transaction_id: str) -> str:
        """start the interaction and authenticate the user, returns the csrf token of the consent page"""
        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 303
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self.client.get(f"/interaction/redirect/{transaction_id}")
        assert response.status_code == 200
        return self._get_csrf_token(response.text)

    def test_poll_of_expired_transaction_is_rejected(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        token = continue_response["access_token"]["value"]
        self._expire_transaction(transaction_id)
        before = self._get_transaction_doc(transaction_id)

        # an expired transaction is not found, the same as a removed one
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "invalid_continuation"
        assert response.json()["error"]["description"] == "transaction not found"
        assert self._get_transaction_doc(transaction_id) == before

    def test_finalize_of_expired_transaction_is_rejected(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        self._approve_interaction(transaction_id)
        token = continue_response["access_token"]["value"]
        self._expire_transaction(transaction_id)
        before = self._get_transaction_doc(transaction_id)

        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "invalid_continuation"
        assert response.json()["error"]["description"] == "transaction not found"
        assert "access_token" not in response.json()
        assert self._get_transaction_doc(transaction_id) == before

    def test_consent_of_expired_transaction_is_rejected(self: Self) -> None:
        transaction_id, _ = self._start_stale_write_transaction()
        csrf_token = self._authenticated_consent_page(transaction_id)
        self._expire_transaction(transaction_id)
        before = self._get_transaction_doc(transaction_id)

        response = self.client.post(
            f"/interaction/consent/{transaction_id}", data={"csrf_token": csrf_token, "decision": "approve"}
        )
        assert response.status_code == 404
        assert self._get_transaction_doc(transaction_id) == before

    def test_delete_of_expired_transaction_is_not_found(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        token = continue_response["access_token"]["value"]
        self._expire_transaction(transaction_id)

        response = self.client.delete(continue_response["uri"], headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "invalid_continuation"
        # left for the TTL monitor
        assert self._get_transaction_doc(transaction_id)["continue_access_token"] == token

    def test_stale_poll_after_deny_of_expired_transaction(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        token = continue_response["access_token"]["value"]
        snapshot = self._get_transaction_doc(transaction_id)
        self.transaction_states.update_one(
            {"transaction_id": transaction_id}, {"$set": {"flow_state": FlowState.DENIED.value}}
        )
        self._expire_transaction(transaction_id)

        # the denied transaction has expired, it is not found when reread after the failed rotation
        with self._stale_continuation(snapshot):
            response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_continuation"

    def test_token_management_of_expired_transaction_is_not_found(self: Self) -> None:
        response = self.client.post(
            "/transaction", json={"access_token": {"flags": ["bearer"]}, "client": {"key": {"proof": "test"}}}
        )
        assert response.status_code == 200
        manage = response.json()["access_token"]["manage"]
        mgmt_token = manage["access_token"]["value"]
        doc = self.transaction_states.find_one({})
        assert doc is not None
        assert doc["flow_state"] == FlowState.FINALIZED.value
        self._expire_transaction(doc["transaction_id"])

        response = self.client.delete(manage["uri"], headers={"Authorization": f"GNAP {mgmt_token}"})
        assert response.status_code == 404
        assert response.json()["error"]["description"] == "token not found"
        # left for the TTL monitor
        assert self.transaction_states.count_documents({}) == 1

    def test_redirect_of_expired_transaction_is_not_found(self: Self) -> None:
        transaction_id, _ = self._start_stale_write_transaction()
        self._expire_transaction(transaction_id)
        before = self._get_transaction_doc(transaction_id)

        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 404
        assert self._get_transaction_doc(transaction_id) == before

    def test_redirect_of_expired_started_transaction_is_not_found(self: Self) -> None:
        transaction_id, _ = self._start_stale_write_transaction()
        # the bound browser comes back after the transaction expired
        self._authenticated_consent_page(transaction_id)
        self._expire_transaction(transaction_id)

        response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
        assert response.status_code == 404

    def test_redirect_of_decided_transaction_is_rejected(self: Self) -> None:
        for decision, flow_state in (("approve", FlowState.APPROVED), ("deny", FlowState.DENIED)):
            with self.subTest(decision=decision):
                transaction_id, _ = self._start_stale_write_transaction()
                csrf_token = self._authenticated_consent_page(transaction_id)
                response = self.client.post(
                    f"/interaction/consent/{transaction_id}", data={"csrf_token": csrf_token, "decision": decision}
                )
                assert response.status_code == 200
                assert self._get_transaction_doc(transaction_id)["flow_state"] == flow_state.value

                # also the bound browser
                response = self.client.get(f"/interaction/redirect/{transaction_id}", follow_redirects=False)
                assert response.status_code == 400
                assert response.json()["detail"] == "transaction is in the wrong state"

    def _start_user_code_transaction(self: Self) -> tuple[str, str]:
        """start a transaction with a user code, returns (transaction_id, user_code)"""
        transaction_id, grant_response = self._start_stale_write_transaction(start=["redirect", "user_code"])
        return transaction_id, grant_response["interact"]["user_code"]

    def test_user_code_of_expired_transaction_is_not_found(self: Self) -> None:
        transaction_id, user_code = self._start_user_code_transaction()
        self._expire_transaction(transaction_id)
        before = self._get_transaction_doc(transaction_id)

        response = self._post_user_code(user_code, ip=None)
        assert response.status_code == 404
        assert response.json()["detail"] == "transaction not found"
        assert self._get_transaction_doc(transaction_id) == before

    def test_user_code_of_unusable_transaction_is_not_found(self: Self) -> None:
        """
        a user code left on a started or decided transaction (e.g. stored by an older version) is answered as an
        unknown code
        """
        cases: dict[str, dict[str, Any]] = {
            "started": {"interaction_session_id": "other-browser"},
            "approved": {"flow_state": FlowState.APPROVED.value},
            "denied": {"flow_state": FlowState.DENIED.value},
            "finalized": {"flow_state": FlowState.FINALIZED.value},
        }
        for name, fields in cases.items():
            with self.subTest(name):
                transaction_id, user_code = self._start_user_code_transaction()
                self.transaction_states.update_one({"transaction_id": transaction_id}, {"$set": fields})

                response = self._post_user_code(user_code, ip=None)
                assert response.status_code == 404
                assert response.json()["detail"] == "transaction not found"
                assert self._get_transaction_doc(transaction_id)["user_code"] == user_code

    def test_user_code_of_pending_transaction(self: Self) -> None:
        transaction_id, user_code = self._start_user_code_transaction()
        response = self._post_user_code(user_code.upper(), ip=None)
        assert response.status_code == 303
        assert response.headers["location"] == f"http://testserver/interaction/redirect/{transaction_id}"

    def test_consent_sets_expiry_from_now(self: Self) -> None:
        transaction_id, _ = self._start_stale_write_transaction()
        csrf_token = self._authenticated_consent_page(transaction_id)
        # a stored lifetime shorter than now + transaction_state_expires_in is extended to that, not stacked on it
        self.transaction_states.update_one(
            {"transaction_id": transaction_id}, {"$set": {"expires_at": utc_now() + timedelta(seconds=30)}}
        )
        response = self.client.post(
            f"/interaction/consent/{transaction_id}", data={"csrf_token": csrf_token, "decision": "approve"}
        )
        assert response.status_code == 200
        expected = utc_now() + load_config().transaction_state_expires_in
        assert abs(self._aware(self._get_transaction_doc(transaction_id)["expires_at"]) - expected) < timedelta(
            seconds=5
        )

    def test_consent_double_submit(self: Self) -> None:
        transaction_id, as_nonce = self._start_interaction(
            finish={"method": "redirect", "uri": "https://client.example.com/callback", "nonce": "abc123"}
        )
        csrf_token = self._authenticated_consent_page(transaction_id)
        consent = {"csrf_token": csrf_token, "decision": "approve"}

        response = self.client.post(f"/interaction/consent/{transaction_id}", data=consent, follow_redirects=False)
        assert response.status_code == 303
        location = response.headers["location"]

        # the same decision again gets the same finish redirect
        response = self.client.post(f"/interaction/consent/{transaction_id}", data=consent, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == location
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.APPROVED.value

        # another decision is rejected
        response = self.client.post(
            f"/interaction/consent/{transaction_id}",
            data={"csrf_token": csrf_token, "decision": "deny"},
            follow_redirects=False,
        )
        assert response.status_code == 400
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.APPROVED.value

    def test_consent_double_submit_pushes_once(self: Self) -> None:
        transaction_id, _ = self._start_interaction(
            finish={"method": "push", "uri": "https://client.example.com/push", "nonce": "abc123"}
        )
        csrf_token = self._authenticated_consent_page(transaction_id)
        consent = {"csrf_token": csrf_token, "decision": "deny"}
        with patch("auth_server.routers.interaction.push_interaction_finish", new=AsyncMock()) as push:
            response = self.client.post(f"/interaction/consent/{transaction_id}", data=consent)
            assert response.status_code == 200
            response = self.client.post(f"/interaction/consent/{transaction_id}", data=consent)
            assert response.status_code == 200
            assert "<h1>Access denied</h1>" in response.text
            response = self.client.post(
                f"/interaction/consent/{transaction_id}", data={"csrf_token": csrf_token, "decision": "approve"}
            )
            assert response.status_code == 400
        push.assert_awaited_once()
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.DENIED.value

    def test_finalize_of_transaction_without_continue_access_token(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        self._approve_interaction(transaction_id)
        token = continue_response["access_token"]["value"]
        # a broken stored transaction
        snapshot = self._get_transaction_doc(transaction_id)
        del snapshot["continue_access_token"]

        with self._stale_continuation(snapshot):
            response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 500
        assert response.json()["error"]["description"] == (
            "stored transaction is broken, it has no continuation access token"
        )
        assert "access_token" not in response.json()
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.APPROVED.value

    def test_token_management_revoke(self: Self) -> None:
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        response = self.client.post("/transaction", json=req.dict(exclude_none=True))
        assert response.status_code == 200
        access_token = response.json()["access_token"]
        assert "manage" in access_token
        manage = access_token["manage"]
        assert manage["uri"].startswith("http://testserver/token/")
        mgmt_token = manage["access_token"]["value"]

        # wrong management token is denied
        response = self.client.delete(manage["uri"], headers={"Authorization": "GNAP wrong"})
        assert response.status_code == 401

        # rotation is not supported
        response = self.client.post(manage["uri"], headers={"Authorization": f"GNAP {mgmt_token}"})
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_rotation"

        # revoke the token
        response = self.client.delete(manage["uri"], headers={"Authorization": f"GNAP {mgmt_token}"})
        assert response.status_code == 204

        # revoking again finds nothing
        response = self.client.delete(manage["uri"], headers={"Authorization": f"GNAP {mgmt_token}"})
        assert response.status_code == 404

    def _bearer_token_management(self: Self) -> dict[str, Any]:
        response = self.client.post(
            "/transaction", json={"access_token": {"flags": ["bearer"]}, "client": {"key": {"proof": "test"}}}
        )
        assert response.status_code == 200
        return response.json()["access_token"]["manage"]

    def test_non_ascii_access_token_is_denied(self: Self) -> None:
        _, grant_response = self._start_stale_write_transaction()
        continue_uri = grant_response["continue"]["uri"]
        manage = self._bearer_token_management()
        # headers are decoded as latin-1, comparing a non-ASCII str must not end up as a server error
        headers = {"Authorization": "GNAP tök".encode("latin-1")}
        for method, uri, code in [
            ("POST", continue_uri, "invalid_continuation"),
            ("DELETE", continue_uri, "invalid_continuation"),
            ("DELETE", manage["uri"], "invalid_request"),
        ]:
            with self.subTest(method=method, uri=uri):
                response = self.client.request(method, uri, headers=headers)
                assert response.status_code == 401, response.text
                assert response.json()["error"]["code"] == code

    def test_missing_stored_token_matches_nothing(self: Self) -> None:
        _, grant_response = self._start_stale_write_transaction()
        continue_uri = grant_response["continue"]["uri"]
        manage = self._bearer_token_management()
        self.transaction_states.update_many(
            {}, {"$unset": {"continue_access_token": "", "token_management_access_token": ""}}
        )
        headers = {"Authorization": "GNAP None"}
        for method, uri in [("POST", continue_uri), ("DELETE", continue_uri), ("DELETE", manage["uri"])]:
            with self.subTest(method=method, uri=uri):
                response = self.client.request(method, uri, headers=headers)
                assert response.status_code == 401, response.text

    def test_token_management_requires_gnap_authorization(self: Self) -> None:
        manage = self._bearer_token_management()
        mgmt_token = manage["access_token"]["value"]
        cases: list[dict[str, str]] = [
            {"Authorization": f"Bearer {mgmt_token}"},
            {"Authorization": f"GNAPx {mgmt_token}"},
            {"Authorization": "GNAP "},
            {"Authorization": "GNAP"},
            {},
        ]
        for headers in cases:
            with self.subTest(headers=headers):
                response = self.client.delete(manage["uri"], headers=headers)
                assert response.status_code == 401
                assert response.json()["error"] == {
                    "code": "invalid_request",
                    "description": "missing token management access token",
                }

    def test_authorization_scheme_is_case_insensitive(self: Self) -> None:
        _, grant_response = self._start_stale_write_transaction()
        continue_uri = grant_response["continue"]["uri"]
        token = grant_response["continue"]["access_token"]["value"]
        # poll, with the transaction looked up by reference and by the token itself
        response = self.client.post(continue_uri, json={}, headers={"Authorization": f"gnap {token}"})
        assert response.status_code == 200, response.text
        token = response.json()["continue"]["access_token"]["value"]
        response = self.client.post("/continue", json={}, headers={"Authorization": f"gnap {token}"})
        assert response.status_code == 200, response.text
        token = response.json()["continue"]["access_token"]["value"]
        response = self.client.delete(continue_uri, headers={"Authorization": f"gnap {token}"})
        assert response.status_code == 204, response.text

        manage = self._bearer_token_management()
        headers = {"Authorization": f"gnap {manage['access_token']['value']}"}
        response = self.client.delete(manage["uri"], headers=headers)
        assert response.status_code == 204, response.text

    def test_mtls_continuation_proof_failure_is_invalid_client(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )
        response = self.client.post(
            "/transaction", json=req.dict(exclude_none=True), headers={"Client-Cert": self.client_cert_str}
        )
        assert response.status_code == 200, response.text
        continue_uri = response.json()["continue"]["uri"]
        authorization = {"Authorization": f"GNAP {response.json()['continue']['access_token']['value']}"}
        transaction_id = response.json()["interact"]["redirect"].split("http://testserver/interaction/redirect/")[1]
        _, other_cert = create_cert(common_name="other.example.com")
        other_cert_header = {**authorization, "Client-Cert": serialize_certificate(cert=other_cert)}

        def assert_invalid_client(response: httpx.Response, status_code: int) -> None:
            assert response.status_code == status_code, response.text
            assert response.json()["error"]["code"] == "invalid_client"

        # pending
        assert_invalid_client(self.client.post(continue_uri, json={}, headers=authorization), 400)
        assert_invalid_client(self.client.post(continue_uri, json={}, headers=other_cert_header), 401)
        # revocation
        assert_invalid_client(self.client.delete(continue_uri, headers=authorization), 400)
        assert_invalid_client(self.client.delete(continue_uri, headers=other_cert_header), 401)

        self._approve_interaction(transaction_id)
        assert_invalid_client(self.client.post(continue_uri, json={}, headers=authorization), 400)
        assert_invalid_client(self.client.post(continue_uri, json={}, headers=other_cert_header), 401)
        # the failed requests did not use up the grant
        response = self.client.post(
            continue_uri, json={}, headers={**authorization, "Client-Cert": self.client_cert_str}
        )
        assert response.status_code == 200, response.text

    def test_transaction_interaction_flow_requires_interaction(self: Self) -> None:
        # a grant request without an interaction request must not be approved by the interaction flow,
        # as the flow has no resource owner authentication to base the approval on
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "request_denied"

    def test_transaction_mtls_continue(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.MTLS), cert=self.client_cert_str)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )
        client_header = {"Client-Cert": self.client_cert_str}
        response = self.client.post("/transaction", json=req.dict(exclude_none=True), headers=client_header)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None

        # do continue request before interaction is done
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        client_header = {"Client-Cert": self.client_cert_str, "Authorization": authorization_header}
        response = self.client.post(continue_response["uri"], json={}, headers=client_header)
        # expect the same continue response as the first time, but with a rotated continuation access token
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None
        # the continue access token is rotated on every poll, so update the header used for the next request
        client_header["Authorization"] = f"GNAP {continue_response['access_token']['value']}"

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

        # continue request after interaction is completed
        response = self.client.post(continue_response["uri"], json={}, headers=client_header)

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.INTERACTION
        assert claims["aud"] == "some_audience"
        assert claims["saml_issuer"] == "https://idp.example.com"
        assert claims["saml_eppn"] == "test@example.com"

    def test_transaction_jws_continue(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)

        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        _jws = jws.JWS(payload=req.json(exclude_unset=True))
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        content = _jws.serialize(compact=True)

        client_header = {"Content-Type": "application/jose+json"}
        response = self.client.post("/transaction", content=content, headers=client_header)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

        # continue request after interaction is completed
        jws_header["uri"] = continue_response["uri"]
        jws_header["created"] = int(utc_now().timestamp())
        # calculate ath header value
        access_token_hash = hash_with(SHA256(), continue_response["access_token"]["value"].encode())
        jws_header["ath"] = base64.urlsafe_b64encode(access_token_hash).decode("ascii").rstrip("=")
        _jws = jws.JWS(payload="{}")
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        continue_data = _jws.serialize(compact=True)
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        client_header["Authorization"] = authorization_header
        response = self.client.post(continue_response["uri"], content=continue_data, headers=client_header)

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.INTERACTION
        assert claims["aud"] == "some_audience"
        assert claims["saml_issuer"] == "https://idp.example.com"
        assert claims["saml_eppn"] == "test@example.com"

    def _jws_interaction_grant(
        self: Self, bearer: bool = True
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
        """Start a pending JWS grant, return the continue object, the JWS header and the request headers."""
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER] if bearer else None)],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        _jws = jws.JWS(payload=req.json(exclude_unset=True))
        _jws.add_signature(key=self.client_jwk, protected=json.dumps(jws_header))
        client_header = {"Content-Type": "application/jose+json"}
        response = self.client.post("/transaction", content=_jws.serialize(compact=True), headers=client_header)
        assert response.status_code == 200
        return response.json()["continue"], jws_header, client_header

    def _jws_continue_delete(
        self: Self,
        continue_response: dict[str, Any],
        jws_header: dict[str, Any],
        client_header: dict[str, str],
        htm: str,
        key: jwk.JWK | None = None,
    ) -> httpx.Response:
        # DELETE has no content: the client sends an attached JWS with an empty payload
        jws_header = {**jws_header, "htm": htm, "uri": continue_response["uri"], "created": int(utc_now().timestamp())}
        access_token_hash = hash_with(SHA256(), continue_response["access_token"]["value"].encode())
        jws_header["ath"] = base64.urlsafe_b64encode(access_token_hash).decode("ascii").rstrip("=")
        _jws = jws.JWS(payload=b"")
        _jws.add_signature(key=key or self.client_jwk, protected=json.dumps(jws_header))
        headers = {**client_header, "Authorization": f"GNAP {continue_response['access_token']['value']}"}
        return self.client.request(
            "DELETE", continue_response["uri"], content=_jws.serialize(compact=True), headers=headers
        )

    def test_transaction_jws_continue_revoke(self: Self) -> None:
        continue_response, jws_header, client_header = self._jws_interaction_grant()

        response = self._jws_continue_delete(continue_response, jws_header, client_header, htm="DELETE")
        assert response.status_code == 204

        # the grant is gone
        response = self._jws_continue_delete(continue_response, jws_header, client_header, htm="DELETE")
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "invalid_continuation"

    def _assert_empty_body_polling(
        self: Self,
        grant_response: dict[str, Any],
        poll: Callable[..., httpx.Response],
    ) -> None:
        """Poll a grant without any content, before and after the interaction is completed."""
        continue_response = grant_response["continue"]
        transaction_id = grant_response["interact"]["redirect"].split("http://testserver/interaction/redirect/")[1]
        first_token = continue_response["access_token"]["value"]

        # the proof is checked also without content, a failed poll does not rotate the token
        other_key = jwk.JWK.generate(kid=self.client_jwk.key_id, kty="EC", crv="P-256")
        response = poll(continue_response, other_key)
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self._get_transaction_doc(transaction_id)["continue_access_token"] == first_token

        # the proof is bound to the access token it polls with (ath), the uri alone may not identify the grant
        response = poll(continue_response, self.client_jwk, ath_token="another-token")
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self._get_transaction_doc(transaction_id)["continue_access_token"] == first_token

        # a proof older than the max age is not accepted, the same poll with a fresh one is (below)
        stale = load_config().proof_jws_max_age + timedelta(minutes=1)
        response = poll(continue_response, self.client_jwk, age=stale)
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self._get_transaction_doc(transaction_id)["continue_access_token"] == first_token

        # pending
        response = poll(continue_response, self.client_jwk)
        assert response.status_code == 200, response.text
        assert "access_token" not in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["access_token"]["value"] != first_token

        # a proof made for the rotated token is not valid with the new one
        response = poll(continue_response, self.client_jwk, ath_token=first_token)
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"

        # approved
        self._approve_interaction(transaction_id)
        # the approved grant is continued on another code path, the proof must be checked there too
        response = poll(continue_response, other_key)
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.APPROVED.value
        response = poll(continue_response, self.client_jwk, ath_token=first_token)
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.APPROVED.value
        response = poll(continue_response, self.client_jwk, age=stale)
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.APPROVED.value

        response = poll(continue_response, self.client_jwk)
        assert response.status_code == 200, response.text
        assert response.json()["access_token"]["value"]
        assert self._get_transaction_doc(transaction_id)["flow_state"] == FlowState.FINALIZED.value

    def test_transaction_jws_continue_empty_body_polling(self: Self) -> None:
        self._interaction_config()
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWS), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )
        _jws = jws.JWS(payload=req.model_dump_json(exclude_unset=True))
        _jws.add_signature(key=self.client_jwk, protected=json.dumps(jws_header))
        response = self.client.post(
            "/transaction", content=_jws.serialize(compact=True), headers={"Content-Type": "application/jose+json"}
        )
        assert response.status_code == 200, response.text

        def poll(
            continue_response: dict[str, Any], key: jwk.JWK, ath_token: str | None = None, age: timedelta = timedelta()
        ) -> httpx.Response:
            token = continue_response["access_token"]["value"]
            poll_header = {
                **jws_header,
                "uri": continue_response["uri"],
                "created": int((utc_now() - age).timestamp()),
                "ath": base64.urlsafe_b64encode(hash_with(SHA256(), (ath_token or token).encode()))
                .decode("ascii")
                .rstrip("="),
            }
            # an attached JWS with an empty payload, there is no continue request
            poll_jws = jws.JWS(payload=b"")
            poll_jws.add_signature(key=key, protected=json.dumps(poll_header))
            return self.client.post(
                continue_response["uri"],
                content=poll_jws.serialize(compact=True),
                headers={"Content-Type": "application/jose+json", "Authorization": f"GNAP {token}"},
            )

        self._assert_empty_body_polling(response.json(), poll)

    @staticmethod
    def _detached_jws(payload: bytes, header: dict[str, Any], key: jwk.JWK) -> str:
        _jws = jws.JWS(payload=payload)
        _jws.add_signature(key=key, protected=json.dumps(header))
        protected, _, signature = _jws.serialize(compact=True).split(".")
        return f"{protected}.{base64url_encode(hash_with(SHA256(), payload))}.{signature}"

    def test_transaction_jwsd_continue_empty_body_polling(self: Self) -> None:
        self._interaction_config()
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)
        jws_header = {
            "typ": SupportedJWSType.JWSD,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )

        payload = req.model_dump_json(exclude_unset=True).encode()
        response = self.client.post(
            "/transaction",
            content=payload,
            headers={
                "Content-Type": "application/json",
                "Detached-JWS": self._detached_jws(payload, jws_header, self.client_jwk),
            },
        )
        assert response.status_code == 200, response.text

        def poll(
            continue_response: dict[str, Any], key: jwk.JWK, ath_token: str | None = None, age: timedelta = timedelta()
        ) -> httpx.Response:
            token = continue_response["access_token"]["value"]
            poll_header = {
                **jws_header,
                "uri": continue_response["uri"],
                "created": int((utc_now() - age).timestamp()),
                "ath": base64.urlsafe_b64encode(hash_with(SHA256(), (ath_token or token).encode()))
                .decode("ascii")
                .rstrip("="),
            }
            # no content, the detached JWS is over an empty payload
            return self.client.post(
                continue_response["uri"],
                headers={"Detached-JWS": self._detached_jws(b"", poll_header, key), "Authorization": f"GNAP {token}"},
            )

        self._assert_empty_body_polling(response.json(), poll)

    def test_jws_proof_with_wrong_or_missing_typ_is_rejected(self: Self) -> None:
        # typ is what separates an attached from a detached JWS proof
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        def grant(method: ProofMethod, typ: str | None) -> httpx.Response:
            header = {
                "alg": SupportedAlgorithms.ES256.value,
                "kid": self.client_jwk.key_id,
                "htm": SupportedHTTPMethods.POST.value,
                "uri": "http://testserver/transaction",
                "created": int(utc_now().timestamp()),
            }
            if typ is not None:
                header["typ"] = typ
            req = GrantRequest(
                client=Client(
                    key=Key(proof=Proof(method=method), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
                ),
                access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
                interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
            )
            payload = req.model_dump_json(exclude_unset=True).encode()
            _jws = jws.JWS(payload=payload)
            _jws.add_signature(key=self.client_jwk, protected=json.dumps(header))
            compact = _jws.serialize(compact=True)
            if method is ProofMethod.JWS:
                return self.client.post(
                    "/transaction", content=compact, headers={"Content-Type": "application/jose+json"}
                )
            protected, _, signature = compact.split(".")
            detached = f"{protected}.{base64url_encode(hash_with(SHA256(), payload))}.{signature}"
            return self.client.post(
                "/transaction", content=payload, headers={"Content-Type": "application/json", "Detached-JWS": detached}
            )

        cases = [
            (ProofMethod.JWS, SupportedJWSType.JWS, SupportedJWSType.JWSD),
            (ProofMethod.JWSD, SupportedJWSType.JWSD, SupportedJWSType.JWS),
        ]
        for method, right_typ, other_typ in cases:
            # everything but typ is the same in the accepted request
            response = grant(method, right_typ)
            assert response.status_code == 200, response.text
            for typ in (other_typ, None):
                with self.subTest(method=method, typ=typ):
                    response = grant(method, typ)
                    assert response.status_code == 400, response.text
                    assert response.json()["error"]["code"] == "invalid_client"

    def test_jws_proof_created_in_the_future(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        def grant(method: ProofMethod, ahead: timedelta, created: str | None = None) -> httpx.Response:
            header = {
                "typ": SupportedJWSType.JWS if method is ProofMethod.JWS else SupportedJWSType.JWSD,
                "alg": SupportedAlgorithms.ES256.value,
                "kid": self.client_jwk.key_id,
                "htm": SupportedHTTPMethods.POST.value,
                "uri": "http://testserver/transaction",
                "created": created or int((utc_now() + ahead).timestamp()),
            }
            req = GrantRequest(
                client=Client(
                    key=Key(proof=Proof(method=method), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
                ),
                access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
                interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
            )
            payload = req.model_dump_json(exclude_unset=True).encode()
            if method is ProofMethod.JWS:
                _jws = jws.JWS(payload=payload)
                _jws.add_signature(key=self.client_jwk, protected=json.dumps(header))
                return self.client.post(
                    "/transaction",
                    content=_jws.serialize(compact=True),
                    headers={"Content-Type": "application/jose+json"},
                )
            return self.client.post(
                "/transaction",
                content=payload,
                headers={
                    "Content-Type": "application/json",
                    "Detached-JWS": self._detached_jws(payload, header, self.client_jwk),
                },
            )

        skew = load_config().proof_jws_clock_skew
        for method in (ProofMethod.JWS, ProofMethod.JWSD):
            with self.subTest(method=method):
                # a client clock slightly ahead of the server is accepted
                response = grant(method, timedelta(seconds=10))
                assert response.status_code == 200, response.text

                response = grant(method, skew + timedelta(minutes=1))
                assert response.status_code == 400, response.text
                assert response.json()["error"]["code"] == "invalid_client"

                # a timestamp without timezone is refused, not an error in the comparison
                response = grant(method, timedelta(0), created=utc_now().replace(tzinfo=None).isoformat())
                assert response.status_code == 400, response.text
                assert response.json()["error"]["code"] == "invalid_client"

    def test_delete_continue_with_wrong_token_is_denied(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        other_transaction_id, other_grant_response = self._start_stale_write_transaction()
        continue_uri = grant_response["continue"]["uri"]
        token = grant_response["continue"]["access_token"]["value"]
        other_token = other_grant_response["continue"]["access_token"]["value"]
        before = self._get_transaction_doc(transaction_id)
        other_before = self._get_transaction_doc(other_transaction_id)

        # an unknown token, and the valid token of another transaction
        for wrong_token in ["wrong", other_token]:
            with self.subTest(token=wrong_token):
                response = self.client.delete(continue_uri, headers={"Authorization": f"GNAP {wrong_token}"})
                assert response.status_code == 401, response.text
                assert response.json()["error"] == {"code": "invalid_continuation", "description": "permission denied"}
                assert self._get_transaction_doc(transaction_id) == before
                assert self._get_transaction_doc(other_transaction_id) == other_before
        assert self.transaction_states.count_documents({}) == 2

        # the right token still revokes the grant, and only that one
        response = self.client.delete(continue_uri, headers={"Authorization": f"GNAP {token}"})
        assert response.status_code == 204, response.text
        assert self.transaction_states.find_one({"transaction_id": transaction_id}) is None
        assert self.transaction_states.count_documents({}) == 1
        assert self._get_transaction_doc(other_transaction_id) == other_before

    def test_delete_continue_with_rotated_token_is_denied(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_uri = grant_response["continue"]["uri"]
        old_token = grant_response["continue"]["access_token"]["value"]
        response = self.client.post(continue_uri, headers={"Authorization": f"GNAP {old_token}"})
        assert response.status_code == 200, response.text

        response = self.client.delete(continue_uri, headers={"Authorization": f"GNAP {old_token}"})
        assert response.status_code == 401, response.text
        assert response.json()["error"]["code"] == "invalid_continuation"
        assert self._get_transaction_doc(transaction_id)

    def test_delete_continue_without_reference_with_unknown_token_is_not_found(self: Self) -> None:
        self._start_stale_write_transaction()
        # without a reference in the uri the transaction is looked up by the token
        response = self.client.delete("/continue", headers={"Authorization": "GNAP wrong"})
        assert response.status_code == 404, response.text
        assert response.json()["error"]["code"] == "invalid_continuation"
        assert self.transaction_states.count_documents({}) == 1

    def test_delete_continue_requires_gnap_authorization(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_uri = grant_response["continue"]["uri"]
        token = grant_response["continue"]["access_token"]["value"]
        cases: list[dict[str, str]] = [
            {"Authorization": f"Bearer {token}"},
            {"Authorization": f"GNAPx {token}"},
            {"Authorization": "GNAP "},
            {"Authorization": "GNAP"},
            {},
        ]
        for headers in cases:
            with self.subTest(headers=headers):
                response = self.client.delete(continue_uri, headers=headers)
                assert response.status_code == 401, response.text
                assert response.json()["error"] == {
                    "code": "invalid_continuation",
                    "description": "missing continuation access token",
                }
                assert self._get_transaction_doc(transaction_id)

    def test_delete_continue_jws_with_wrong_key_is_denied(self: Self) -> None:
        continue_response, jws_header, client_header = self._jws_interaction_grant()
        before = self.transaction_states.find_one({})
        # same kid as the registered key, only the signature differs
        other_key = jwk.JWK.generate(kid=self.client_jwk.key_id, kty="EC", crv="P-256")

        response = self._jws_continue_delete(continue_response, jws_header, client_header, htm="DELETE", key=other_key)
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self.transaction_states.find_one({}) == before

        response = self._jws_continue_delete(continue_response, jws_header, client_header, htm="DELETE")
        assert response.status_code == 204, response.text
        assert self.transaction_states.count_documents({}) == 0

    def test_delete_continue_jwsd_with_wrong_key_is_denied(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)
        jws_header = {
            "typ": SupportedJWSType.JWSD,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }
        req = GrantRequest(
            client=Client(
                key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=ECJWK(**self.client_jwk.export_public(as_dict=True)))
            ),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )
        payload = req.model_dump_json(exclude_unset=True).encode()
        response = self.client.post(
            "/transaction",
            content=payload,
            headers={
                "Content-Type": "application/json",
                "Detached-JWS": self._detached_jws(payload, jws_header, self.client_jwk),
            },
        )
        assert response.status_code == 200, response.text
        continue_response = response.json()["continue"]
        token = continue_response["access_token"]["value"]
        before = self.transaction_states.find_one({})

        def delete(key: jwk.JWK) -> httpx.Response:
            header = {
                **jws_header,
                "htm": SupportedHTTPMethods.DELETE.value,
                "uri": continue_response["uri"],
                "created": int(utc_now().timestamp()),
                "ath": base64.urlsafe_b64encode(hash_with(SHA256(), token.encode())).decode("ascii").rstrip("="),
            }
            # no content, the detached JWS is over an empty payload
            return self.client.delete(
                continue_response["uri"],
                headers={"Detached-JWS": self._detached_jws(b"", header, key), "Authorization": f"GNAP {token}"},
            )

        # same kid as the registered key, only the signature differs
        response = delete(jwk.JWK.generate(kid=self.client_jwk.key_id, kty="EC", crv="P-256"))
        assert response.status_code == 400, response.text
        assert response.json()["error"]["code"] == "invalid_client"
        assert self.transaction_states.find_one({}) == before

        response = delete(self.client_jwk)
        assert response.status_code == 204, response.text
        assert self.transaction_states.count_documents({}) == 0

    def test_continue_when_flow_is_no_longer_loaded(self: Self) -> None:
        continue_response, _, _ = self._jws_interaction_grant()
        before = self.transaction_states.find_one({})
        # the flow that handled the grant request is removed from the configuration
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self._update_app_config(config=self.config)

        headers = {"Authorization": f"GNAP {continue_response['access_token']['value']}"}
        for method in ["POST", "DELETE"]:
            with self.subTest(method=method):
                response = self.client.request(method, continue_response["uri"], headers=headers)
                assert response.status_code == 400, response.text
                assert response.json()["error"] == {
                    "code": "invalid_request",
                    "description": "requested flow not loaded",
                }
                assert self.transaction_states.find_one({}) == before

    def test_delete_continue_when_database_disappears(self: Self) -> None:
        transaction_id, grant_response = self._start_stale_write_transaction()
        continue_response = grant_response["continue"]
        before = self._get_transaction_doc(transaction_id)
        calls = 0

        async def database_gone_after_load() -> TransactionStateDB | None:
            nonlocal calls
            calls += 1
            if calls == 1:
                return await get_transaction_state_db()
            return None

        with patch("auth_server.routers.root.get_transaction_state_db", database_gone_after_load):
            response = self.client.delete(
                continue_response["uri"],
                headers={"Authorization": f"GNAP {continue_response['access_token']['value']}"},
            )
        assert response.status_code == 500, response.text
        assert response.json()["error"] == {"code": "request_denied", "description": "could not complete the request"}
        assert calls == 2
        assert self._get_transaction_doc(transaction_id) == before

    def test_no_token_management_without_database(self: Self) -> None:
        del self.config["mongo_uri"]
        self._update_app_config(config=self.config)

        response = self.client.post(
            "/transaction", json={"access_token": {"flags": ["bearer"]}, "client": {"key": {"proof": "test"}}}
        )
        assert response.status_code == 200, response.text
        # a token is issued, but it can not be managed as the transaction is not saved
        access_token = response.json()["access_token"]
        assert self._get_access_token_claims(access_token=access_token, client=self.client)["auth_source"] == "test"
        assert "manage" not in access_token

        headers = {"Authorization": "GNAP token"}
        for method, uri, description in [
            ("DELETE", "/token/reference", "token management not supported"),
            ("DELETE", "/continue/reference", "continuation not supported"),
            ("POST", "/continue/reference", "continuation not supported"),
        ]:
            with self.subTest(method=method, uri=uri):
                response = self.client.request(method, uri, headers=headers)
                assert response.status_code == 400, response.text
                assert response.json()["error"] == {"code": "invalid_request", "description": description}

    def test_transaction_jws_continue_revoke_htm_mismatch(self: Self) -> None:
        continue_response, jws_header, client_header = self._jws_interaction_grant()

        # a JWS made for POST must not be accepted for a DELETE request
        response = self._jws_continue_delete(continue_response, jws_header, client_header, htm="POST")
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_client"

    def test_transaction_jws_continue_redirect_finish(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)

        client_nonce = "client_nonce"
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWS), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(
                start=[StartInteractionMethod.REDIRECT],
                finish=FinishInteraction(
                    method=FinishInteractionMethod.REDIRECT,
                    uri="https://example.com/redirect",
                    nonce=client_nonce,
                ),
            ),
        )
        transaction_url = "http://testserver/transaction"
        jws_header = {
            "typ": SupportedJWSType.JWS,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": transaction_url,
            "created": int(utc_now().timestamp()),
        }
        _jws = jws.JWS(payload=req.json(exclude_unset=True))
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        content = _jws.serialize(compact=True)

        client_header = {"Content-Type": "application/jose+json"}
        response = self.client.post("/transaction", content=content, headers=client_header)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue") is True
        assert continue_response["access_token"]["value"] is not None

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]
        as_nonce = interaction_response["finish"]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 303

        # "receive" redirect back to our endpoint and pick out hash and interact_ref
        urlparsed_redirect_location = urlparse(response.headers["location"])
        qs = parse_qs(urlparsed_redirect_location.query)
        interact_hash = qs["hash"][0]
        interact_ref = qs["interact_ref"][0]

        # verify hash
        hash_alg = get_hash_by_name(hash_name=HashMethod.SHA_256.value)  # defaults to SHA256
        plaintext = f"{client_nonce}\n{as_nonce}\n{interact_ref}\n{transaction_url}".encode(encoding="ascii")
        hash_res = hash_with(hash_alg, plaintext)
        assert base64.urlsafe_b64encode(hash_res).decode(encoding="ascii").rstrip("=") == interact_hash

        # continue request after interaction is completed
        jws_header["uri"] = continue_response["uri"]
        jws_header["created"] = int(utc_now().timestamp())
        # calculate ath header value
        access_token_hash = hash_with(SHA256(), continue_response["access_token"]["value"].encode())
        jws_header["ath"] = base64.urlsafe_b64encode(access_token_hash).decode("ascii").rstrip("=")
        # create jws from continue request
        _jws = jws.JWS(payload=ContinueRequest(interact_ref=interact_ref).json(exclude_unset=True))
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        continue_data = _jws.serialize(compact=True)
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        client_header["Authorization"] = authorization_header
        response = self.client.post(continue_response["uri"], content=continue_data, headers=client_header)

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.INTERACTION
        assert claims["aud"] == "some_audience"
        assert claims["saml_issuer"] == "https://idp.example.com"
        assert claims["saml_eppn"] == "test@example.com"

    def test_transaction_jwsd_continue(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["InteractionFlow"])
        self._update_app_config(config=self.config)

        client_key_dict = self.client_jwk.export_public(as_dict=True)
        client_jwk = ECJWK(**client_key_dict)

        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.JWSD), jwk=client_jwk)),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
            interact=InteractionRequest(start=[StartInteractionMethod.REDIRECT]),
        )
        jws_header = {
            "typ": SupportedJWSType.JWSD,
            "alg": SupportedAlgorithms.ES256.value,
            "kid": self.client_jwk.key_id,
            "htm": SupportedHTTPMethods.POST.value,
            "uri": "http://testserver/transaction",
            "created": int(utc_now().timestamp()),
        }

        payload = req.model_dump_json(exclude_unset=True)

        # create a hash of payload to send in payload place
        payload_digest = hash_with(SHA256(), payload.encode())
        payload_hash = base64url_encode(payload_digest)

        _jws = jws.JWS(payload=payload)
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        data = _jws.serialize(compact=True)

        # Remove payload from serialized jws
        header, _, signature = data.split(".")
        client_header = {"Content-Type": "application/json", "Detached-JWS": f"{header}.{payload_hash}.{signature}"}

        response = self.client.post(
            "/transaction", content=req.model_dump_json(exclude_unset=True), headers=client_header
        )
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

        # continue request after interaction is completed
        jws_header["uri"] = continue_response["uri"]
        jws_header["created"] = int(utc_now().timestamp())
        # calculate ath header value
        access_token_hash = hash_with(SHA256(), continue_response["access_token"]["value"].encode())
        jws_header["ath"] = base64.urlsafe_b64encode(access_token_hash).decode("ascii").rstrip("=")
        # create hash of empty payload to send in payload place
        payload = "{}"
        payload_digest = hash_with(SHA256(), payload.encode())
        payload_hash = base64url_encode(payload_digest)
        _jws = jws.JWS(payload=payload)
        _jws.add_signature(
            key=self.client_jwk,
            protected=json.dumps(jws_header),
        )
        continue_data = _jws.serialize(compact=True)

        # Remove payload from serialized jws
        continue_header, _, continue_signature = continue_data.split(".")
        client_header = {
            "Content-Type": "application/json",
            "Detached-JWS": f"{continue_header}.{payload_hash}.{continue_signature}",
        }

        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        client_header["Authorization"] = authorization_header
        response = self.client.post(continue_response["uri"], content=payload, headers=client_header)

        assert response.status_code == 200
        assert "access_token" in response.json()
        access_token = response.json()["access_token"]
        assert AccessTokenFlags.BEARER.value in access_token["flags"]

        # Verify token and check claims
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.INTERACTION
        assert claims["aud"] == "some_audience"
        assert claims["saml_issuer"] == "https://idp.example.com"
        assert claims["saml_eppn"] == "test@example.com"

    def test_subject_request_response(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"]},
            "subject": {"assertion_formats": ["saml2"]},
        }

        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200

        # continue response with no continue reference in uri
        assert "continue" in response.json()
        continue_response = response.json()["continue"]
        assert continue_response["uri"].startswith("http://testserver/continue/") is True
        assert continue_response["access_token"]["value"] is not None

        # do interaction
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # check redirect to SAML SP
        response = self.client.get(interaction_response["redirect"], follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("http://testserver/saml2/sp/authn/")

        # fake a completed SAML authentication
        self._fake_saml_authentication(transaction_id=transaction_id)

        # complete interaction
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 200
        assert "<h1>Interaction finished</h1>" in response.text

        # continue request after interaction is completed
        authorization_header = f"GNAP {continue_response['access_token']['value']}"
        response = self.client.post(continue_response["uri"], json={}, headers={"Authorization": authorization_header})

        assert response.status_code == 200
        assert "subject" in response.json()
        subject = response.json()["subject"]
        assert subject["assertions"][0]["format"] == "saml2"
        assertion = json.loads(subject["assertions"][0]["value"])
        assert assertion["issuer"] == "https://idp.example.com"
        assert assertion["attributes"]["eduPersonPrincipalName"] == "test@example.com"

    def test_interaction_finish_redirect_uses_303(self: Self) -> None:
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {
                "start": ["redirect"],
                "finish": {"method": "redirect", "uri": "https://client.example.com/callback", "nonce": "abc123"},
            },
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        interaction_response = response.json()["interact"]
        as_nonce = interaction_response["finish"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]

        # fake a completed SAML authentication, then complete the interaction
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self._do_consent(transaction_id=transaction_id)

        # RFC 9635 requires 303 for the interaction finish redirect
        assert response.status_code == 303
        location = response.headers["location"]
        assert location.startswith("https://client.example.com/callback?")

        query = parse_qs(urlparse(location).query)
        transaction_state = self._get_transaction_state_by_id(transaction_id)
        assert transaction_state.interaction_reference is not None
        expected_hash = get_interaction_hash(
            client_nonce="abc123",
            as_nonce=as_nonce,
            interact_ref=transaction_state.interaction_reference,
            transaction_url="http://testserver/transaction",
        )
        assert query["hash"][0] == expected_hash
        assert query["interact_ref"][0] == transaction_state.interaction_reference

    def test_interaction_finish_without_interaction_reference(self: Self) -> None:
        transaction_id, _ = self._start_interaction(
            finish={"method": "redirect", "uri": "https://client.example.com/callback", "nonce": "abc123"}
        )
        self._fake_saml_authentication(transaction_id=transaction_id)
        # the migration removes interaction references that were shared with another transaction
        self.mongo_db.conn["auth_server"]["transaction_states"].update_one(
            {"transaction_id": transaction_id}, {"$unset": {"interaction_reference": ""}}
        )
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 400
        assert self._get_transaction_state_by_id(transaction_id).flow_state is not FlowState.APPROVED

    def _start_interaction(self: Self, finish: dict[str, str]) -> tuple[str, str]:
        """start a redirect interaction, returns (transaction_id, as_nonce)"""
        self.config["auth_flows"] = json.dumps(["TestFlow"])
        self.config["pysaml2_config_path"] = str(Path(__file__).with_name("data") / "saml" / "saml2_settings.py")
        self.config["saml2_discovery_service_url"] = "https://disco.example.com/ds/"
        self._update_app_config(config=self.config)

        grant_request = {
            "access_token": {"flags": ["bearer"]},
            "client": {"key": {"proof": "test"}},
            "interact": {"start": ["redirect"], "finish": finish},
        }
        response = self.client.post("/transaction", json=grant_request)
        assert response.status_code == 200
        interaction_response = response.json()["interact"]
        transaction_id = interaction_response["redirect"].split("http://testserver/interaction/redirect/")[1]
        return transaction_id, interaction_response["finish"]

    def _expected_interaction_hash(self: Self, transaction_id: str, as_nonce: str, hash_method: HashMethod) -> str:
        transaction_state = self._get_transaction_state_by_id(transaction_id)
        assert transaction_state.interaction_reference is not None
        return get_interaction_hash(
            client_nonce="abc123",
            as_nonce=as_nonce,
            interact_ref=transaction_state.interaction_reference,
            transaction_url="http://testserver/transaction",
            hash_method=hash_method,
        )

    def test_interaction_finish_redirect_honors_hash_method(self: Self) -> None:
        for hash_method in HashMethod:
            with self.subTest(hash_method=hash_method):
                transaction_id, as_nonce = self._start_interaction(
                    finish={
                        "method": "redirect",
                        "uri": "https://client.example.com/callback",
                        "nonce": "abc123",
                        "hash_method": hash_method.value,
                    }
                )
                self._fake_saml_authentication(transaction_id=transaction_id)
                response = self._do_consent(transaction_id=transaction_id)
                assert response.status_code == 303

                query = parse_qs(urlparse(response.headers["location"]).query)
                expected_hash = self._expected_interaction_hash(transaction_id, as_nonce, hash_method)
                assert query["hash"][0] == expected_hash
                # the digest must really come from the requested algorithm
                digest_size = SUPPORTED_HASH_ALGS[hash_method].digest_size
                assert len(base64.urlsafe_b64decode(expected_hash + "=" * (-len(expected_hash) % 4))) == digest_size

    def test_interaction_finish_redirect_keeps_existing_query(self: Self) -> None:
        transaction_id, as_nonce = self._start_interaction(
            finish={
                "method": "redirect",
                "uri": "https://client.example.com/callback?session=1#frag",
                "nonce": "abc123",
            }
        )
        self._fake_saml_authentication(transaction_id=transaction_id)
        response = self._do_consent(transaction_id=transaction_id)
        assert response.status_code == 303

        location = urlparse(response.headers["location"])
        assert location.fragment == "frag"
        query = parse_qs(location.query)
        assert query["session"] == ["1"]
        assert query["hash"][0] == self._expected_interaction_hash(transaction_id, as_nonce, HashMethod.SHA_256)
        assert query["interact_ref"][0] == self._get_transaction_state_by_id(transaction_id).interaction_reference

    def test_interaction_finish_push_honors_hash_method(self: Self) -> None:
        for hash_method in HashMethod:
            with self.subTest(hash_method=hash_method):
                transaction_id, as_nonce = self._start_interaction(
                    finish={
                        "method": "push",
                        "uri": "https://client.example.com/push",
                        "nonce": "abc123",
                        "hash_method": hash_method.value,
                    }
                )
                self._fake_saml_authentication(transaction_id=transaction_id)
                with patch("auth_server.routers.interaction.push_interaction_finish", new=AsyncMock()) as push:
                    response = self._do_consent(transaction_id=transaction_id)
                assert response.status_code == 200
                push.assert_awaited_once()
                assert push.await_args is not None  # please mypy
                assert push.await_args.kwargs["interaction_hash"] == self._expected_interaction_hash(
                    transaction_id, as_nonce, hash_method
                )

    def test_every_hash_method_is_supported(self: Self) -> None:
        assert set(SUPPORTED_HASH_ALGS) == set(HashMethod)
        for hash_method in HashMethod:
            assert get_hash_by_name(hash_method.value) is SUPPORTED_HASH_ALGS[hash_method]
        with self.assertRaises(NotImplementedError):
            get_hash_by_name("md5")

    def test_transaction_discovery(self: Self) -> None:
        response = self.client.options("/transaction")
        assert response.status_code == 200
        body = response.json()
        assert body["grant_request_endpoint"] == "http://testserver/transaction"
        assert body["interaction_start_modes_supported"] == ["redirect", "user_code", "user_code_uri"]
        assert body["interaction_finish_methods_supported"] == ["redirect", "push"]
        assert body["key_proofs_supported"] == ["mtls", "jws", "jwsd", "httpsig"]
        assert body["assertion_formats_supported"] == ["saml2"]
        assert body["key_rotation_supported"] is False

    def test_gnap_error_response_format(self: Self) -> None:
        # unauthenticated continuation request must return a GNAP error object
        response = self.client.post("/continue", json={})
        assert response.status_code == 401
        error = response.json()["error"]
        assert error["code"] == "invalid_continuation"
        assert "description" in error
        assert response.headers["cache-control"] == "no-store"


class TestJOSEPreparer(IsolatedAsyncioTestCase):
    """Unit tests for JOSEPreparer._prepare_jose_message that don't go through TestClient.

    TestClient/httpx always deliver the request body as a single ASGI message, so it can't
    exercise the two-message (body + trailing empty message with more_body=True) sequence
    real ASGI servers use. Drive _prepare_jose_message directly with a scripted receive.
    """

    async def test_more_body_cleared_after_trailing_message(self: Self) -> None:
        client_jwk = jwk.JWK.generate(kid="default", kty="EC", crv="P-256")
        _jws = jws.JWS(payload=json.dumps({"hello": "world"}))
        _jws.add_signature(key=client_jwk, protected=json.dumps({"alg": "ES256"}))
        body = _jws.serialize(compact=True).encode("utf-8")

        messages: list[Message] = [
            {"type": "http.request", "body": body, "more_body": True},
            {"type": "http.request", "body": b"", "more_body": False},
        ]

        async def scripted_receive() -> Message:
            return messages.pop(0)

        preparer = JOSEPreparer(app=AsyncMock())
        preparer.receive = scripted_receive
        scope: dict[str, Any] = {"headers": [], "state": {}}

        message = await scripted_receive()
        error_response = await preparer._prepare_jose_message(scope, message)

        assert error_response is None
        # the trailing message was consumed, and the buffered message must no longer
        # advertise more body - the full payload is already in message["body"]
        assert message.get("more_body") is False
        assert message["body"] == json.dumps({"hello": "world"}).encode("utf-8")
        assert messages == []  # trailing message was drained


class TestClientDisplaySummary(TestCase):
    @staticmethod
    def _state(client: str | Client) -> TestState:
        return TestState(
            grant_request=GrantRequest(access_token=AccessTokenRequest(), client=client), flow_name="TestFlow"
        )

    @staticmethod
    def _client(display: Display | None) -> Client:
        return Client(key=Key(proof=Proof(method=ProofMethod.TEST)), display=display)

    def test_safe_https_uri(self: Self) -> None:
        for uri, expected in [
            ("https://app.example.com/path?q=1#f", "https://app.example.com/path?q=1#f"),
            ("HTTPS://App.Example.COM/Path", "https://app.example.com/Path"),
            ("https://app.example.com:8443/", "https://app.example.com:8443/"),
            ("https://\u0435duid.se/", f"https://{'\u0435duid.se'.encode('idna').decode('ascii')}/"),
            ("https://[::1]:8443/", "https://[::1]:8443/"),
        ]:
            with self.subTest(uri=uri):
                assert _safe_https_uri(uri) == expected
        for unsafe_uri in [
            None,
            "",
            "http://app.example.com",
            "javascript:alert(1)",
            "https://",
            "https://user:pass@app.example.com",
            "https://user@app.example.com",
            "//app.example.com",
            "https://app.example.com/ path",
            "https://app.example.com/\x00",
            "https://app.example.com\\@evil.example/",
            "https:\\\\evil.example",
            "https://evil%2ecom/",
            "https://app.example.com%2f@evil.example/",
            "https://fa\u00df.example/",
            "https://FA\u00df.example/",
            "https://\u03c2.example/",
            "https://a\u200db.example/",
            "https://a\u200cb.example/",
            "https://app.example.com/\\path",
            # nameprep maps fullwidth characters to ASCII uri delimiters
            "https://attacker.example\uff3c.sunet.se/logo.png",
            "https://attacker.example\uff05.sunet.se/logo.png",
            "https://attacker.example\uff05252e.sunet.se/",
            "https://app.example.com:99999/",
            "https://app.example.com:port/",
            "https://[invalid",
            f"https://{'a' * 64}.example.com/",
            f"https://app.example.com/{'a' * MAX_CLIENT_URI_LENGTH}",
        ]:
            with self.subTest(uri=unsafe_uri):
                assert _safe_https_uri(unsafe_uri) is None

    def test_logo_domain_allowed(self: Self) -> None:
        wildcard = ["*.sunet.se"]
        assert _logo_domain_allowed("cdn.sunet.se", wildcard) is True
        assert _logo_domain_allowed("a.b.sunet.se", wildcard) is True
        assert _logo_domain_allowed("sunet.se", wildcard) is False
        assert _logo_domain_allowed("evilsunet.se", wildcard) is False
        assert _logo_domain_allowed("sunet.se.evil.com", wildcard) is False
        default = ["sunet.se", "*.sunet.se"]
        assert _logo_domain_allowed("sunet.se", default) is True
        assert _logo_domain_allowed("cdn.sunet.se", default) is True
        assert _logo_domain_allowed("evilsunet.se", default) is False
        assert _logo_domain_allowed("sunet.se.evil.com", default) is False
        exact = ["app.example.com"]
        assert _logo_domain_allowed("app.example.com", exact) is True
        assert _logo_domain_allowed("cdn.app.example.com", exact) is False
        assert _logo_domain_allowed("example.com", exact) is False
        assert _logo_domain_allowed("cdn.sunet.se", []) is False
        # hosts that are not plain DNS names after IDNA encoding never match
        assert _logo_domain_allowed("attacker.example\uff3c.sunet.se", default) is False
        assert _logo_domain_allowed("attacker.example\\.sunet.se", default) is False
        assert _logo_domain_allowed("attacker.example%.sunet.se", default) is False
        # config entries are normalized
        assert _logo_domain_allowed("cdn.sunet.se", ["*.SUNET.se"]) is True
        idn_host = "\u0435duid.se".encode("idna").decode("ascii")
        assert _logo_domain_allowed(idn_host, ["\u0435duid.se"]) is True

    def test_logo_allowlist_in_summary(self: Self) -> None:
        client = self._client(Display(logo_uri="https://CDN.Sunet.SE:8443/logo.png"))
        summary = _client_display_summary(self._state(client=client), logo_allowed_domains=["*.sunet.se"])
        assert summary is not None
        assert summary.logo_uri == "https://cdn.sunet.se:8443/logo.png"
        assert _client_display_summary(self._state(client=client), logo_allowed_domains=[]) is None
        assert _client_display_summary(self._state(client=client), logo_allowed_domains=["sunet.se"]) is None

    def test_string_client(self: Self) -> None:
        assert _client_display_summary(self._state(client="some_client_reference")) is None

    def test_no_display(self: Self) -> None:
        assert _client_display_summary(self._state(client=self._client(None))) is None

    def test_all_none_display(self: Self) -> None:
        assert _client_display_summary(self._state(client=self._client(Display()))) is None

    def test_only_unsafe_values(self: Self) -> None:
        client = self._client(
            Display(name="\u202e\u0000 ", uri="javascript:alert(1)", logo_uri="http://app.example.com/l.png")
        )
        assert _client_display_summary(self._state(client=client), logo_allowed_domains=["*.example.com"]) is None

    def test_name_truncated(self: Self) -> None:
        summary = _client_display_summary(self._state(client=self._client(Display(name="a" * 150))))
        assert summary is not None
        assert summary.name == "a" * MAX_CLIENT_NAME_LENGTH + "\u2026"

    def test_name_truncation_does_not_split_sequences(self: Self) -> None:
        # x has no precomposed form with these marks, the cut lands between the two marks
        name = "a" * (MAX_CLIENT_NAME_LENGTH - 2) + "x\u0301\u0302" + "b" * 10
        summary = _client_display_summary(self._state(client=self._client(Display(name=name))))
        assert summary is not None
        assert summary.name == "a" * (MAX_CLIENT_NAME_LENGTH - 2) + "x\u2026"

    def test_name_control_characters_stripped(self: Self) -> None:
        client = self._client(Display(name="  Example\u202eppA\u0000\u200b\n App  "))
        summary = _client_display_summary(self._state(client=client))
        assert summary is not None
        assert summary.name == "ExampleppA App"

    def test_name_nfc_normalized(self: Self) -> None:
        summary = _client_display_summary(self._state(client=self._client(Display(name="Cafe\u0301"))))
        assert summary is not None
        assert summary.name == "Caf\u00e9"

    def test_zalgo_name_capped(self: Self) -> None:
        zalgo = "Z" + "\u0336\u0337\u0338\u0339\u033a" * 4 + "algo"
        summary = _client_display_summary(self._state(client=self._client(Display(name=zalgo))))
        assert summary is not None
        # NFC reorders the marks, only their number is stable
        assert summary.name is not None
        assert summary.name.startswith("Z")
        assert summary.name.endswith("algo")
        assert len(summary.name) == len("Z") + MAX_COMBINING_MARKS + len("algo")

    def test_combining_mark_cap(self: Self) -> None:
        name = "x\u0301\u0302\u0303\u0304\u0305y"
        summary = _client_display_summary(self._state(client=self._client(Display(name=name))))
        assert summary is not None
        assert summary.name == "x\u0301\u0302\u0303\u0304y"

    def test_name_keeps_zwnj(self: Self) -> None:
        # persian, the zero width non-joiner is part of the spelling
        name = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"
        summary = _client_display_summary(self._state(client=self._client(Display(name=name))))
        assert summary is not None
        assert summary.name == name

    def test_name_keeps_zwj_emoji(self: Self) -> None:
        family = "\U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466"
        summary = _client_display_summary(self._state(client=self._client(Display(name=f"App {family}"))))
        assert summary is not None
        assert summary.name == f"App {family}"

    def test_name_bidi_controls_stripped(self: Self) -> None:
        name = "\u202aA\u202bp\u202cp\u202d \u202eX\u2066Y\u2067Z\u2068W\u2069"
        summary = _client_display_summary(self._state(client=self._client(Display(name=name))))
        assert summary is not None
        assert summary.name == "App XYZW"

    def test_name_truncation_does_not_split_flag(self: Self) -> None:
        # the swedish flag is two regional indicators, the cut lands between them
        name = "a" * (MAX_CLIENT_NAME_LENGTH - 1) + "\U0001f1f8\U0001f1ea" + "b"
        summary = _client_display_summary(self._state(client=self._client(Display(name=name))))
        assert summary is not None
        assert summary.name == "a" * (MAX_CLIENT_NAME_LENGTH - 1) + "\u2026"

        # complete flags before the cut are kept
        name = "a" * (MAX_CLIENT_NAME_LENGTH - 4) + "\U0001f1f8\U0001f1ea" * 2 + "b"
        summary = _client_display_summary(self._state(client=self._client(Display(name=name))))
        assert summary is not None
        assert summary.name == "a" * (MAX_CLIENT_NAME_LENGTH - 4) + "\U0001f1f8\U0001f1ea" * 2 + "\u2026"

        name = "a" * (MAX_CLIENT_NAME_LENGTH - 3) + "\U0001f1f8\U0001f1ea" * 2 + "b"
        summary = _client_display_summary(self._state(client=self._client(Display(name=name))))
        assert summary is not None
        assert summary.name == "a" * (MAX_CLIENT_NAME_LENGTH - 3) + "\U0001f1f8\U0001f1ea" + "\u2026"

    def test_uri_host_and_logo(self: Self) -> None:
        client = self._client(
            Display(uri="https://App.Example.com:8443/about", logo_uri="https://cdn.sunet.se/logo.png")
        )
        summary = _client_display_summary(self._state(client=client), logo_allowed_domains=["*.sunet.se"])
        assert summary is not None
        assert summary.name is None
        assert summary.uri == "https://app.example.com:8443/about"
        assert summary.uri_host == "app.example.com:8443"
        assert summary.logo_uri == "https://cdn.sunet.se/logo.png"

    def test_over_long_uri_dropped(self: Self) -> None:
        client = self._client(Display(name="Example App", uri=f"https://app.example.com/{'a' * MAX_CLIENT_URI_LENGTH}"))
        summary = _client_display_summary(self._state(client=client))
        assert summary is not None
        assert summary.uri is None
        assert summary.uri_host is None
