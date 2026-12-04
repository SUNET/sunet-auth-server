import json
from datetime import timedelta
from os import environ
from pathlib import Path
from typing import Any, Self
from unittest import IsolatedAsyncioTestCase, TestCase

from cryptography import x509
from cryptography.x509 import Certificate
from httpx import Response
from jwcrypto import jwk, jwt
from starlette.testclient import TestClient

from auth_server.api import init_auth_server_api
from auth_server.cert_utils import (
    cert_signed_by_ca,
    cert_within_validity_period,
    get_subject_c,
    get_subject_cn,
    get_subject_o,
    is_cert_revoked,
    load_ca_certs,
    rfc8705_fingerprint,
    serialize_certificate,
)
from auth_server.config import load_config
from auth_server.db.transaction_state import AuthSource
from auth_server.models.gnap import (
    AccessTokenFlags,
    AccessTokenRequest,
    Client,
    ErrorCode,
    GrantRequest,
    Key,
    Proof,
    ProofMethod,
)
from auth_server.tests.utils import create_cert
from auth_server.time_utils import utc_now
from auth_server.tls_fed_auth import clear_tls_fed_metadata_cache
from auth_server.utils import get_signing_key, load_jwks

__author__ = "lundberg"


class MockResponse:
    def __init__(self: Self, content: bytes = b"", status_code: int = 200) -> None:
        self._content = content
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


class TestAuthServer(TestCase):
    def setUp(self: Self) -> None:
        self.datadir = Path(__file__).with_name("data")
        self.config: dict[str, Any] = {
            "testing": "true",
            "log_level": "DEBUG",
            "keystore_path": f"{self.datadir}/testing_jwks.json",
            "ca_certs_path": f"{self.datadir}/ca/ca_cert/",
            "signing_key_id": "test-kid",
            "auth_token_issuer": "http://testserver",
            "auth_token_audience": "some_audience",
            "auth_flows": json.dumps(["CAFlow"]),
        }
        environ.update(self.config)
        self.app = init_auth_server_api()
        self.client = TestClient(self.app)

    def _update_app_config(self: Self, config: dict | None = None) -> None:
        if config is not None:
            environ.clear()
            environ.update(config)
        self._clear_lru_cache()
        self.app = init_auth_server_api()
        self.client = TestClient(self.app)

    def _load_cert(self: Self, filename: str) -> Certificate:
        with open(f"{self.datadir}/ca/{filename}", "rb") as f:
            cert = x509.load_pem_x509_certificate(data=f.read())
        return cert

    def _get_access_token_claims(self: Self, access_token: dict, client: TestClient | None) -> dict[str, Any]:
        if client is None:
            client = self.client
        response = client.get("/.well-known/jwk.json")
        assert response.status_code == 200
        token = jwt.JWT(key=jwk.JWK(**response.json()), jwt=access_token["value"])
        return json.loads(token.claims)

    @staticmethod
    def _clear_lru_cache() -> None:
        # Clear lru_cache to allow config update
        load_config.cache_clear()
        load_jwks.cache_clear()
        get_signing_key.cache_clear()
        clear_tls_fed_metadata_cache()

    def tearDown(self: Self) -> None:
        self.app = None  # type: ignore
        self.client = None  # type: ignore
        self._clear_lru_cache()
        # Clear environment variables
        environ.clear()

    def test_load_ca_certs(self: Self) -> None:
        ca_certs = load_ca_certs()
        assert len(ca_certs) == 3

    def test_cert_signed_by_ca(self: Self) -> None:
        parameters = [
            ("bolag_a.crt", "CN=ExpiTrust Test CA v8,O=Expisoft AB,C=SE"),
            ("bolag_b.crt", "CN=ExpiTrust Test CA v8,O=Expisoft AB,C=SE"),
            ("bolag_c.crt", "CN=ExpiTrust Test CA v8,O=Expisoft AB,C=SE"),
            ("bolag_e.crt", "CN=ExpiTrust Test CA v8,O=Expisoft AB,C=SE"),
        ]
        for cert_name, expected_ca_name in parameters:
            cert = self._load_cert(filename=cert_name)
            ca_name = cert_signed_by_ca(cert)
            assert ca_name == expected_ca_name

    def test_cert_within_validity_period(self: Self) -> None:
        parameters = [
            ("bolag_a.crt", True),
            ("bolag_b.crt", True),
            ("bolag_c.crt", False),
            ("bolag_e.crt", False),
        ]
        for cert_name, within_validity_period in parameters:
            cert = self._load_cert(filename=cert_name)
            assert cert_within_validity_period(cert) is within_validity_period, (
                f"{cert_name} should be {not within_validity_period}"
            )

    def _do_mtls_transaction(self: Self, cert: Certificate) -> Response:
        client_cert_str = serialize_certificate(cert=cert)
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.MTLS), cert_S256=rfc8705_fingerprint(cert=cert))),
            access_token=[AccessTokenRequest(flags=[AccessTokenFlags.BEARER])],
        )
        client_header = {"Client-Cert": client_cert_str}
        return self.client.post("/transaction", json=req.model_dump(exclude_none=True), headers=client_header)

    def _load_unknown_ca_cert(self: Self) -> Certificate:
        """a certificate that is valid, but not signed by any CA the flow loads"""
        with open(f"{self.datadir}/test.cert", "rb") as f:
            return x509.load_pem_x509_certificate(data=f.read())

    @staticmethod
    def _create_expired_unknown_ca_cert() -> Certificate:
        """an expired certificate that is not signed by any CA the flow loads"""
        _, cert = create_cert(common_name="test.localhost", days_valid=1, valid_from=utc_now() - timedelta(days=2))
        assert cert_within_validity_period(cert=cert) is False
        assert cert_signed_by_ca(cert=cert) is None
        return cert

    def test_mtls_transaction(self: Self) -> None:
        parameters = [
            ("bolag_a.crt", True, "SE5560000167"),
            ("bolag_b.crt", False, "client certificate revoked"),
            ("bolag_c.crt", False, "client certificate expired or not yet valid"),
            ("bolag_e.crt", False, "client certificate expired or not yet valid"),
        ]
        for cert_name, expect_success, expected_result in parameters:
            cert = self._load_cert(filename=cert_name)
            response = self._do_mtls_transaction(cert=cert)

            if expect_success:
                assert response.status_code == 200
                assert "access_token" in response.json()
                access_token = response.json()["access_token"]
                assert AccessTokenFlags.BEARER.value in access_token["flags"]
                assert access_token["value"] is not None
                # Verify token and check claims
                claims = self._get_access_token_claims(access_token=access_token, client=self.client)
                assert claims["auth_source"] == AuthSource.CA
                assert claims is not None
                assert claims["organization_id"] == expected_result, f"{cert_name} has wrong org id"
                assert claims["common_name"] == get_subject_cn(cert=cert), f"{cert_name} has wrong common name"
                assert claims["organization_name"] == get_subject_o(cert=cert), f"{cert_name} has wrong common name"
                assert claims["country_code"] == get_subject_c(cert=cert), f"{cert_name} has wrong common name"
                assert claims["source"] is not None
            else:
                assert response.status_code == 401
                assert response.json()["error"]["description"] == expected_result

    def test_mtls_transaction_bound_token(self: Self) -> None:
        cert = self._load_cert(filename="bolag_a.crt")
        req = GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.MTLS), cert_S256=rfc8705_fingerprint(cert=cert))),
            access_token=[AccessTokenRequest()],
        )
        response = self.client.post(
            "/transaction",
            json=req.model_dump(exclude_none=True),
            headers={"Client-Cert": serialize_certificate(cert=cert)},
        )
        assert response.status_code == 200, response.text
        access_token = response.json()["access_token"]
        assert "flags" not in access_token
        assert "key" not in access_token
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.CA
        assert claims["organization_id"] == "SE5560000167"
        assert claims["cnf"] == {"x5t#S256": rfc8705_fingerprint(cert=cert)}
        assert claims["gnap_proof"] == {"method": "mtls"}

    def test_mtls_transaction_cert_from_unknown_ca_tries_next_flow(self: Self) -> None:
        # a certificate from a CA this flow does not know just means the client belongs to another flow
        self.config["auth_flows"] = json.dumps(["CAFlow", "TestFlow"])
        self._update_app_config(config=self.config)

        response = self._do_mtls_transaction(cert=self._load_unknown_ca_cert())
        assert response.status_code == 200
        access_token = response.json()["access_token"]
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST

    def test_mtls_transaction_cert_from_unknown_ca_denied_as_last_flow(self: Self) -> None:
        # with no other flow to try the transaction ends the way any unauthorized request does
        response = self._do_mtls_transaction(cert=self._load_unknown_ca_cert())
        assert response.status_code == 401
        assert response.json()["error"]["code"] == ErrorCode.REQUEST_DENIED

    def test_mtls_transaction_expired_cert_stops_the_transaction(self: Self) -> None:
        # an expired certificate must not get a second chance in a flow that accepts a self asserted key
        self.config["auth_flows"] = json.dumps(["CAFlow", "TestFlow"])
        self._update_app_config(config=self.config)

        response = self._do_mtls_transaction(cert=self._load_cert(filename="bolag_c.crt"))
        assert response.status_code == 401
        assert response.json()["error"]["description"] == "client certificate expired or not yet valid"

    def test_mtls_transaction_expired_cert_from_unknown_ca_tries_next_flow(self: Self) -> None:
        # validity is only enforced for certificates from a CA this flow knows, others belong to another flow
        self.config["auth_flows"] = json.dumps(["CAFlow", "TestFlow"])
        self._update_app_config(config=self.config)

        response = self._do_mtls_transaction(cert=self._create_expired_unknown_ca_cert())
        assert response.status_code == 200
        access_token = response.json()["access_token"]
        claims = self._get_access_token_claims(access_token=access_token, client=self.client)
        assert claims["auth_source"] == AuthSource.TEST

    def test_mtls_transaction_revoked_cert_stops_the_transaction(self: Self) -> None:
        # a revoked certificate must not get a second chance in a flow that accepts a self asserted key
        self.config["auth_flows"] = json.dumps(["CAFlow", "TestFlow"])
        self._update_app_config(config=self.config)

        response = self._do_mtls_transaction(cert=self._load_cert(filename="bolag_b.crt"))
        assert response.status_code == 401
        assert response.json()["error"]["description"] == "client certificate revoked"


class TestAuthServerAsync(IsolatedAsyncioTestCase):
    def setUp(self: Self) -> None:
        self.datadir = Path(__file__).with_name("data")
        self.config: dict[str, Any] = {
            "testing": "true",
            "log_level": "DEBUG",
            "keystore_path": f"{self.datadir}/testing_jwks.json",
            "ca_certs_path": f"{self.datadir}/ca/ca_cert/",
            "signing_key_id": "test-kid",
            "auth_token_issuer": "http://testserver",
            "auth_token_audience": "some_audience",
            "auth_flows": json.dumps(["TestFlow"]),
        }
        environ.update(self.config)
        self.app = init_auth_server_api()
        self.client = TestClient(self.app)

    def _load_cert(self: Self, filename: str) -> Certificate:
        with open(f"{self.datadir}/ca/{filename}", "rb") as f:
            cert = x509.load_pem_x509_certificate(data=f.read())
        return cert

    async def test_cert_is_revoked(self: Self) -> None:
        parameters = [
            ("bolag_a.crt", False),
            ("bolag_b.crt", True),
        ]
        for cert_name, revoked_status in parameters:
            cert = self._load_cert(filename=cert_name)
            assert await is_cert_revoked(cert) is revoked_status, f"{cert_name} should be {not revoked_status}"
