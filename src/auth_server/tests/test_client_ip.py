from time import monotonic
from typing import Self
from unittest import TestCase
from unittest.mock import patch

from starlette.requests import Request

from auth_server import client_ip as client_ip_module
from auth_server.client_ip import client_ip

__author__ = "lundberg"


def _request(xff: list[str] | None = None, peer: str | None = "192.0.2.99") -> Request:
    headers = [(b"x-forwarded-for", value.encode()) for value in xff or []]
    scope = {"type": "http", "headers": headers, "client": (peer, 1234) if peer is not None else None}
    return Request(scope)


class TestClientIP(TestCase):
    def setUp(self: Self) -> None:
        # patch.object restores the module state after each test
        for name, value in (("_last_chain_log", None), ("_last_private_warning", None)):
            patcher = patch.object(client_ip_module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_one_hop_one_value(self: Self) -> None:
        assert client_ip(_request(["8.8.8.8"]), hops=1) == "8.8.8.8"

    def test_two_hops_uses_first_value(self: Self) -> None:
        assert client_ip(_request(["4.4.4.4, 8.8.8.8"]), hops=2) == "4.4.4.4"

    def test_zero_hops_uses_peer(self: Self) -> None:
        assert client_ip(_request(["4.4.4.4"], peer="203.0.113.9"), hops=0) == "203.0.113.9"

    def test_ipv6_peer_is_grouped_by_64(self: Self) -> None:
        # the peer is used with hops 0 and when there is no header, rotating addresses in one /64 must not help
        for peer in ("2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff"):
            assert client_ip(_request(["4.4.4.4"], peer=peer), hops=0) == "2001:db8:1:2::/64"
            assert client_ip(_request(None, peer=peer), hops=1) == "2001:db8:1:2::/64"
            assert client_ip(_request([" "], peer=peer), hops=1) == "2001:db8:1:2::/64"

    def test_ipv4_mapped_peer_is_normalised(self: Self) -> None:
        assert client_ip(_request(None, peer="::ffff:8.8.8.8"), hops=0) == "8.8.8.8"

    def test_several_header_lines_are_combined(self: Self) -> None:
        assert client_ip(_request(["4.4.4.4", "8.8.8.8"]), hops=2) == "4.4.4.4"
        with self.assertLogs("auth_server.client_ip", level="ERROR"):
            assert client_ip(_request(["1.1.1.1", "8.8.8.8"]), hops=1) == "unknown"

    def test_too_many_values_is_unknown(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="ERROR"):
            assert client_ip(_request(["1.1.1.1, 8.8.8.8"]), hops=1) == "unknown"

    def test_too_few_values_is_unknown(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="ERROR"):
            assert client_ip(_request(["8.8.8.8"]), hops=2) == "unknown"

    def test_invalid_value_is_unknown(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="ERROR") as logs:
            assert client_ip(_request(["not-an-ip"]), hops=1) == "unknown"
        assert "user_code_client_ip_hops" in logs.output[0]
        assert "not-an-ip" not in logs.output[0]
        assert client_ip(_request(["foo, bar"]), hops=2) == "unknown"

    def test_padded_rotating_values_share_one_key(self: Self) -> None:
        keys = set()
        with self.assertLogs("auth_server.client_ip", level="ERROR"):
            for i in range(20):
                keys.add(client_ip(_request([f"198.51.100.{i + 1}, 8.8.8.8"]), hops=1))
        assert keys == {"unknown"}

    def test_port_and_brackets_are_stripped(self: Self) -> None:
        assert client_ip(_request(["8.8.8.8:5555"]), hops=1) == "8.8.8.8"
        assert client_ip(_request(["[2001:db8:1:2::1]"]), hops=1) == "2001:db8:1:2::/64"
        assert client_ip(_request(["[2001:db8:1:2::1]:443"]), hops=1) == "2001:db8:1:2::/64"
        assert client_ip(_request(["2001:db8:1:2::1"]), hops=1) == "2001:db8:1:2::/64"

    def test_malformed_port_or_bracket_is_invalid(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="ERROR"):
            assert client_ip(_request(["8.8.8.8:abc"]), hops=1) == "unknown"
            assert client_ip(_request(["[2001:db8::1"]), hops=1) == "unknown"
            assert client_ip(_request(["[2001:db8::1]x"]), hops=1) == "unknown"

    def test_mismatch_error_is_rate_limited_and_hides_header(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="ERROR") as logs:
            client_ip(_request(["9.9.9.9, 8.8.8.8"]), hops=1)
            client_ip(_request(["9.9.9.9, 8.8.8.8"]), hops=1)
        assert len(logs.output) == 1
        assert "overwrite" in logs.output[0]
        assert "9.9.9.9" not in logs.output[0]
        with (
            patch.object(client_ip_module, "_last_chain_log", monotonic() - 61),
            self.assertLogs("auth_server.client_ip", level="ERROR") as logs,
        ):
            client_ip(_request(["8.8.8.8"]), hops=2)
        assert len(logs.output) == 1

    def test_ipv6_is_truncated_to_64(self: Self) -> None:
        assert client_ip(_request(["2001:db8:1:2:aaaa:bbbb:cccc:dddd"]), hops=1) == "2001:db8:1:2::/64"
        assert client_ip(_request(["2001:db8:1:2::1"]), hops=1) == client_ip(_request(["2001:db8:1:2::2"]), hops=1)
        assert client_ip(_request(["2001:db8:1:3::1"]), hops=1) != client_ip(_request(["2001:db8:1:2::1"]), hops=1)

    def test_ipv4_mapped_ipv6_is_normalised(self: Self) -> None:
        assert client_ip(_request(["::ffff:8.8.8.8"]), hops=1) == "8.8.8.8"

    def test_missing_header_uses_peer(self: Self) -> None:
        assert client_ip(_request(), hops=1) == "192.0.2.99"
        assert client_ip(_request([" "]), hops=1) == "192.0.2.99"

    def test_non_ip_peer_is_used_as_is(self: Self) -> None:
        assert client_ip(_request(peer="testclient"), hops=1) == "testclient"
        assert client_ip(_request(peer=None), hops=0) == "unknown"

    def test_forged_peer_is_not_used_as_key(self: Self) -> None:
        # with uvicorn taking the peer from a client controlled header a forged peer can be anything
        for peer in ("\x1b[31mfake-client\x1b[0m", "a" * 5000, "with space", "ünicode"):
            assert client_ip(_request(peer=peer), hops=0) == "unknown"
            assert client_ip(_request(None, peer=peer), hops=1) == "unknown"

    def test_private_address_warning_logged_once(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING") as logs:
            client_ip(_request(["10.0.0.1"]), hops=1)
            client_ip(_request(["127.0.0.1"]), hops=1)
        assert len(logs.output) == 1
        assert "check user_code_client_ip_hops" in logs.output[0]

    def test_private_address_warning_repeats_hourly(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING"):
            client_ip(_request(["10.0.0.1"]), hops=1)
        with (
            patch.object(client_ip_module, "_last_private_warning", monotonic() - 3601),
            self.assertLogs("auth_server.client_ip", level="WARNING") as logs,
        ):
            client_ip(_request(["10.0.0.1"]), hops=1)
        assert len(logs.output) == 1

    def test_public_address_does_not_warn(self: Self) -> None:
        with patch.object(client_ip_module.logger, "warning") as warning:
            client_ip(_request(["8.8.8.8"]), hops=1)
        warning.assert_not_called()

    def test_private_peer_without_header_warns(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING") as logs:
            assert client_ip(_request(peer="10.0.0.5"), hops=1) == "10.0.0.5"
        assert "check user_code_client_ip_hops" in logs.output[0]
