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
        for name, value in (("_last_chain_warning", None), ("_warned_private", False)):
            patcher = patch.object(client_ip_module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_one_hop_uses_last_value(self: Self) -> None:
        assert client_ip(_request(["4.4.4.4, 8.8.8.8"]), hops=1) == "8.8.8.8"

    def test_two_hops(self: Self) -> None:
        assert client_ip(_request(["1.1.1.1, 4.4.4.4, 8.8.8.8"]), hops=2) == "4.4.4.4"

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

    def test_spoofed_left_values_ignored(self: Self) -> None:
        for spoofed in ("1.1.1.1", "2.2.2.2", "garbage"):
            assert client_ip(_request([f"{spoofed}, 8.8.8.8"]), hops=1) == "8.8.8.8"

    def test_several_header_lines_are_combined(self: Self) -> None:
        assert client_ip(_request(["1.1.1.1", "4.4.4.4", "8.8.8.8"]), hops=1) == "8.8.8.8"
        assert client_ip(_request(["1.1.1.1", "4.4.4.4", "8.8.8.8"]), hops=2) == "4.4.4.4"

    def test_invalid_value_falls_back_to_right_most_valid(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING") as logs:
            assert client_ip(_request(["1.1.1.1, 4.4.4.4, not-an-ip"]), hops=1) == "4.4.4.4"
        assert "user_code_client_ip_hops" in logs.output[0]

    def test_invalid_everywhere_is_unknown(self: Self) -> None:
        assert client_ip(_request(["foo, bar"]), hops=1) == "unknown"

    def test_short_chain_never_uses_spoofed_left_value(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING"):
            assert client_ip(_request(["8.8.8.8"]), hops=2) == "8.8.8.8"
        with (
            patch.object(client_ip_module, "_last_chain_warning", None),
            self.assertLogs("auth_server.client_ip", level="WARNING"),
        ):
            # hops 3 but the client sent one value: the right-most is the only candidate, never the left-most
            assert client_ip(_request(["1.1.1.1, 8.8.8.8"]), hops=3) == "8.8.8.8"

    def test_port_and_brackets_are_stripped(self: Self) -> None:
        assert client_ip(_request(["1.1.1.1, 8.8.8.8:5555"]), hops=1) == "8.8.8.8"
        assert client_ip(_request(["[2001:db8:1:2::1]"]), hops=1) == "2001:db8:1:2::/64"
        assert client_ip(_request(["[2001:db8:1:2::1]:443"]), hops=1) == "2001:db8:1:2::/64"
        assert client_ip(_request(["2001:db8:1:2::1"]), hops=1) == "2001:db8:1:2::/64"

    def test_malformed_port_or_bracket_is_invalid(self: Self) -> None:
        assert client_ip(_request(["8.8.8.8:abc"]), hops=1) == "unknown"
        assert client_ip(_request(["[2001:db8::1"]), hops=1) == "unknown"
        assert client_ip(_request(["[2001:db8::1]x"]), hops=1) == "unknown"

    def test_chain_warning_is_rate_limited(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING") as logs:
            client_ip(_request(["8.8.8.8"]), hops=2)
            client_ip(_request(["8.8.8.8"]), hops=2)
        assert len(logs.output) == 1
        with (
            patch.object(client_ip_module, "_last_chain_warning", monotonic() - 61),
            self.assertLogs("auth_server.client_ip", level="WARNING") as logs,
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

    def test_private_address_warning_logged_once(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING") as logs:
            client_ip(_request(["10.0.0.1"]), hops=1)
            client_ip(_request(["127.0.0.1"]), hops=1)
        assert len(logs.output) == 1
        assert "check user_code_client_ip_hops" in logs.output[0]

    def test_public_address_does_not_warn(self: Self) -> None:
        with patch.object(client_ip_module.logger, "warning") as warning:
            client_ip(_request(["8.8.8.8"]), hops=1)
        warning.assert_not_called()

    def test_private_peer_without_header_warns(self: Self) -> None:
        with self.assertLogs("auth_server.client_ip", level="WARNING") as logs:
            assert client_ip(_request(peer="10.0.0.5"), hops=1) == "10.0.0.5"
        assert "check user_code_client_ip_hops" in logs.output[0]
