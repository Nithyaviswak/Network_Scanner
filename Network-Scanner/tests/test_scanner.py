"""Unit tests for :mod:`src.scanner`.

Scapy's send/receive helpers are mocked, so these tests do not require root
privileges, a working network interface or internet access.
"""

from unittest.mock import patch

import pytest
from scapy.all import ARP, ICMP, IP, TCP, Ether

from src.scanner import NetworkScanner


@pytest.fixture
def scanner():
    return NetworkScanner(timeout=1)


def sent_tcp(port):
    return IP(dst="192.168.1.1") / TCP(dport=port, flags="S")


def tcp_reply(port, flags):
    return IP(src="192.168.1.1") / TCP(sport=port, dport=40000, flags=flags)


class TestValidation:
    @pytest.mark.parametrize(
        "ip", ["192.168.1.1", "10.0.0.1", "127.0.0.1", "255.255.255.255"]
    )
    def test_validate_ip_valid(self, scanner, ip):
        assert scanner.validate_ip(ip) is True

    @pytest.mark.parametrize(
        "ip", ["256.256.256.256", "invalid", "", "192.168.1", "::1"]
    )
    def test_validate_ip_invalid(self, scanner, ip):
        assert scanner.validate_ip(ip) is False

    @pytest.mark.parametrize("network", ["192.168.1.0/24", "10.0.0.0/8"])
    def test_validate_network_valid(self, scanner, network):
        assert scanner.validate_network(network) is True

    @pytest.mark.parametrize(
        "network", ["256.256.256.0/24", "invalid", "192.168.1.1/33"]
    )
    def test_validate_network_invalid(self, scanner, network):
        assert scanner.validate_network(network) is False

    @pytest.mark.parametrize("port", [1, 80, 65535])
    def test_validate_port_valid(self, scanner, port):
        assert scanner.validate_port(port) is True

    @pytest.mark.parametrize("port", [0, -1, 65536, "80", True])
    def test_validate_port_invalid(self, scanner, port):
        assert scanner.validate_port(port) is False

    def test_validate_ports(self, scanner):
        assert scanner.validate_ports([80, 443]) is True
        assert scanner.validate_ports([]) is False
        assert scanner.validate_ports([80, 70000]) is False

    def test_timeout_must_be_positive(self):
        with pytest.raises(ValueError):
            NetworkScanner(timeout=0)


class TestIcmpScan:
    def test_reply_means_host_up(self, scanner):
        reply = IP() / ICMP(type=0)
        with patch("src.scanner.sr1", return_value=reply):
            assert scanner.icmp_scan("8.8.8.8") is True

    def test_no_reply_means_host_down(self, scanner):
        with patch("src.scanner.sr1", return_value=None):
            assert scanner.icmp_scan("8.8.8.8") is False

    def test_unreachable_is_not_up(self, scanner):
        reply = IP() / ICMP(type=3)
        with patch("src.scanner.sr1", return_value=reply):
            assert scanner.icmp_scan("8.8.8.8") is False

    def test_invalid_target(self, scanner):
        assert scanner.icmp_scan("256.256.256.256") is False

    def test_socket_error_is_handled(self, scanner):
        with patch("src.scanner.sr1", side_effect=OSError("no interface")):
            assert scanner.icmp_scan("8.8.8.8") is False


class TestTcpScan:
    def test_open_and_closed_ports(self, scanner):
        answered = [
            (sent_tcp(80), tcp_reply(80, "SA")),
            (sent_tcp(9999), tcp_reply(9999, "RA")),
        ]
        with patch("src.scanner.sr", return_value=(answered, [])), patch(
            "src.scanner.send"
        ) as mock_send:
            results = scanner.tcp_scan("192.168.1.1", [80, 9999])

        assert results == {80: "open", 9999: "closed"}
        mock_send.assert_called_once()

    def test_unanswered_port_is_filtered(self, scanner):
        with patch("src.scanner.sr", return_value=([], [])):
            results = scanner.tcp_scan("192.168.1.1", [1234])

        assert results == {1234: "filtered"}

    def test_duplicate_ports_are_collapsed(self, scanner):
        with patch("src.scanner.sr", return_value=([], [])):
            results = scanner.tcp_scan("192.168.1.1", [80, 80, 443])

        assert sorted(results) == [80, 443]

    def test_socket_error_marks_all_ports_as_error(self, scanner):
        with patch("src.scanner.sr", side_effect=OSError("no interface")):
            results = scanner.tcp_scan("192.168.1.1", [80, 443])

        assert results == {80: "error", 443: "error"}

    @pytest.mark.parametrize("ports", [[], [-1], [0], [70000]])
    def test_invalid_ports_raise(self, scanner, ports):
        with pytest.raises(ValueError):
            scanner.tcp_scan("192.168.1.1", ports)

    def test_invalid_target_raises(self, scanner):
        with pytest.raises(ValueError):
            scanner.tcp_scan("256.256.256.256", [80])


class TestArpScan:
    def test_discovers_hosts(self, scanner):
        answered = [
            (
                Ether() / ARP(pdst="192.168.1.0/24"),
                Ether()
                / ARP(psrc="192.168.1.5", hwsrc="aa:bb:cc:dd:ee:ff"),
            )
        ]
        with patch("src.scanner.srp", return_value=(answered, [])):
            results = scanner.arp_scan("192.168.1.0/24")

        assert results == [{"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:ff"}]

    def test_single_ip_is_scanned_as_host(self, scanner):
        with patch("src.scanner.srp", return_value=([], [])):
            assert scanner.arp_scan("192.168.1.1") == []

    def test_invalid_network_returns_empty_list(self, scanner):
        assert scanner.arp_scan("256.256.256.0/24") == []

    def test_socket_error_returns_empty_list(self, scanner):
        with patch("src.scanner.srp", side_effect=OSError("no interface")):
            assert scanner.arp_scan("192.168.1.0/24") == []


class TestScanNetwork:
    def test_all_scans_on_host(self, scanner, monkeypatch):
        monkeypatch.setattr(scanner, "icmp_scan", lambda target: True)
        monkeypatch.setattr(
            scanner, "tcp_scan", lambda target, ports: {80: "open"}
        )
        monkeypatch.setattr(
            scanner,
            "arp_scan",
            lambda target: [{"ip": "192.168.1.1", "mac": "aa:bb"}],
        )

        results = scanner.scan_network("192.168.1.1", "all", [80])

        assert results["icmp"] is True
        assert results["tcp"] == {80: "open"}
        assert results["arp"] == [{"ip": "192.168.1.1", "mac": "aa:bb"}]

    def test_network_target_skips_icmp_and_tcp(self, scanner, monkeypatch):
        calls = []
        monkeypatch.setattr(
            scanner, "arp_scan", lambda target: calls.append(target) or []
        )

        results = scanner.scan_network("192.168.1.0/24", "all", [80])

        assert results == {"icmp": None, "tcp": None, "arp": []}
        assert calls == ["192.168.1.0/24"]

    def test_tcp_requires_ports(self, scanner, monkeypatch):
        monkeypatch.setattr(scanner, "icmp_scan", lambda target: False)
        monkeypatch.setattr(scanner, "arp_scan", lambda target: [])

        results = scanner.scan_network("192.168.1.1", "all")

        assert results["tcp"] is None

    def test_invalid_ports_leave_tcp_empty(self, scanner):
        results = scanner.scan_network("192.168.1.1", "tcp", [0])

        assert results == {"icmp": None, "tcp": None, "arp": None}

    @pytest.mark.parametrize(
        "target,scan_type",
        [
            ("invalid_ip", "all"),
            ("256.256.256.256", "all"),
            ("192.168.1.1", "invalid_type"),
            ("::1", "icmp"),
        ],
    )
    def test_invalid_inputs_return_empty_results(self, scanner, target, scan_type):
        results = scanner.scan_network(target, scan_type, [80])

        assert results == {"icmp": None, "tcp": None, "arp": None}
