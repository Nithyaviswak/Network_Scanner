"""Unit tests for the command-line interface (:mod:`src.main`)."""

import pytest

from src.main import main, parse_ports, validate_target


class FakeScanner:
    """Stand-in for :class:`src.scanner.NetworkScanner`."""

    instances = []

    def __init__(self, timeout=2):
        self.timeout = timeout
        self.calls = []
        FakeScanner.instances.append(self)

    def scan_network(self, target, scan_type, ports):
        self.calls.append((target, scan_type, ports))
        return {
            "icmp": True,
            "tcp": {80: "open"} if ports else None,
            "arp": [{"ip": "127.0.0.1", "mac": "aa:bb:cc:dd:ee:ff"}],
        }


@pytest.fixture
def fake_scanner(monkeypatch):
    FakeScanner.instances = []
    monkeypatch.setattr("src.main.NetworkScanner", FakeScanner)
    return FakeScanner


class TestParsePorts:
    def test_comma_separated(self):
        assert parse_ports("80,443,8080") == [80, 443, 8080]

    def test_range(self):
        assert parse_ports("1-5") == [1, 2, 3, 4, 5]

    def test_mixed_and_sorted(self):
        assert parse_ports("443,80,100-102") == [80, 100, 101, 102, 443]

    def test_duplicates_removed(self):
        assert parse_ports("80,80,80-81") == [80, 81]

    def test_whitespace_allowed(self):
        assert parse_ports(" 80 , 443 ") == [80, 443]

    @pytest.mark.parametrize(
        "value",
        ["", "abc", "80,", "0", "65536", "1-", "-5", "10-5", "1-70000"],
    )
    def test_invalid_values(self, value):
        with pytest.raises(ValueError):
            parse_ports(value)


class TestValidateTarget:
    @pytest.mark.parametrize(
        "target",
        ["192.168.1.1", "10.0.0.0/8", "192.168.1.0/24"],
    )
    def test_valid(self, target):
        assert validate_target(target) is True

    @pytest.mark.parametrize(
        "target",
        ["invalid", "256.1.1.1", "", "::1"],
    )
    def test_invalid(self, target):
        assert validate_target(target) is False


class TestMain:
    def test_invalid_target_returns_error(self, capsys):
        assert main(["invalid_ip"]) == 1
        assert "Invalid target format" in capsys.readouterr().out

    def test_non_positive_timeout_returns_error(self, capsys):
        assert main(["192.168.1.1", "-T", "0"]) == 1
        assert "Timeout must be a positive number" in capsys.readouterr().out

    def test_invalid_ports_return_error(self, capsys):
        assert main(["192.168.1.1", "-p", "0"]) == 1
        assert "Invalid port format" in capsys.readouterr().out

    def test_tcp_requires_ports(self, capsys):
        assert main(["192.168.1.1", "-t", "tcp"]) == 1
        assert "requires at least one port" in capsys.readouterr().out

    def test_all_without_ports_skips_tcp(self, fake_scanner, capsys):
        assert main(["127.0.0.1", "-t", "all"]) == 0
        output = capsys.readouterr().out
        assert "skipping the TCP scan" in output
        assert fake_scanner.instances[-1].calls == [
            ("127.0.0.1", "all", None)
        ]

    def test_successful_scan_prints_results(self, fake_scanner, capsys):
        exit_code = main(
            ["127.0.0.1", "-t", "all", "-p", "80,443", "-T", "1.5"]
        )

        assert exit_code == 0
        output = capsys.readouterr().out
        assert "Host is UP" in output
        assert "Port 80: open" in output
        assert "aa:bb:cc:dd:ee:ff" in output

        scanner = fake_scanner.instances[-1]
        assert scanner.timeout == 1.5
        assert scanner.calls == [("127.0.0.1", "all", [80, 443])]
