"""Tests for the legacy ``main.py`` entry point and the banner."""

import main as legacy
import pytest
from _imports_.banner import Banner, banner


class FakeScan:
    instances = []

    def __init__(self, ip):
        self.ip = ip
        self.displayed = False
        FakeScan.instances.append(self)

    def run(self):
        return self

    def display(self):
        self.displayed = True


class FakeScanner:
    def __init__(self, timeout=2):
        self.timeout = timeout

    def arp_scan(self, network):
        return [{"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:ff"}]


@pytest.fixture
def no_banner(monkeypatch):
    monkeypatch.setattr(legacy, "banner", lambda: None)


class TestLegacyCli:
    def test_invalid_target_returns_error(self, capsys):
        assert legacy.main(["-ip", "not-an-ip"]) == 1
        assert "Follow the IP Address format" in capsys.readouterr().out

    def test_ipv6_is_rejected(self, capsys):
        assert legacy.main(["-ip", "::1"]) == 1
        assert "Follow the IP Address format" in capsys.readouterr().out

    def test_single_ip_uses_specific_scan(self, no_banner, monkeypatch):
        FakeScan.instances = []
        monkeypatch.setattr(legacy, "ScanSpecificAdd", FakeScan)

        assert legacy.main(["-ip", "192.168.1.1"]) == 0
        assert FakeScan.instances[0].ip == "192.168.1.1"
        assert FakeScan.instances[0].displayed is True

    def test_subnet_uses_subnet_scan(self, no_banner, monkeypatch):
        FakeScan.instances = []
        monkeypatch.setattr(legacy, "ScanSpecificSubnet", FakeScan)

        assert legacy.main(["-ip", "192.168.1.0/24"]) == 0
        assert FakeScan.instances[0].ip == "192.168.1.0/24"
        assert FakeScan.instances[0].displayed is True


class TestScanClasses:
    @pytest.fixture
    def scanner_stub(self, monkeypatch):
        monkeypatch.setattr(legacy, "NetworkScanner", FakeScanner)

    def test_specific_host_output(self, scanner_stub, capsys):
        legacy.ScanSpecificAdd("192.168.1.5").run().display()

        output = capsys.readouterr().out
        assert "IP: 192.168.1.5" in output
        assert "aa:bb:cc:dd:ee:ff" in output

    def test_subnet_output(self, scanner_stub, capsys):
        legacy.ScanSpecificSubnet("192.168.1.0/24").run().display()

        output = capsys.readouterr().out
        assert "IP Address" in output
        assert "192.168.1.5" in output

    def test_empty_results_are_reported(self, monkeypatch, capsys):
        class EmptyScanner(FakeScanner):
            def arp_scan(self, network):
                return []

        monkeypatch.setattr(legacy, "NetworkScanner", EmptyScanner)

        legacy.ScanSpecificAdd("192.168.1.5").run().display()
        legacy.ScanSpecificSubnet("192.168.1.0/24").run().display()

        output = capsys.readouterr().out
        assert "No host found" in output
        assert "No hosts found" in output


def test_banner_prints_author(capsys):
    banner()

    output = capsys.readouterr().out
    assert "SHAWN MICHAEL A. SUDARIA" in output
    assert "VERSION 1.4.0" in output


def test_pascal_case_alias():
    assert Banner is banner
