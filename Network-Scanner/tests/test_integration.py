"""Optional end-to-end tests against real sockets and the local network.

These tests need raw-socket privileges (root/Administrator), a configured
network interface and a reachable network. They are skipped by default; run
them explicitly with::

    RUN_INTEGRATION_TESTS=1 python -m pytest tests/test_integration.py
"""

import ipaddress
import os
import socket

import pytest

from src.scanner import NetworkScanner

RUN_INTEGRATION = os.environ.get("RUN_INTEGRATION_TESTS") == "1"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUN_INTEGRATION,
        reason="set RUN_INTEGRATION_TESTS=1 to run network integration tests",
    ),
]


@pytest.fixture
def scanner():
    return NetworkScanner(timeout=1)


def test_local_icmp_scan(scanner):
    assert scanner.icmp_scan("127.0.0.1") in (True, False)


def test_local_tcp_scan(scanner):
    results = scanner.tcp_scan("127.0.0.1", [80, 443])

    assert set(results) == {80, 443}
    assert all(
        status in {"open", "closed", "filtered", "error"}
        for status in results.values()
    )


def test_local_arp_scan(scanner):
    local_ip = socket.gethostbyname(socket.gethostname())
    network = ipaddress.ip_network(f"{local_ip}/24", strict=False)

    hosts = scanner.arp_scan(str(network))

    assert isinstance(hosts, list)
    for host in hosts:
        assert ipaddress.ip_address(host["ip"]) in network
        assert host["mac"]


def test_complete_scan_returns_all_sections(scanner):
    results = scanner.scan_network(
        target="127.0.0.1",
        scan_type="all",
        ports=[80, 443],
    )

    assert set(results) == {"icmp", "tcp", "arp"}
    assert results["icmp"] in (True, False)
    assert isinstance(results["tcp"], dict)
    assert isinstance(results["arp"], list)
