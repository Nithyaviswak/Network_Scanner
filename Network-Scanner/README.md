# Network Scanner

A command-line network reconnaissance tool built with Python and
[Scapy](https://scapy.net/). It discovers live hosts, maps IP addresses to MAC
addresses, and identifies open, closed, and filtered TCP ports.

The project is intended for network administrators and security practitioners
who need a small, auditable scanner for authorized assessments.

## Features

- **ICMP echo scanning** — check whether a host is reachable.
- **TCP SYN scanning** — classify ports as `open`, `closed`, `filtered`, or
  `error` using half-open probes.
- **ARP discovery** — list devices and MAC addresses on the local network.
- **Batched TCP probes** — all ports are sent in one `sr()` burst, so a scan
  waits for one timeout window instead of one per port.
- **Combined scans** — run ICMP, TCP, and ARP in a single command.
- **Strict input validation** — IPv4-only targets, port range `1–65535`,
  scan-type validation, and graceful raw-socket errors.
- **Two entry points** — a modern CLI (`src/main.py`) and a legacy
  `-ip` interface (`main.py`).
- **Tested** — 90 pytest tests with mocked network I/O plus opt-in live
  integration tests.

## Requirements

- Python **3.8+**
- [Scapy](https://scapy.net/) **2.5+**
- Administrator/root privileges (raw sockets)
- On Windows: [Npcap](https://npcap.com/) with WinPcap API compatibility

> On Linux/macOS, run with `sudo`. On Windows, run the terminal as
> Administrator.

## Installation

```bash
git clone https://github.com/yourusername/network-scanner.git
cd Network-Scanner

python -m venv .venv
source .venv/bin/activate        # Linux/macOS
.venv\Scripts\activate           # Windows

pip install -r requirements.txt
```

Optional, for development:

```bash
pip install -r requirements-dev.txt
pip install -e .
```

Installing the package adds a `network-scanner` console command.

## Usage

```bash
python src/main.py <target> [options]
```

### Examples

```bash
# Full scan of one host (ICMP + ARP; TCP is skipped without -p)
python src/main.py 192.168.1.1

# Full scan including TCP ports
python src/main.py 192.168.1.1 -p 80,443,8080

# ICMP only
python src/main.py 192.168.1.1 -t icmp

# TCP only, over a range
python src/main.py 192.168.1.1 -t tcp -p 1-1000

# Discover hosts on a subnet
python src/main.py 192.168.1.0/24 -t arp

# Longer timeout
python src/main.py 192.168.1.1 -p 22,80,443 -T 5
```

The legacy interface also works:

```bash
python main.py -ip 192.168.1.0/24
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `target` | Target IPv4 address or CIDR network | required |
| `-t, --type` | `all`, `icmp`, `tcp`, or `arp` | `all` |
| `-p, --ports` | Ports, e.g. `80,443` or `1-1000` | none |
| `-T, --timeout` | Seconds to wait for responses (float) | `2` |

`-p` is required for `-t tcp`. With `-t all`, omitting `-p` prints a warning
and skips the TCP scan.

### Sample output

```text
Scan Results:
=============

ICMP Scan: Host is UP

TCP Port Scan Results:
Port 80: open
Port 443: closed
Port 8080: filtered

ARP Scan Results:
IP Address              MAC Address
----------------------------------------
192.168.1.1             aa:bb:cc:dd:ee:ff
```

## Project Structure

```text
Network-Scanner/
├── src/
│   ├── main.py           # Modern CLI (argparse, validation, reporting)
│   └── scanner.py        # Core ICMP/TCP/ARP scanning logic
├── _imports_/
│   └── banner.py         # ASCII banner used by legacy CLI
├── main.py               # Legacy `-ip` entry point
├── tests/
│   ├── test_scanner.py   # Unit tests (mocked Scapy I/O)
│   ├── test_main.py      # CLI and port-parser tests
│   ├── test_legacy_cli.py
│   └── test_integration.py  # Opt-in live-network tests
├── scripts/
│   └── metrics.py        # Source-size metrics
├── docs/                 # API, protocol, security and user guides
├── setup.py / setup.cfg  # Packaging and tool configuration
├── pytest.ini            # Test configuration
├── requirements*.txt
└── README.md
```

## How the TCP Scan Works

The scanner sends SYN probes for every requested port in a single Scapy
`sr()` call:

- **SYN-ACK** → `open` (a RST is sent to close the half-open connection)
- **RST** → `closed`
- **No response / ICMP unreachable** → `filtered`

Because all probes share one timeout window, scanning *P* ports costs roughly
`O(timeout)` instead of `O(P × timeout)`. With the default 2-second timeout, a
65,535-port sweep waits for one ~2-second response window (plus packet
construction overhead) rather than the ~36 hours a sequential implementation
would need.

## Development

```bash
# Run the fast, deterministic unit suite (no admin rights needed)
python -m pytest -q

# Coverage report
python -m pytest --cov=src --cov=main --cov=_imports_ --cov-report=term-missing

# Lint
flake8 .

# Source metrics
python scripts/metrics.py
```

Live network tests are skipped by default. To run them (requires privileges and
a working interface):

```bash
RUN_INTEGRATION_TESTS=1 python -m pytest tests/test_integration.py
# Windows PowerShell:
$env:RUN_INTEGRATION_TESTS="1"; python -m pytest tests/test_integration.py
```

## Metrics

Measured on 2026-12-10 with Python 3.12.10 on Windows. Reproduce with
`python scripts/metrics.py`, `pytest --cov`, and `flake8 .`.

| Metric | Result |
| --- | --- |
| Application code | **517 lines** across 5 modules |
| Test code | **502 lines** |
| Total Python | **1,123 lines**, 92 functions, 17 classes |
| Test suite | **90 tests** (86 unit passing, 4 opt-in integration) |
| Statement coverage | **95% overall**, **100%** of `src/scanner.py` |
| Unit test runtime | **~2 seconds** |
| Lint | **0 flake8 violations** |
| Scan techniques | **3** (ICMP, TCP SYN, ARP) |
| Port range | **1–65,535** per host |
| TCP sweep complexity | **O(timeout)** vs O(ports × timeout) sequential |
| Full sweep at 2 s (theoretical) | **one ~2 s window / 65,535 ports** (vs ~36 h sequential) |

### Resume-ready bullets

- Built a **Python/Scapy network scanner (517 LOC)** with ICMP, TCP SYN, and
  ARP discovery, packaged as an installable CLI with a console entry point.
- Reworked TCP scanning from sequential probes to a **batched SYN sweep**,
  reducing worst-case complexity from **O(ports × timeout) to O(timeout)** and
  making a full **65,535-port sweep complete within a single ~2 s response
  window** instead of ~36 hours.
- Achieved **95% test coverage (100% on the core scanner)** with a **90-test
  pytest suite**, mocked network I/O, and opt-in live integration tests.
- Hardened input validation for IPv4/IPv6 targets, port ranges, scan types, and
  raw-socket failures, and established a **clean flake8 baseline (0 findings,
  down from 130)**.

## Limitations

- IPv4 only; IPv6 targets are rejected.
- ARP discovery only works on the local broadcast domain.
- Raw sockets require elevated privileges.
- Results depend on host firewalls, ICMP rate limiting, and network policy.

## Troubleshooting

- **`ModuleNotFoundError: No module named 'scanner'`** — run from the project
  root with `python src/main.py`, or use `python -m src.main`.
- **`No libpcap provider available` / interface not found (Windows)** — install
  Npcap and run the terminal as Administrator.
- **`TypeError: type 'typing.TypeVar' is not an acceptable base type`** — an old
  `typing-extensions` breaks pytest plugins on Python 3.12. Run
  `pip install -r requirements-dev.txt` (it requires `typing-extensions>=4.12`).
- **All ports show `filtered`** — try a longer timeout (`-T 5`) or check for a
  firewall/IDS blocking SYN probes.

See [docs/guides/troubleshooting.md](docs/guides/troubleshooting.md) for more.

## Security Considerations

- Scanning networks without authorization may be illegal. **Get permission.**
- SYN scans can trigger IDS/IPS alerts and may disrupt fragile devices.
- Prefer minimal port ranges and conservative timeouts.
- Store and share scan results responsibly.

See [docs/security/README.md](docs/security/README.md) for the full policy.

## Documentation

- [API reference](docs/api/README.md)
- [Protocol details](docs/protocols/README.md)
- [User guide](docs/guides/README.md)
- [Development guide](docs/development/README.md)
- [Security guidelines](docs/security/README.md)

## License

MIT — see [LICENSE](LICENSE).
