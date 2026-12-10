from pathlib import Path

from setuptools import find_packages, setup

ROOT = Path(__file__).parent
LONG_DESCRIPTION = (ROOT / "README.md").read_text(encoding="utf-8")

setup(
    name="network-scanner",
    version="1.4.0",
    description=(
        "A command-line network scanner with ICMP, TCP SYN and ARP scans"
    ),
    long_description=LONG_DESCRIPTION,
    long_description_content_type="text/markdown",
    author="Shawn Michael A. Sudaria",
    python_requires=">=3.8",
    packages=find_packages(include=["src", "src.*", "_imports_", "_imports_.*"]),
    install_requires=["scapy>=2.5.0,<3.0.0"],
    entry_points={"console_scripts": ["network-scanner=src.main:main"]},
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Topic :: System :: Networking",
    ],
)
