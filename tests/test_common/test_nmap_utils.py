"""
Unit tests for common/nmap_utils.py
"""

import pytest

from common.nmap_utils import parse_nmap_greppable, parse_nmap_standard


class TestParseNmapGreppable:
    """Tests for parse_nmap_greppable"""

    def test_basic_parse(self, sample_nmap_output):
        """Basic greppable output parsing"""
        result = parse_nmap_greppable(sample_nmap_output)
        assert len(result) == 5
        ports = [p["port"] for p in result]
        assert "21" in ports
        assert "22" in ports
        assert "80" in ports
        assert "443" in ports
        assert "445" in ports

    def test_service_extraction(self, sample_nmap_output):
        """Service names are extracted correctly"""
        result = parse_nmap_greppable(sample_nmap_output)
        port_services = {p["port"]: p["service"] for p in result}
        assert port_services["21"] == "ftp"
        assert port_services["22"] == "ssh"
        assert port_services["80"] == "http"

    def test_protocol_extraction(self, sample_nmap_output):
        """Protocols are extracted correctly"""
        result = parse_nmap_greppable(sample_nmap_output)
        for p in result:
            assert p["protocol"] == "tcp"

    def test_empty_input(self):
        """Returns an empty list for empty string input"""
        assert parse_nmap_greppable("") == []

    def test_no_open_ports(self):
        """No open ports found"""
        report = "Host: 192.168.1.1 ()\tPorts: 22/closed/tcp//ssh///"
        assert parse_nmap_greppable(report) == []

    def test_single_port(self):
        """Single port only"""
        report = "Host: 192.168.1.1 ()\tPorts: 22/open/tcp//ssh///"
        result = parse_nmap_greppable(report)
        assert len(result) == 1
        assert result[0]["port"] == "22"

    def test_malformed_input(self):
        """Malformed input does not cause an error"""
        result = parse_nmap_greppable("random text without ports")
        assert result == []


class TestParseNmapStandard:
    """Tests for parse_nmap_standard"""

    def test_basic_parse(self):
        """Basic standard output parsing"""
        output = """Starting Nmap 7.80
Nmap scan report for 192.168.1.100
PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https
"""
        result = parse_nmap_standard(output)
        assert len(result) == 3
        ports = [p["port"] for p in result]
        assert "22" in ports
        assert "80" in ports
        assert "443" in ports

    def test_udp_ports(self):
        """UDP port parsing"""
        output = "53/udp   open  domain"
        result = parse_nmap_standard(output)
        assert len(result) == 1
        assert result[0]["protocol"] == "udp"

    def test_empty_input(self):
        """Empty string input"""
        assert parse_nmap_standard("") == []

    def test_closed_ports_ignored(self):
        """Closed ports are ignored"""
        output = "22/tcp   closed  ssh\n80/tcp   open  http"
        result = parse_nmap_standard(output)
        assert len(result) == 1
        assert result[0]["port"] == "80"
