"""Layer 1 -- target parsing/expansion logic. Runner-OS independent."""
import textwrap

import pytest

import tomoe


class TestExpandTarget:
    def test_single_ip_passthrough(self):
        assert tomoe.expand_target("192.168.1.10") == ["192.168.1.10"]

    def test_hostname_passthrough(self):
        assert tomoe.expand_target("server.example.com") == ["server.example.com"]

    def test_cidr_24_expands_to_254_usable_hosts(self):
        hosts = tomoe.expand_target("192.168.1.0/24")
        assert len(hosts) == 254
        assert hosts[0] == "192.168.1.1"
        assert hosts[-1] == "192.168.1.254"
        # Network and broadcast addresses are excluded.
        assert "192.168.1.0" not in hosts
        assert "192.168.1.255" not in hosts

    def test_cidr_25_and_26_supported(self):
        assert len(tomoe.expand_target("10.0.0.0/25")) == 126
        assert len(tomoe.expand_target("10.0.0.0/26")) == 62

    def test_cidr_23_rejected(self):
        with pytest.raises(ValueError):
            tomoe.expand_target("192.168.0.0/23")

    def test_cidr_ipv6_rejected(self):
        with pytest.raises(ValueError):
            tomoe.expand_target("2001:db8::/120")

    def test_dash_range_expands_inclusive(self):
        hosts = tomoe.expand_target("192.168.1.10-13")
        assert hosts == [
            "192.168.1.10",
            "192.168.1.11",
            "192.168.1.12",
            "192.168.1.13",
        ]

    def test_dash_range_single(self):
        assert tomoe.expand_target("10.0.0.5-5") == ["10.0.0.5"]

    def test_reversed_range_treated_as_literal(self):
        # start > end is not a valid range; fall back to literal.
        assert tomoe.expand_target("192.168.1.50-10") == ["192.168.1.50-10"]

    def test_hostname_with_dash_is_literal(self):
        # A dash that is not a last-octet range must not be mangled.
        assert tomoe.expand_target("web-01.example.com") == ["web-01.example.com"]


class TestParseTargetOrFile:
    def test_literal_value_when_not_a_file(self):
        assert tomoe.parse_target_or_file("admin", expand_entries=False) == ["admin"]

    def test_reads_file_lines(self, tmp_path):
        f = tmp_path / "users.txt"
        f.write_text("alice\nbob\ncarol\n")
        assert tomoe.parse_target_or_file(str(f), expand_entries=False) == [
            "alice",
            "bob",
            "carol",
        ]

    def test_strips_whitespace_and_blank_lines(self, tmp_path):
        f = tmp_path / "users.txt"
        f.write_text(textwrap.dedent(
            """
            alice

              bob
            \t
            carol
            """
        ))
        assert tomoe.parse_target_or_file(str(f), expand_entries=False) == [
            "alice",
            "bob",
            "carol",
        ]

    def test_expands_cidr_entries_in_file(self, tmp_path):
        f = tmp_path / "hosts.txt"
        f.write_text("10.0.0.0/26\n192.168.1.5\n")
        hosts = tomoe.parse_target_or_file(str(f), expand_entries=True)
        assert len(hosts) == 62 + 1
        assert "192.168.1.5" in hosts

    def test_no_expand_leaves_entries_literal(self, tmp_path):
        f = tmp_path / "hosts.txt"
        f.write_text("10.0.0.0/26\n")
        assert tomoe.parse_target_or_file(str(f), expand_entries=False) == [
            "10.0.0.0/26"
        ]
