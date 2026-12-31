import pytest

from tomoe.targets import expand_target, read_entries, read_text, resolve_targets


@pytest.mark.parametrize(
    ("value", "first", "last", "count"),
    [
        ("192.168.1.0/24", "192.168.1.1", "192.168.1.254", 254),
        ("10.0.0.0/25", "10.0.0.1", "10.0.0.126", 126),
        ("10.0.0.77/26", "10.0.0.65", "10.0.0.126", 62),
        ("192.168.1.10-13", "192.168.1.10", "192.168.1.13", 4),
        ("10.0.0.5-5", "10.0.0.5", "10.0.0.5", 1),
    ],
)
def test_expansion(value, first, last, count):
    hosts = expand_target(value)
    assert (hosts[0], hosts[-1], len(hosts)) == (first, last, count)


@pytest.mark.parametrize("value", ["192.168.0.0/23", "10.0.0.0/27", "2001:db8::/120", "nonsense/24"])
def test_unsupported_networks_are_rejected(value):
    with pytest.raises(ValueError):
        expand_target(value)


@pytest.mark.parametrize(
    "value",
    ["192.168.1.10", "server.example.com", "web-01.example.com", "db.prod-2", "192.168.1.50-10", "192.168.1.1-256"],
)
def test_everything_else_is_literal(value):
    assert expand_target(value) == [value]


def test_resolve_targets_expands_a_file_and_drops_duplicates(tmp_path):
    """Regression: a host listed twice made the run wait forever."""
    hosts = tmp_path / "hosts"
    hosts.write_text("10.0.0.2\n\n  10.0.0.1-3  \nweb\nweb\n")
    assert resolve_targets(str(hosts)) == ["10.0.0.2", "10.0.0.1", "10.0.0.3", "web"]


def test_credentials_are_not_expanded(tmp_path):
    passwords = tmp_path / "passwords"
    passwords.write_text("10.0.0.0/24\n10.0.0.1-3\n")
    assert read_entries(str(passwords)) == ["10.0.0.0/24", "10.0.0.1-3"]
    assert read_entries("10.0.0.1-3") == ["10.0.0.1-3"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_files_saved_by_windows_tools_read_cleanly(tmp_path, encoding):
    """Regression: a BOM became part of the first username."""
    path = tmp_path / "users"
    path.write_text("jürgen\nadmin\n", encoding=encoding)
    assert read_text(str(path)).splitlines() == ["jürgen", "admin"]
