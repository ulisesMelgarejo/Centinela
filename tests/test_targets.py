from centinela.core.errors import TargetError
from centinela.core.targets import expand_targets


def test_url_with_explicit_port():
    ts = expand_targets(["https://127.0.0.1:8443"], resolve=False)
    assert len(ts) == 1
    t = ts[0]
    assert t.kind == "url" and t.scheme == "https" and t.port == 8443
    assert t.url == "https://127.0.0.1:8443/"


def test_url_default_ports():
    http = expand_targets(["http://127.0.0.1"], resolve=False)[0]
    https = expand_targets(["https://127.0.0.1"], resolve=False)[0]
    assert (http.port, https.port) == (80, 443)


def test_cidr_expansion_and_dedupe():
    ts = expand_targets(["192.168.56.100/30"], resolve=False)
    # /30 → 2 direcciones útiles
    assert sorted(t.ip for t in ts) == ["192.168.56.101", "192.168.56.102"]


def test_range_last_octet():
    ts = expand_targets(["10.0.0.10-12"], resolve=False)
    assert [t.ip for t in ts] == ["10.0.0.10", "10.0.0.11", "10.0.0.12"]


def test_range_full_ips():
    ts = expand_targets(["10.0.0.2-10.0.0.4"], resolve=False)
    assert len(ts) == 3 and ts[-1].ip == "10.0.0.4"


def test_max_hosts_guard():
    try:
        expand_targets(["10.0.0.0/16"], resolve=False)
        raise AssertionError("debió rechazar el CIDR grande")
    except TargetError as exc:
        assert "exceden el límite" in str(exc)


def test_invalid_inputs():
    # Con resolve=False los nombres no se validan; lo que sí debe fallar:
    for bad in ["http://", "10.0.0.5-1"]:
        try:
            expand_targets([bad], resolve=False)
            raise AssertionError(f"'{bad}' debió fallar")
        except TargetError:
            pass


def test_hostname_unresolved_keeps_host():
    t = expand_targets(["metasploitable.lab"], resolve=False)[0]
    assert t.kind == "host" and t.host == "metasploitable.lab" and t.ip is None
