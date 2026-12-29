from centinela.core.errors import ROEError, ScopeViolation
from centinela.safety.roe import parse_port_spec
from centinela.safety.scope import check_ip, enforce_targets, filter_ports
from conftest import make_roe


def test_parse_port_spec():
    assert parse_port_spec("21-23,80") == {21, 22, 23, 80}
    assert parse_port_spec(["443", "8000-8001"]) == {443, 8000, 8001}


def test_parse_port_spec_invalid():
    for bad in ["0", "70000", "80-abc", "abc"]:
        try:
            parse_port_spec(bad)
            raise AssertionError(f"'{bad}' debió fallar")
        except ROEError:
            pass


def test_roe_load_and_hash(tmp_path):
    roe = make_roe(tmp_path)
    assert roe.project == "test" and len(roe.sha256) == 64
    assert roe.allowed_cidrs == ["127.0.0.0/8"]


def test_roe_expired_is_rejected(tmp_path):
    import datetime as dt
    from centinela.safety.roe import create_roe as cr
    today = dt.date.today()
    try:
        cr(tmp_path / "r.yaml", project="p", operator="o", authorized_by="a",
           valid_from="2020-01-01", valid_until="2020-12-31",
           allowed_cidrs=["127.0.0.0/8"])
        raise AssertionError("ROE vencido debió ser rechazado")
    except ROEError as exc:
        assert "no está vigente" in str(exc)
    _ = today


def test_check_ip_in_and_out(tmp_path):
    roe = make_roe(tmp_path, cidrs=("127.0.0.0/8",))
    assert check_ip("127.0.0.1", roe).ok
    d = check_ip("8.8.8.8", roe)
    assert not d.ok and "fuera del alcance" in d.reason


def test_always_blocked_ranges(tmp_path):
    roe = make_roe(tmp_path, cidrs=("0.0.0.0/8", "224.0.0.0/4"))
    assert not check_ip("0.0.0.1", roe).ok
    assert not check_ip("224.0.0.5", roe).ok


def test_enforce_targets_raises(tmp_path):
    from centinela.core.targets import expand_targets
    roe = make_roe(tmp_path)
    ts = expand_targets(["127.0.0.1", "8.8.8.8"], resolve=False)
    try:
        enforce_targets(ts, roe)
        raise AssertionError("debió violar alcance")
    except ScopeViolation as exc:
        assert "8.8.8.8" in str(exc)


def test_filter_ports(tmp_path):
    roe = make_roe(tmp_path, ports="80,443")
    assert filter_ports([22, 80, 443, 8080], roe) == [80, 443]
    roe2 = make_roe(tmp_path)
    assert filter_ports([22, 80], roe2) == [22, 80]
