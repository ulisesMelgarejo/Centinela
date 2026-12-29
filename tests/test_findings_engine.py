from centinela.core.models import FindingStatus, Observation, Severity
from centinela.findings.engine import evaluate, load_rules


def obs(**data):
    base = {"probe": "x", "host": "10.0.0.5", "kind": "k"}
    base.update(data)
    return Observation(probe=base.pop("probe"), host=base.pop("host"), kind=base.pop("kind"),
                       data=base, evidence=["ev-000001"])


def test_rules_load_from_yaml():
    rules = load_rules()
    ids = {r.id for r in rules}
    assert "SRV-FTP-ANON" in ids and "WEB-PATH-GIT" in ids and "SRV-REDIS-NOAUTH" in ids


def test_ftp_anon_confirmed():
    o = obs(probe="ftp_anon", kind="ftp_login", result="ok", login="anonymous",
            port=21, n_entries=5)
    f = evaluate([o])
    assert any(x.rule_id == "SRV-FTP-ANON" for x in f)
    hit = next(x for x in f if x.rule_id == "SRV-FTP-ANON")
    assert hit.severity == Severity.HIGH and hit.status == FindingStatus.CONFIRMED
    assert hit.port == 21 and "10.0.0.5" in hit.id


def test_ftp_denied_does_not_fire():
    o = obs(probe="ftp_anon", kind="ftp_login", result="denied", login="anonymous", port=21)
    assert not any(x.rule_id.startswith("SRV-FTP") for x in evaluate([o]))


def test_no_evidence_no_finding():
    o = Observation(probe="ftp_anon", host="10.0.0.5", kind="ftp_login",
                    data={"kind": "ftp_login", "result": "ok", "login": "anonymous", "port": 21},
                    evidence=[])
    assert evaluate([o]) == []


def test_ssh_old_version_hypothesis():
    o = obs(probe="ssh_version", kind="ssh_version", version="OpenSSH_4.7p1 Debian-8ubuntu1", port=22)
    f = evaluate([o])
    hit = next(x for x in f if x.rule_id == "SRV-SSH-OLDVER")
    assert hit.status == FindingStatus.HYPOTHESIS
    assert "4.7p1" in hit.title


def test_ssh_new_version_no_finding():
    o = obs(probe="ssh_version", kind="ssh_version", version="OpenSSH_9.6p1", port=22)
    assert not any(x.rule_id == "SRV-SSH-OLDVER" for x in evaluate([o]))


def test_git_path_confirmed():
    o = obs(probe="common_paths", kind="http_path_hit", path="/.git/HEAD", status=200,
            body_head="ref: refs/heads/master\n", port=80, base_url="http://10.0.0.5")
    hit = next(x for x in evaluate([o]) if x.rule_id == "WEB-PATH-GIT")
    assert hit.severity == Severity.HIGH


def test_git_without_ref_body_not_confirmed():
    o = obs(probe="common_paths", kind="http_path_hit", path="/.git/HEAD", status=200,
            body_head="otros datos", port=80)
    assert not any(x.rule_id == "WEB-PATH-GIT" for x in evaluate([o]))


def test_missing_headers_dedupe_per_host_port():
    o1 = obs(probe="http_headers", kind="http_response", missing_headers=["content-security-policy"],
             port=80, url="http://10.0.0.5/")
    o1.evidence = ["ev-000001"]
    o2 = obs(probe="http_headers", kind="http_response", missing_headers=["content-security-policy"],
             port=80, url="http://10.0.0.5/")
    o2.evidence = ["ev-000002"]
    f = evaluate([o1, o2])
    hits = [x for x in f if x.rule_id == "WEB-HEADER-CSP"]
    assert len(hits) == 1 and sorted(hits[0].evidence) == ["ev-000001", "ev-000002"]


def test_redis_noauth_critical():
    o = obs(probe="banner_grab", kind="redis_noauth", reply="+PONG", port=6379)
    hit = next(x for x in evaluate([o]) if x.rule_id == "SRV-REDIS-NOAUTH")
    assert hit.severity == Severity.CRITICAL


def test_findings_sorted_by_severity():
    o_ftp = obs(probe="ftp_anon", kind="ftp_login", result="ok", login="anonymous", port=21, n_entries=0)
    o_redis = obs(probe="banner_grab", kind="redis_noauth", reply="+PONG", port=6379)
    ordered = evaluate([o_ftp, o_redis])
    severities = [x.severity for x in ordered]
    assert severities.index(Severity.CRITICAL) < severities.index(Severity.HIGH)
