import json

from conftest import make_roe


def test_evidence_save_and_manifest(tmp_path):
    from centinela.evidence.store import EvidenceStore

    store = EvidenceStore(tmp_path)
    ref1 = store.save("prueba uno", "comando de prueba", "salida cruda\nsegunda línea")
    ref2 = store.save("prueba json", "comando 2", {"a": 1, "b": [1, 2]}, kind="json")
    assert ref1.id == "ev-000001" and ref2.id == "ev-000002"
    assert ref1.file.startswith("evidence/ev-000001-")
    raw = (tmp_path / ref1.file).read_text(encoding="utf-8")
    assert "salida cruda" in raw
    import hashlib

    assert ref1.sha256 == hashlib.sha256(raw.encode("utf-8")).hexdigest()
    lines = [json.loads(x) for x in (tmp_path / "evidence_manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2 and lines[1]["kind"] == "json"
    # reabrir continúa la numeración
    store2 = EvidenceStore(tmp_path)
    assert store2.save("otra", "cmd", "x").id == "ev-000003"
    assert len(store2.index()) == 3


def test_journal_roundtrip(tmp_path):
    from centinela.storage.journal import Journal

    j = Journal(tmp_path / "journal.jsonl")
    j.record("observation", obs={"probe": "p", "host": "h", "kind": "host_state", "data": {"state": "alive"}, "evidence": ["ev-000001"]})
    j.record("probe_done", probe="p", host="h")
    j2 = Journal(tmp_path / "journal.jsonl")
    assert j2.completed() == {("p", "h")}
    obs = j2.observations()
    assert obs[0]["kind"] == "host_state"


def test_workspace_create_and_meta(tmp_path):
    from centinela.storage.workspace import Workspace

    ws = Workspace.create("mira", root=tmp_path)
    assert (ws.path / "meta.json").exists()
    ws.write_meta(profile="lab")
    assert ws.meta["profile"] == "lab" and ws.meta["status"] == "running"
    assert ws.findings_path.name == "findings.json"


def test_workspace_open_rejects_non_workspace(tmp_path):
    import pytest

    from centinela.core.errors import WorkspaceError
    from centinela.storage.workspace import Workspace

    with pytest.raises(WorkspaceError):
        Workspace.open(str(tmp_path), root=tmp_path)


def test_rate_limiter_spacing():
    import time

    from centinela.safety.ratelimit import RateLimiter

    lim = RateLimiter(max_per_sec=200.0)  # intervalo 5 ms
    t0 = time.monotonic()
    for _ in range(10):
        lim.wait()
    elapsed = time.monotonic() - t0
    assert elapsed >= 0.04  # 10 × 5 ms


def test_roe_summary_fields(tmp_path):
    roe = make_roe(tmp_path)
    s = roe.summary()
    assert s["allowed_ports"] == "todos"
    assert "127.0.0.0/8" in s["allowed_cidrs"]
