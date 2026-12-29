from conftest import make_roe


def _ctx(tmp_path, host, port, scheme="http"):
    from centinela.core.context import ScanConfig, ScanContext
    from centinela.core.inventory import Inventory
    from centinela.core.targets import Target
    from centinela.safety.ratelimit import RateLimiter
    from centinela.storage.workspace import Workspace

    roe = make_roe(tmp_path)
    ws = Workspace.create("t-web", root=tmp_path)
    cfg = ScanConfig(rate=1000, targets=[Target(raw=f"{scheme}://{host}:{port}", kind="url", host=host, ip=host, port=port, scheme=scheme)])
    ctx = ScanContext(cfg=cfg, ws=ws, roe=roe, limiter=RateLimiter(1000), inventory=Inventory())
    ctx.inventory.mark_state(host, "alive", "test")
    return ctx


def test_http_headers_probe(tmp_path, demo_http_server):
    from centinela.probes.web.http_headers import HttpHeaders

    host, port = demo_http_server
    ctx = _ctx(tmp_path, host, port)
    HttpHeaders().run(ctx)
    obs = [o for o in ctx.observations if o.kind == "http_response"]
    assert len(obs) == 1
    data = obs[0].data
    assert data["status"] == 200 and data["title"] == "Pagina Demo Lab"
    assert "content-security-policy" in data["missing_headers"]
    assert data["server"].startswith("Apache/2.2.8")
    kinds = {o.kind for o in ctx.observations}
    assert "http_unreachable" not in kinds


def test_common_paths_probe(tmp_path, demo_http_server):
    from centinela.probes.web.common_paths import CommonPaths

    host, port = demo_http_server
    ctx = _ctx(tmp_path, host, port)
    CommonPaths().run(ctx)
    hits = {(o.data["path"], o.data["status"]) for o in ctx.observations if o.kind == "http_path_hit"}
    assert ("/.git/HEAD", 200) in hits and ("/.env", 200) in hits
    summaries = [o for o in ctx.observations if o.kind == "http_path_summary"]
    assert len(summaries) == 1 and len(summaries[0].data["results"]) >= 20


def test_http_headers_on_dead_port(tmp_path):
    from centinela.probes.web.http_headers import HttpHeaders

    ctx = _ctx(tmp_path, "127.0.0.1", 1)  # nada escuchando
    HttpHeaders().run(ctx)
    kinds = {o.kind for o in ctx.observations}
    assert "http_unreachable" in kinds
