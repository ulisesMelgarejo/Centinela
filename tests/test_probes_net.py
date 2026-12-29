import asyncio

from centinela.probes.netutil import clean_text, grab_banner, parse_semver, semver_lt, try_connect
from conftest import make_roe


def test_clean_text_strips_controls():
    assert clean_text(b"SSH-2.0-OpenSSH_4.7p1\r\n\x00garbage") == "SSH-2.0-OpenSSH_4.7p1\r\ngarbage"
    assert "\x00" not in clean_text(b"a\x00b\x01c")


def test_semver():
    assert parse_semver("OpenSSH_4.7p1") == (4, 7)
    assert semver_lt("OpenSSH_4.7p1", "4.9")
    assert not semver_lt("nginx/1.25.0", "1.2")
    assert not semver_lt("sin version", "1.0")


def test_try_connect_refused_and_open():
    import socket

    # Abro y cierro un socket para obtener un puerto garantizado como 'refused'.
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]

    async def run():
        state_open, _, _ = await try_connect("127.0.0.1", open_port, 2.0)
        state_ref, _, _ = await try_connect("127.0.0.1", closed_port, 1.0)
        return state_open, state_ref

    try:
        open_state, ref_state = asyncio.run(run())
        assert open_state == "open"
        # Windows puede silenciar los RST y presentarlo como filtrado; ambos son válidos.
        assert ref_state in ("closed", "filtered")
    finally:
        srv.close()


def test_banner_grab_reads_greeting(ssh_banner_server):
    host, port = ssh_banner_server
    banner = asyncio.run(grab_banner(host, port, timeout=3))
    assert banner and "OpenSSH_4.7p1" in banner


def test_tcp_connect_scan_finds_open_port(demo_http_server, tmp_path):
    from centinela.core.context import ScanConfig, ScanContext
    from centinela.core.inventory import Inventory
    from centinela.probes.network.tcp_connect_scan import TcpConnectScan
    from centinela.storage.workspace import Workspace

    host, port = demo_http_server
    roe = make_roe(tmp_path)
    ws = Workspace.create("t-scan", root=tmp_path)
    cfg = ScanConfig(ports=[port, port + 1], rate=1000)
    ctx = ScanContext(cfg=cfg, ws=ws, roe=roe, limiter=None, inventory=Inventory())
    ctx.inventory.mark_state(host, "alive", "test")
    TcpConnectScan().run(ctx)
    eps = ctx.inventory.services()
    assert [(e.host, e.port) for e in eps] == [(host, port)]
    obs = [o for o in ctx.observations if o.kind == "port_open"]
    assert len(obs) == 1 and obs[0].data["service"] in ("http", "unknown")


def test_tcp_ping_sweep_marks_alive(demo_http_server, tmp_path):
    from centinela.core.context import ScanConfig, ScanContext
    from centinela.core.inventory import Inventory
    from centinela.core.portlists import PING_PORTS
    from centinela.probes.discovery.tcp_ping_sweep import TcpPingSweep
    from centinela.storage.workspace import Workspace

    host, port = demo_http_server
    roe = make_roe(tmp_path)
    ws = Workspace.create("t-ping", root=tmp_path)
    from centinela.core.targets import Target

    cfg = ScanConfig(
        targets=[Target(raw=host, kind="host", host=host, ip=host, port=port)],
        ports=[port], rate=1000,
    )
    ctx = ScanContext(cfg=cfg, ws=ws, roe=roe, limiter=None, inventory=Inventory())
    TcpPingSweep().run(ctx)
    info = ctx.inventory.hosts[host]
    assert info.state == "alive"
