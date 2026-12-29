"""Servidor HTTP de práctica para probar Centinela de forma segura (solo localhost).

Uso:  python examples/demo_target.py [puerto]      (por defecto 8765)
Simula un servidor descuidado típico de lab: revela versión, sirve /.git/HEAD,
/.env, /admin y robots.txt, y no envía cabeceras de seguridad.
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

ROBOTS = "User-agent: *\nDisallow: /admin\n"
GIT_HEAD = "ref: refs/heads/master\n"
DOT_ENV = "DB_PASSWORD=supersecret\nAPI_KEY=t0ps3cret\n"


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.8 (Ubuntu) DAV/2"

    def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (API de http.server)
        path = self.path.split("?", 1)[0]
        routes = {
            "/": b"<html><head><title>Pagina Demo Lab</title></head><body><h1>It works!</h1></body></html>",
            "/robots.txt": ROBOTS.encode(),
            "/.git/HEAD": GIT_HEAD.encode(),
            "/.env": DOT_ENV.encode(),
            "/admin": b"<html><head><title>Admin</title></head><body><form><input name=pass></form></body></html>",
            "/login": b"<html><head><title>Login</title></head></html>",
            "/server-status": b"<html><body>Apache Server Status: uptime 4210s, 3 requests</body></html>",
        }
        body = routes.get(path)
        if body is None:
            self._send(404, b"Not Found", "text/plain")
        else:
            self._send(200, body, "text/plain" if path in ("/robots.txt", "/.git/HEAD", "/.env") else "text/html; charset=utf-8")

    def log_message(self, fmt: str, *args) -> None:  # silencio en consola
        pass


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    httpd = HTTPServer(("127.0.0.1", port), DemoHandler)
    print(f"Demo target escuchando en http://127.0.0.1:{port} (Ctrl+C para salir)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
