"""HTTPS server for an entity, plus a port 80 listener that only redirects to HTTPS."""
import ssl
import threading
from pathlib import Path

from cheroot import wsgi
from cheroot.ssl.builtin import BuiltinSSLAdapter


def redirect_app(host):
    def app(environ, start_response):
        # Never answer a plain HTTP request with content. GET/HEAD are redirected; anything that
        # carries a body (for example a login form) is refused so that it is not replayed.
        if environ["REQUEST_METHOD"] in ("GET", "HEAD"):
            path = environ.get("PATH_INFO") or "/"
            path = path.encode("latin-1", "replace").decode("ascii", "ignore").replace("\r", "").replace("\n", "")
            start_response("301 Moved Permanently", [("Location", "https://%s%s" % (host, path)), ("Content-Length", "0")])
            return [b""]
        body = b"HTTPS is required\n"
        start_response("403 Forbidden", [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
        return [body]
    return app


def serve(app, config, keys):
    keys = Path(keys)
    adapter = BuiltinSSLAdapter(str(keys / "tls.crt"), str(keys / "tls.key"))
    adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
    https = wsgi.Server((config["listen_ip"], 443), app, server_name=config["host"])
    https.ssl_adapter = adapter
    http = wsgi.Server((config["listen_ip"], 80), redirect_app(config["host"]), numthreads=2, server_name=config["host"])
    threading.Thread(target=http.safe_start, daemon=True).start()
    print("%s listening on https://%s (%s:443), HTTP on port 80 redirects" % (config["entity_id"], config["host"], config["listen_ip"]), flush=True)
    try:
        https.safe_start()
    finally:
        http.stop()
