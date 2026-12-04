from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit, unquote, quote
import json, shutil, re, os

BASE = Path(__file__).resolve().parent
WEBROOT = BASE / "websites"
DATA = BASE / "data"
UPLOADS = BASE / "uploads"
FILE_DIR = UPLOADS / "public"
SITES = DATA / "sites.json"

for folder in (WEBROOT, DATA, UPLOADS, FILE_DIR):
    folder.mkdir(parents=True, exist_ok=True)
if not SITES.exists():
    SITES.write_text("[]", encoding="utf-8")

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8090"))

def read_sites():
    try:
        data = json.loads(SITES.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []

class HostingHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE), **kwargs)

    def send_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path

        if path == "/":
            self.path = "/company/index.html"
            return super().do_GET()

        if path == "/panel":
            self.send_response(301)
            self.send_header("Location", "/panel/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/api/status":
            total, used, free = shutil.disk_usage(BASE)
            self.send_json({
                "name": "TAJ WEB SYSTEM",
                "status": "online",
                "websites": len(read_sites()),
                "uploads": sum(1 for p in FILE_DIR.rglob("*") if p.is_file()),
                "storage_total": total,
                "storage_used": used,
                "storage_free": free
            })
            return

        if path == "/api/files":
            files = [{"name": f.name, "size": f.stat().st_size}
                     for f in FILE_DIR.iterdir() if f.is_file()]
            self.send_json(files)
            return

        if path.startswith("/api/download/"):
            name = unquote(path[len("/api/download/"):])
            if not name or Path(name).name != name:
                return self.send_error(404)
            target = FILE_DIR / name
            if not target.is_file():
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(target.stat().st_size))
            self.send_header("Content-Disposition",
                             "attachment; filename*=UTF-8''" + quote(name))
            self.end_headers()
            with target.open("rb") as stream:
                shutil.copyfileobj(stream, self.wfile)
            return

        if path == "/api/sites":
            self.send_json(read_sites())
            return

        if path.startswith("/site/"):
            parts = path.strip("/").split("/")
            if len(parts) < 2 or not re.fullmatch(r"[a-f0-9]{12}", parts[1]):
                return self.send_error(404)
            site = next((s for s in read_sites()
                         if isinstance(s, dict) and s.get("id") == parts[1]), None)
            if not site:
                return self.send_error(404)
            rest = "/".join(parts[2:]) or "index.html"
            if any(x in (".", "..") for x in rest.split("/")):
                return self.send_error(404)
            self.path = "/websites/" + parts[1] + "/" + rest
            return super().do_GET()

        return super().do_GET()

    def do_POST(self):
        # Public deployment is read-only until authenticated admin access is implemented.
        self.send_json({
            "error": "Admin access is disabled on the public deployment."
        }, 403)

    def log_message(self, fmt, *args):
        print("[TAJ WEB SYSTEM]", fmt % args)

print("TAJ WEB SYSTEM")
print(f"Listening on {HOST}:{PORT}")
ThreadingHTTPServer((HOST, PORT), HostingHandler).serve_forever()
