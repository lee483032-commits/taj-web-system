from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from http.cookies import SimpleCookie
from urllib.parse import urlparse
import os, json, base64, uuid, re, secrets, hashlib, hmac, time, tempfile

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "www" if (ROOT / "www" / "index.html").exists() else ROOT

# On Render, attach a persistent disk mounted at /var/data and set DATA_DIR=/var/data.
DATA_DIR_CONFIGURED = bool(os.environ.get("DATA_DIR"))
DATA = Path(os.environ.get("DATA_DIR", str(ROOT / "data"))).resolve()
UPLOADS = DATA / "uploads"
DB = DATA / "apps.json"
SITE_DB = DATA / "site.json"

DATA.mkdir(parents=True, exist_ok=True)
UPLOADS.mkdir(parents=True, exist_ok=True)
if not DB.exists():
    DB.write_text("[]", encoding="utf-8")
if not SITE_DB.exists():
    SITE_DB.write_text(json.dumps({
        "company": "TAJ BUILDER APP COMPANY",
        "slogan": "Build • Create • Innovate • Grow"
    }, ensure_ascii=False), encoding="utf-8")

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
MAX_APK_BYTES = 140 * 1024 * 1024
MAX_JSON_BYTES = MAX_APK_BYTES * 4 // 3 + 2 * 1024 * 1024
SESSION_SECONDS = 8 * 60 * 60
SESSIONS = {}
ATTEMPTS = {}
ALLOWED_CATEGORIES = {"Android", "Tools", "Games", "Builder", "Other"}

def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass

def read_apps():
    try:
        data = json.loads(DB.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []

def read_site():
    try:
        data = json.loads(SITE_DB.read_text(encoding="utf-8"))
        return {
            "company": str(data.get("company", "TAJ BUILDER APP COMPANY"))[:100],
            "slogan": str(data.get("slogan", ""))[:200]
        }
    except Exception:
        return {"company": "TAJ BUILDER APP COMPANY", "slogan": "Build • Create • Innovate • Grow"}

def same_origin(handler):
    origin = handler.headers.get("Origin", "")
    host = handler.headers.get("Host", "")
    proto = handler.headers.get("X-Forwarded-Proto", "https" if os.environ.get("RENDER") else "http").split(",")[0].strip()
    expected = f"{proto}://{host}"
    if origin:
        return hmac.compare_digest(origin.rstrip("/"), expected.rstrip("/"))
    return handler.headers.get("Sec-Fetch-Site", "") == "same-origin"

def check_password(password):
    # Password is supplied as a Render environment secret, never stored in the repository.
    return bool(ADMIN_PASSWORD) and hmac.compare_digest(
        password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")
    )

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB), **kwargs)

    def log_message(self, fmt, *args):
        # Keep request logs, but never log request bodies or cookies.
        super().log_message(fmt, *args)

    def send_json(self, data, status=200, cookie=None):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def read_body(self, limit):
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid content length")
        if size <= 0 or size > limit:
            raise ValueError("Request body is empty or too large")
        body = self.rfile.read(size)
        if len(body) != size:
            raise ValueError("Incomplete request")
        return body

    def session_token(self):
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            return cookie["taj_admin"].value
        except Exception:
            return ""

    def is_admin(self):
        token = self.session_token()
        expiry = SESSIONS.get(token, 0)
        if expiry > time.time():
            return True
        SESSIONS.pop(token, None)
        return False

    def require_admin(self):
        if not DATA_DIR_CONFIGURED:
            self.send_json({"error": "Admin changes are disabled until a persistent Render disk is mounted and DATA_DIR is configured"}, 503)
            return False
        if not same_origin(self):
            self.send_json({"error": "Invalid request origin"}, 403)
            return False
        if not self.is_admin():
            self.send_json({"error": "Admin login required"}, 401)
            return False
        return True

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/apps":
            return self.send_json(read_apps())
        if path == "/api/site":
            return self.send_json(read_site())

        if path.startswith("/download/"):
            app_id = path.rsplit("/", 1)[-1]
            if not re.fullmatch(r"[a-f0-9]{32}", app_id):
                return self.send_error(404, "APK not found")
            app = next((x for x in read_apps() if x.get("id") == app_id), None)
            file_path = UPLOADS / (app_id + ".apk")
            if not app or not file_path.is_file():
                return self.send_error(404, "APK not found")
            safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', str(app.get("apkName", "app.apk")))[:120]
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.android.package-archive")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.send_header("Content-Length", str(file_path.stat().st_size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            with file_path.open("rb") as f:
                while chunk := f.read(256 * 1024):
                    self.wfile.write(chunk)
            return

        # Do not expose server source, private data, uploads, or repository metadata.
        if path in {"/server.py", "/.git", "/.env"} or path.startswith(("/data/", "/uploads/", "/.git/")):
            return self.send_error(404)
        if path == "/admin":
            self.send_response(302)
            self.send_header("Location", "/admin.html")
            self.end_headers()
            return
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/api/login":
            if not same_origin(self):
                return self.send_json({"error": "Invalid origin"}, 403)
            if not ADMIN_PASSWORD:
                return self.send_json({"error": "Admin password is not configured on the server"}, 503)
            ip = self.client_address[0]
            now = time.time()
            recent = [t for t in ATTEMPTS.get(ip, []) if now - t < 300]
            if len(recent) >= 5:
                ATTEMPTS[ip] = recent
                return self.send_json({"error": "Too many attempts. Wait 5 minutes."}, 429)
            try:
                data = json.loads(self.read_body(4096))
                password = str(data.get("password", ""))
            except Exception:
                return self.send_json({"error": "Invalid request"}, 400)
            if not check_password(password):
                recent.append(now)
                ATTEMPTS[ip] = recent
                return self.send_json({"error": "Рамз нодуруст аст."}, 401)
            ATTEMPTS.pop(ip, None)
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = now + SESSION_SECONDS
            secure = "; Secure" if os.environ.get("RENDER") else ""
            cookie = f"taj_admin={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}{secure}"
            return self.send_json({"ok": True}, 200, cookie)

        if path == "/api/logout":
            if not same_origin(self):
                return self.send_json({"error": "Invalid origin"}, 403)
            SESSIONS.pop(self.session_token(), None)
            secure = "; Secure" if os.environ.get("RENDER") else ""
            return self.send_json({"ok": True}, 200,
                "taj_admin=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + secure)

        if path == "/api/site":
            if not self.require_admin():
                return
            try:
                data = json.loads(self.read_body(8192))
                site = {
                    "company": str(data.get("company", "")).strip()[:100],
                    "slogan": str(data.get("slogan", "")).strip()[:200]
                }
                if not site["company"]:
                    return self.send_json({"error": "Company name required"}, 400)
                atomic_json(SITE_DB, site)
                return self.send_json({"ok": True, "site": site})
            except Exception:
                return self.send_json({"error": "Invalid site settings"}, 400)

        if path != "/api/apps":
            return self.send_error(404)
        if not self.require_admin():
            return

        try:
            data = json.loads(self.read_body(MAX_JSON_BYTES))
            name = str(data.get("name", "")).strip()[:100]
            desc = str(data.get("desc", ""))[:2000]
            category = str(data.get("category", "Other")).strip()
            version = str(data.get("version", "")).strip()[:40]
            filename = Path(str(data.get("filename", "app.apk"))).name
            encoded = data.get("file", "")
            if not name:
                return self.send_json({"error": "App name required"}, 400)
            if category not in ALLOWED_CATEGORIES:
                return self.send_json({"error": "Invalid app category"}, 400)
            if not filename.lower().endswith(".apk") or not isinstance(encoded, str) or not encoded:
                return self.send_json({"error": "Valid APK required"}, 400)
            apk = base64.b64decode(encoded, validate=True)
            if len(apk) > MAX_APK_BYTES or not apk.startswith(b"PK"):
                return self.send_json({"error": "Invalid APK or file exceeds 140 MiB"}, 400)

            app_id = uuid.uuid4().hex
            target = UPLOADS / (app_id + ".apk")
            temp = UPLOADS / (app_id + ".tmp")
            temp.write_bytes(apk)
            os.replace(temp, target)

            apps = read_apps()
            app = {"id": app_id, "name": name, "desc": desc,
                   "category": category, "version": version, "apkName": filename}
            apps.append(app)
            atomic_json(DB, apps)
            return self.send_json({"ok": True, "app": app}, 201)
        except Exception:
            return self.send_json({"error": "Upload failed or invalid data"}, 400)

    def do_DELETE(self):
        if not self.require_admin():
            return
        match = re.fullmatch(r"/api/apps/([a-f0-9]{32})", urlparse(self.path).path)
        if not match:
            return self.send_error(404)
        app_id = match.group(1)
        apps = read_apps()
        updated = [x for x in apps if x.get("id") != app_id]
        if len(updated) == len(apps):
            return self.send_json({"error": "Not found"}, 404)
        atomic_json(DB, updated)
        file_path = UPLOADS / (app_id + ".apk")
        try:
            file_path.unlink()
        except FileNotFoundError:
            pass
        return self.send_json({"ok": True})

    def translate_path(self, path):
        # Static files are served only from WEB; private paths are blocked in do_GET.
        return super().translate_path(path)

if __name__ == "__main__":
    host = "0.0.0.0"
    port = int(os.environ.get("PORT", "10000"))
    print(f"TAJ BUILDER APP COMPANY listening on {host}:{port}")
    print(f"Static web root: {WEB}")
    print(f"Data directory: {DATA}")
    if not ADMIN_PASSWORD:
        print("WARNING: ADMIN_PASSWORD is not set; admin login is disabled.")
    if not os.environ.get("DATA_DIR"):
        print("WARNING: DATA_DIR is not set; data is on ephemeral local storage.")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
