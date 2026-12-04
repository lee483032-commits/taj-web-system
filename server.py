from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit, unquote, quote
import json, shutil, re, os, base64, uuid, secrets, hmac, time, tempfile

BASE = Path(__file__).resolve().parent

# Keep the existing repository folders. Company pages are served from
# /company when present; otherwise /www is used.
COMPANY_WEB = BASE / "company"
if not (COMPANY_WEB / "index.html").is_file():
    COMPANY_WEB = BASE / "www"

WEBROOT = BASE / "websites"
HOSTING_DATA = BASE / "data"
PUBLIC_UPLOADS = BASE / "uploads" / "public"
SITES_DB = HOSTING_DATA / "sites.json"

# Company store data uses DATA_DIR on Render when configured.
DATA_DIR_CONFIGURED = bool(os.environ.get("DATA_DIR"))
COMPANY_DATA = Path(os.environ.get("DATA_DIR", str(BASE / "data"))).resolve()
APK_UPLOADS = COMPANY_DATA / "uploads"
ICON_UPLOADS = COMPANY_DATA / "icons"
APPS_DB = COMPANY_DATA / "apps.json"
SITE_DB = COMPANY_DATA / "site.json"

for folder in (WEBROOT, HOSTING_DATA, PUBLIC_UPLOADS, COMPANY_DATA, APK_UPLOADS, ICON_UPLOADS):
    folder.mkdir(parents=True, exist_ok=True)

if not SITES_DB.exists():
    SITES_DB.write_text("[]", encoding="utf-8")
if not APPS_DB.exists():
    APPS_DB.write_text("[]", encoding="utf-8")
if not SITE_DB.exists():
    SITE_DB.write_text(json.dumps({
        "company": "TAJ BUILDER APP COMPANY",
        "slogan": "Build • Create • Innovate • Grow"
    }, ensure_ascii=False), encoding="utf-8")

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "10000"))

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
MAX_APK_BYTES = 140 * 1024 * 1024
MAX_ICON_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = MAX_APK_BYTES * 4 // 3 + 2 * 1024 * 1024
SESSION_SECONDS = 8 * 60 * 60
SESSIONS = {}
ATTEMPTS = {}
ALLOWED_CATEGORIES = {"Android", "Tools", "Games", "Builder", "Other"}


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
        os.replace(temp_path, path)
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass


def read_json_list(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def read_sites():
    return read_json_list(SITES_DB)


def read_apps():
    return read_json_list(APPS_DB)


def read_site():
    try:
        data = json.loads(SITE_DB.read_text(encoding="utf-8"))
        return {
            "company": str(data.get("company", "TAJ BUILDER APP COMPANY"))[:100],
            "slogan": str(data.get("slogan", ""))[:200]
        }
    except Exception:
        return {
            "company": "TAJ BUILDER APP COMPANY",
            "slogan": "Build • Create • Innovate • Grow"
        }


def same_origin(handler):
    origin = handler.headers.get("Origin", "")
    host = handler.headers.get("Host", "")
    proto = handler.headers.get(
        "X-Forwarded-Proto",
        "https" if os.environ.get("RENDER") else "http"
    ).split(",")[0].strip()
    expected = f"{proto}://{host}"
    if origin:
        return hmac.compare_digest(origin.rstrip("/"), expected.rstrip("/"))
    return handler.headers.get("Sec-Fetch-Site", "") == "same-origin"


def check_password(password):
    return bool(ADMIN_PASSWORD) and hmac.compare_digest(
        password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")
    )


class UnifiedHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE), **kwargs)

    def log_message(self, fmt, *args):
        print("[TAJ WEB SYSTEM]", fmt % args)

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
        if not ADMIN_PASSWORD:
            self.send_json({"error": "ADMIN_PASSWORD is not configured"}, 503)
            return False
        if not same_origin(self):
            self.send_json({"error": "Invalid request origin"}, 403)
            return False
        if not self.is_admin():
            self.send_json({"error": "Admin login required"}, 401)
            return False
        return True

    def translate_path(self, path):
        # Serve the actual public pages from the repository root:
        # / -> index.html and /admin.html -> admin.html.
        # The separate company/ directory remains available at /company/.
        clean = unquote(urlsplit(path).path)
        if clean == "/admin":
            clean = "/admin.html"
        if clean.startswith("/company/"):
            relative = clean[len("/company/"):]
            return str((BASE / "company" / relative).resolve())
        return super().translate_path(clean)

    def do_GET(self):
        path = urlsplit(self.path).path

        # Company store public APIs
        if path == "/api/apps":
            return self.send_json(read_apps())
        if path == "/api/site":
            return self.send_json(read_site())

        if path.startswith("/app-icon/"):
            icon_id = path[len("/app-icon/"):]
            if not re.fullmatch(r"[a-f0-9]{32}", icon_id):
                return self.send_error(404)
            for ext, mime in (("png", "image/png"), ("jpg", "image/jpeg"), ("jpeg", "image/jpeg"), ("webp", "image/webp")):
                icon_path = ICON_UPLOADS / (icon_id + "." + ext)
                if icon_path.is_file():
                    self.send_response(200)
                    self.send_header("Content-Type", mime)
                    self.send_header("Content-Length", str(icon_path.stat().st_size))
                    self.send_header("Cache-Control", "public, max-age=86400")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    with icon_path.open("rb") as stream:
                        shutil.copyfileobj(stream, self.wfile)
                    return
            return self.send_error(404)

        if path.startswith("/download/"):
            app_id = path.rsplit("/", 1)[-1]
            if not re.fullmatch(r"[a-f0-9]{32}", app_id):
                return self.send_error(404, "APK not found")
            app = next((item for item in read_apps()
                        if isinstance(item, dict) and item.get("id") == app_id), None)
            apk_path = APK_UPLOADS / (app_id + ".apk")
            if not app or not apk_path.is_file():
                return self.send_error(404, "APK not found")
            safe_name = re.sub(
                r"[^A-Za-z0-9._-]", "_",
                str(app.get("apkName", "app.apk"))
            )[:120]
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.android.package-archive")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.send_header("Content-Length", str(apk_path.stat().st_size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            with apk_path.open("rb") as stream:
                shutil.copyfileobj(stream, self.wfile)
            return

        # Hosting dashboard redirect and status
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
                "uploads": sum(1 for item in PUBLIC_UPLOADS.rglob("*") if item.is_file()),
                "storage_total": total,
                "storage_used": used,
                "storage_free": free
            })
            return

        if path == "/api/files":
            files = [
                {"name": item.name, "size": item.stat().st_size}
                for item in PUBLIC_UPLOADS.iterdir() if item.is_file()
            ]
            return self.send_json(files)

        if path.startswith("/api/download/"):
            name = unquote(path[len("/api/download/"):])
            if not name or Path(name).name != name:
                return self.send_error(404)
            target = PUBLIC_UPLOADS / name
            if not target.is_file():
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(target.stat().st_size))
            self.send_header(
                "Content-Disposition",
                "attachment; filename*=UTF-8''" + quote(name)
            )
            self.end_headers()
            with target.open("rb") as stream:
                shutil.copyfileobj(stream, self.wfile)
            return

        if path == "/api/sites":
            return self.send_json(read_sites())

        if path.startswith("/site/"):
            parts = path.strip("/").split("/")
            if len(parts) < 2 or not re.fullmatch(r"[a-f0-9]{12}", parts[1]):
                return self.send_error(404)
            site = next((item for item in read_sites()
                         if isinstance(item, dict) and item.get("id") == parts[1]), None)
            if not site:
                return self.send_error(404)
            rest = "/".join(parts[2:]) or "index.html"
            if any(part in (".", "..") for part in rest.split("/")):
                return self.send_error(404)
            self.path = "/websites/" + parts[1] + "/" + rest
            return super().do_GET()

        # Never publish private data or source code.
        if (path in {"/server.py", "/.git", "/.env"}
                or path.startswith(("/data/", "/uploads/", "/.git/"))):
            return self.send_error(404)

        return super().do_GET()

    def do_POST(self):
        path = urlsplit(self.path).path

        # Company admin login
        if path == "/api/login":
            if not same_origin(self):
                return self.send_json({"error": "Invalid origin"}, 403)
            if not ADMIN_PASSWORD:
                return self.send_json({"error": "Admin password is not configured"}, 503)
            ip = self.client_address[0]
            now = time.time()
            recent = [stamp for stamp in ATTEMPTS.get(ip, []) if now - stamp < 300]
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
            cookie = (
                f"taj_admin={token}; Path=/; HttpOnly; SameSite=Strict; "
                f"Max-Age={SESSION_SECONDS}{secure}"
            )
            return self.send_json({"ok": True}, 200, cookie)

        if path == "/api/logout":
            if not same_origin(self):
                return self.send_json({"error": "Invalid origin"}, 403)
            SESSIONS.pop(self.session_token(), None)
            secure = "; Secure" if os.environ.get("RENDER") else ""
            return self.send_json(
                {"ok": True}, 200,
                "taj_admin=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + secure
            )

        # Company admin data changes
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

        if path == "/api/apps":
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
                icon_encoded = data.get("icon", "")
                if not name:
                    return self.send_json({"error": "App name required"}, 400)
                if category not in ALLOWED_CATEGORIES:
                    return self.send_json({"error": "Invalid app category"}, 400)
                if not filename.lower().endswith(".apk") or not isinstance(encoded, str) or not encoded:
                    return self.send_json({"error": "Valid APK required"}, 400)
                apk = base64.b64decode(encoded, validate=True)
                if len(apk) > MAX_APK_BYTES or not apk.startswith(b"PK"):
                    return self.send_json({"error": "Invalid APK or file exceeds 140 MiB"}, 400)

                icon_ext = ""
                icon_bytes = b""
                if icon_encoded:
                    if not isinstance(icon_encoded, str) or "," not in icon_encoded:
                        return self.send_json({"error": "Invalid icon image"}, 400)
                    header, icon_b64 = icon_encoded.split(",", 1)
                    mime_to_ext = {
                        "data:image/png;base64": "png",
                        "data:image/jpeg;base64": "jpg",
                        "data:image/webp;base64": "webp"
                    }
                    icon_ext = mime_to_ext.get(header.lower(), "")
                    if not icon_ext:
                        return self.send_json({"error": "Икон бояд PNG, JPG ё WEBP бошад."}, 400)
                    try:
                        icon_bytes = base64.b64decode(icon_b64, validate=True)
                    except Exception:
                        return self.send_json({"error": "Invalid icon image"}, 400)
                    if not icon_bytes or len(icon_bytes) > MAX_ICON_BYTES:
                        return self.send_json({"error": "Икон бояд то 2 MB бошад."}, 400)
                    signatures = {
                        "png": icon_bytes.startswith(b"\x89PNG\r\n\x1a\n"),
                        "jpg": icon_bytes.startswith(b"\xff\xd8\xff"),
                        "webp": len(icon_bytes) >= 12 and icon_bytes[:4] == b"RIFF" and icon_bytes[8:12] == b"WEBP"
                    }
                    if not signatures.get(icon_ext, False):
                        return self.send_json({"error": "Файли икон дуруст нест."}, 400)

                app_id = uuid.uuid4().hex
                target = APK_UPLOADS / (app_id + ".apk")
                temp = APK_UPLOADS / (app_id + ".tmp")
                temp.write_bytes(apk)
                os.replace(temp, target)
                icon_url = ""
                if icon_bytes and icon_ext:
                    icon_target = ICON_UPLOADS / (app_id + "." + icon_ext)
                    icon_temp = ICON_UPLOADS / (app_id + ".tmp")
                    icon_temp.write_bytes(icon_bytes)
                    os.replace(icon_temp, icon_target)
                    icon_url = "/app-icon/" + app_id

                apps = read_apps()
                app = {
                    "id": app_id, "name": name, "desc": desc,
                    "category": category, "version": version, "apkName": filename,
                    "iconUrl": icon_url
                }
                apps.append(app)
                atomic_json(APPS_DB, apps)
                return self.send_json({"ok": True, "app": app}, 201)
            except Exception:
                return self.send_json({"error": "Upload failed or invalid data"}, 400)

        # Keep the existing public hosting file/site creation APIs disabled.
        # This prevents anonymous visitors from uploading or deleting server files.
        if path in ("/api/files", "/api/delete", "/api/sites"):
            return self.send_json({
                "error": "Hosting admin write access is disabled on this public deployment."
            }, 403)

        return self.send_error(404)

    def do_DELETE(self):
        if not self.require_admin():
            return
        match = re.fullmatch(r"/api/apps/([a-f0-9]{32})", urlsplit(self.path).path)
        if not match:
            return self.send_error(404)
        app_id = match.group(1)
        apps = read_apps()
        updated = [item for item in apps
                   if isinstance(item, dict) and item.get("id") != app_id]
        if len(updated) == len(apps):
            return self.send_json({"error": "Not found"}, 404)
        atomic_json(APPS_DB, updated)
        apk_path = APK_UPLOADS / (app_id + ".apk")
        try:
            apk_path.unlink()
        except FileNotFoundError:
            pass
        for ext in ("png", "jpg", "jpeg", "webp"):
            try:
                (ICON_UPLOADS / (app_id + "." + ext)).unlink()
            except FileNotFoundError:
                pass
        return self.send_json({"ok": True})


if __name__ == "__main__":
    print("TAJ WEB SYSTEM + TAJ BUILDER APP COMPANY")
    print(f"Company website folder: {COMPANY_WEB}")
    print(f"Listening on {HOST}:{PORT}")
    if not ADMIN_PASSWORD:
        print("WARNING: ADMIN_PASSWORD is not set; company admin login is disabled.")
    if not DATA_DIR_CONFIGURED:
        print("WARNING: DATA_DIR is not set; uploads and data use ephemeral Render storage.")
    ThreadingHTTPServer((HOST, PORT), UnifiedHandler).serve_forever()
