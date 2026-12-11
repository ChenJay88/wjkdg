# -*- coding: utf-8 -*-
"""
文件快递柜 (wjkdg.com) — encrypted file/text transfer.

The server only ever stores ciphertext: encryption/decryption happens in the
browser with WebCrypto (AES-256-GCM); the key lives in the share link's URL
fragment and is never sent to the server.

Storage is pluggable. Each item records which backend holds its ciphertext:
  - local   : files under DATA_DIR/blobs
  - s3      : any S3-compatible object storage (AWS S3 / Cloudflare R2 /
              MinIO / 阿里云 OSS / 腾讯云 COS ...), stdlib SigV4 client
  - webdav  : any WebDAV server (Nextcloud, 群晖, Alist ...), Basic/Digest
  - ftp     : FTP / FTPS (explicit TLS), stdlib ftplib
  - sftp    : SFTP via paramiko (bundled in the Docker image)
All backends stream: uploads spool to a local temp file first, then stream
into the backend (S3 uses multipart above 64 MB, so the 5 GB single-PUT cap
does not apply); downloads stream out with Range support, so multi-GB items
never sit in RAM. To add another backend later: add its config keys to
DEFAULT_SETTINGS and branches in the storage_* dispatchers.
"""
import base64
import ftplib
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from flask import Flask, abort, jsonify, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

DATA_DIR = os.environ.get("DATA_DIR", "/data")
BLOB_DIR = os.path.join(DATA_DIR, "blobs")
TMP_DIR = os.path.join(DATA_DIR, "tmp")
DB_PATH = os.path.join(DATA_DIR, "items.db")
ABS_MAX_BYTES = 10 * 1024 * 1024 * 1024  # hard ceiling: 10 GB total per item
EXPIRY_OPTIONS = {3600, 86400, 604800, 2592000}  # 1h / 1d / 7d / 30d
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
BACKENDS = ("local", "s3", "webdav", "ftp", "sftp")

os.makedirs(BLOB_DIR, exist_ok=True)
os.makedirs(TMP_DIR, exist_ok=True)

DEFAULT_SETTINGS = {
    "uploads_enabled": "1",
    "max_file_size_mb": "100",
    "max_items_total": "0",          # 0 = unlimited
    "max_uploads_per_ip_day": "0",   # 0 = unlimited
    "min_free_disk_gb": "15",        # local backend: refuse uploads that would leave less free disk (0 = off)
    "max_text_chars": "200000",
    "default_backend": "local",
    # S3-compatible
    "s3_endpoint": "",               # empty = AWS, e.g. https://<acct>.r2.cloudflarestorage.com
    "s3_bucket": "",
    "s3_region": "us-east-1",        # R2: auto
    "s3_access_key": "",
    "s3_secret_key": "",
    "s3_prefix": "wjkdg",
    "s3_path_style": "1",
    # WebDAV
    "webdav_url": "",
    "webdav_username": "",
    "webdav_password": "",
    "webdav_prefix": "wjkdg",
    # FTP / FTPS
    "ftp_host": "",
    "ftp_port": "21",
    "ftp_username": "",
    "ftp_password": "",
    "ftp_prefix": "wjkdg",
    "ftp_tls": "0",                  # 1 = explicit FTPS (AUTH TLS)
    # SFTP
    "sftp_host": "",
    "sftp_port": "22",
    "sftp_username": "",
    "sftp_password": "",
    "sftp_prefix": "wjkdg",
    # admin
    "admin_password_hash": "",
}
SECRET_SETTING_KEYS = {"s3_secret_key", "webdav_password", "ftp_password",
                       "sftp_password", "admin_password_hash"}

app = Flask(__name__, static_folder="static")


def _kdf_version(value):
    """Normalize a client-supplied KDF version: 0=legacy random key,
    1=PBKDF2, 2=Argon2id. Anything else falls back to 0."""
    try:
        version = int(value)
    except (TypeError, ValueError):
        return 0
    return version if version in (0, 1, 2) else 0
app.config["MAX_CONTENT_LENGTH"] = ABS_MAX_BYTES + 8 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = 7 * 24 * 3600


def _load_or_create_secret_key():
    path = os.path.join(DATA_DIR, "secret_key")
    if os.path.exists(path):
        with open(path) as fh:
            return fh.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w") as fh:
        fh.write(key)
    os.chmod(path, 0o600)
    return key


app.secret_key = _load_or_create_secret_key()


# --------------------------------------------------------------------------- #
# database / settings
# --------------------------------------------------------------------------- #
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS items (
                code TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                size INTEGER NOT NULL,
                created INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                burn INTEGER NOT NULL DEFAULT 0,
                downloads INTEGER NOT NULL DEFAULT 0,
                backend TEXT NOT NULL DEFAULT 'local',
                storage_key TEXT,
                ip_hash TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )"""
        )
        # migrations for databases created by v1
        cols = {r[1] for r in conn.execute("PRAGMA table_info(items)")}
        if "backend" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN backend TEXT NOT NULL DEFAULT 'local'")
        if "storage_key" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN storage_key TEXT")
        if "ip_hash" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN ip_hash TEXT")
        if "kdf" not in cols:
            conn.execute("ALTER TABLE items ADD COLUMN kdf INTEGER NOT NULL DEFAULT 0")
        conn.execute("UPDATE items SET storage_key = code || '.bin' WHERE storage_key IS NULL")
        for k, v in DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
        row = conn.execute("SELECT value FROM settings WHERE key = 'admin_password_hash'").fetchone()
        if not row or not row[0]:
            pw = secrets.token_urlsafe(12)
            conn.execute(
                "UPDATE settings SET value = ? WHERE key = 'admin_password_hash'",
                (generate_password_hash(pw),),
            )
            pwfile = os.path.join(DATA_DIR, "admin-password.txt")
            with open(pwfile, "w") as fh:
                fh.write(pw + "\n")
            os.chmod(pwfile, 0o600)


def get_setting(key):
    with db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None:
        return DEFAULT_SETTINGS.get(key, "")
    return row[0]


def get_settings():
    out = dict(DEFAULT_SETTINGS)
    with db() as conn:
        for row in conn.execute("SELECT key, value FROM settings"):
            out[row[0]] = row[1]
    return out


def set_settings(pairs):
    with db() as conn:
        for k, v in pairs.items():
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (k, v),
            )


def setting_int(key, default=0):
    try:
        return int(get_setting(key))
    except (TypeError, ValueError):
        return default


def effective_max_bytes():
    mb = setting_int("max_file_size_mb", 100)
    mb = max(1, min(mb, ABS_MAX_BYTES // (1024 * 1024)))
    return mb * 1024 * 1024


def client_ip_hash():
    ip = (
        request.headers.get("CF-Connecting-IP")
        or (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        or request.remote_addr
        or "unknown"
    )
    return hashlib.sha256(ip.encode()).hexdigest()


# --------------------------------------------------------------------------- #
# storage backends
# --------------------------------------------------------------------------- #
class StorageError(Exception):
    pass


STREAM_CHUNK = 256 * 1024
S3_MULTIPART_THRESHOLD = 64 * 1024 * 1024   # above this, use multipart upload
S3_PART_SIZE = 16 * 1024 * 1024             # 10 GB max item -> <= 640 parts


def _local_path(key):
    return os.path.join(BLOB_DIR, os.path.basename(key))


def _hash_file(path, start=0, length=None):
    h = hashlib.sha256()
    remaining = length
    with open(path, "rb") as fh:
        fh.seek(start)
        while remaining is None or remaining > 0:
            want = STREAM_CHUNK if remaining is None else min(STREAM_CHUNK, remaining)
            data = fh.read(want)
            if not data:
                break
            h.update(data)
            if remaining is not None:
                remaining -= len(data)
    return h.hexdigest()


def _http_open(url, method, headers, body_file=None, body_len=None, timeout=300):
    """Open an HTTP(S) request, streaming body_file if given.

    Returns (status, headers_dict_lowercase, response). The caller owns the
    response and must read/close it. Redirects and auth challenges are the
    caller's job (they need to rewind the body)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.netloc, timeout=timeout)
    elif parts.scheme == "http":
        conn = http.client.HTTPConnection(parts.netloc, timeout=timeout)
    else:
        raise StorageError("不支持的地址协议: " + (parts.scheme or "(空)"))
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn.putrequest(method, path, skip_accept_encoding=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    if body_len is not None:
        conn.putheader("Content-Length", str(body_len))
    conn.endheaders()
    if body_file is not None:
        while True:
            data = body_file.read(STREAM_CHUNK)
            if not data:
                break
            conn.send(data)
    resp = conn.getresponse()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    return resp.status, resp_headers, resp


def _read_error_body(resp):
    try:
        return resp.read(4096).decode("utf-8", "replace")[:300]
    except Exception:
        return ""
    finally:
        resp.close()


# ---- S3-compatible -------------------------------------------------------- #
def _s3_cfg():
    s = get_settings()
    return {
        "endpoint": s["s3_endpoint"].strip().rstrip("/"),
        "bucket": s["s3_bucket"].strip(),
        "region": s["s3_region"].strip() or "us-east-1",
        "access": s["s3_access_key"].strip(),
        "secret": s["s3_secret_key"],
        "prefix": s["s3_prefix"].strip().strip("/"),
        "path_style": s["s3_path_style"] == "1",
    }


def _s3_object_key(cfg, code):
    prefix = cfg["prefix"]
    return (prefix + "/" if prefix else "") + code + ".bin"


def _s3_url(cfg, object_key, query=None):
    endpoint = cfg["endpoint"] or ("https://s3." + cfg["region"] + ".amazonaws.com")
    quoted = urllib.parse.quote(object_key, safe="/")
    if cfg["path_style"]:
        url = endpoint + "/" + cfg["bucket"] + "/" + quoted
    else:
        parts = urllib.parse.urlsplit(endpoint)
        host = cfg["bucket"] + "." + parts.netloc
        url = urllib.parse.urlunsplit((parts.scheme, host, "/" + quoted, "", ""))
    if query:
        url += "?" + urllib.parse.urlencode(query)
    return url


def _s3_signed_headers(cfg, method, url, payload_hash, extra=None):
    """SigV4 headers for one request. extra: dict of additional headers to
    sign and send (e.g. Range)."""
    if not cfg["bucket"] or not cfg["access"] or not cfg["secret"]:
        raise StorageError("S3 尚未配置完整（bucket / access key / secret key）")
    now = time.gmtime()
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
    date_stamp = time.strftime("%Y%m%d", now)
    parts = urllib.parse.urlsplit(url)
    headers = {
        "host": parts.netloc,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if extra:
        for k, v in extra.items():
            headers[k.lower()] = v
    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join("%s:%s\n" % (k, headers[k].strip()) for k in sorted(headers))
    query_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    canonical_query = "&".join(
        "%s=%s" % (urllib.parse.quote(k, safe="-_.~"), urllib.parse.quote(v, safe="-_.~"))
        for k, v in sorted(query_pairs)
    )
    canonical_request = "\n".join(
        [method, parts.path, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    scope = date_stamp + "/" + cfg["region"] + "/s3/aws4_request"
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()]
    )

    def _sign(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_signing = _sign(_sign(_sign(_sign(("AWS4" + cfg["secret"]).encode(), date_stamp),
                                   cfg["region"]), "s3"), "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    out = {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            "AWS4-HMAC-SHA256 Credential=" + cfg["access"] + "/" + scope
            + ", SignedHeaders=" + signed_headers + ", Signature=" + signature
        ),
    }
    if extra:
        out.update(extra)
    return out


def _s3_open(cfg, method, object_key, query=None, payload_hash=None,
             body_file=None, body_len=None, extra=None):
    url = _s3_url(cfg, object_key, query)
    if payload_hash is None:
        payload_hash = hashlib.sha256(b"").hexdigest()
    headers = _s3_signed_headers(cfg, method, url, payload_hash, extra)
    if body_len is not None:
        headers["Content-Type"] = "application/octet-stream"
    try:
        return _http_open(url, method, headers, body_file, body_len)
    except (OSError, http.client.HTTPException) as e:
        raise StorageError("S3 连接失败: %s" % e)


def _s3_check(status, resp, method):
    if status == 404:
        resp.close()
        raise FileNotFoundError("s3 object not found")
    if status >= 400:
        raise StorageError("S3 %s 失败 HTTP %s: %s" % (method, status, _read_error_body(resp)))


def _s3_small(cfg, method, object_key, query=None, data=None):
    """Small request/response ops: DELETE, multipart init/complete/abort."""
    import io
    payload_hash = hashlib.sha256(data or b"").hexdigest()
    status, headers, resp = _s3_open(
        cfg, method, object_key, query=query, payload_hash=payload_hash,
        body_file=io.BytesIO(data) if data is not None else None,
        body_len=len(data) if data is not None else None,
    )
    _s3_check(status, resp, method)
    body = resp.read()
    resp.close()
    return headers, body


def _s3_put_file(cfg, key, path, size):
    if size <= S3_MULTIPART_THRESHOLD:
        with open(path, "rb") as fh:
            status, _h, resp = _s3_open(
                cfg, "PUT", key, payload_hash=_hash_file(path),
                body_file=fh, body_len=size)
        _s3_check(status, resp, "PUT")
        resp.read()
        resp.close()
        return
    # Multipart: single PUT is capped at 5 GB by S3; items here can be 10 GB.
    _h, body = _s3_small(cfg, "POST", key, query={"uploads": ""})
    m = re.search(rb"<UploadId>([^<]+)</UploadId>", body)
    if not m:
        raise StorageError("S3 分片上传初始化失败: %s" % body[:300].decode("utf-8", "replace"))
    upload_id = m.group(1).decode()
    etags = []
    try:
        offset = 0
        part_no = 1
        while offset < size:
            part_len = min(S3_PART_SIZE, size - offset)
            with open(path, "rb") as fh:
                fh.seek(offset)
                part = fh.read(part_len)
            import io
            status, headers, resp = _s3_open(
                cfg, "PUT", key,
                query={"partNumber": str(part_no), "uploadId": upload_id},
                payload_hash=hashlib.sha256(part).hexdigest(),
                body_file=io.BytesIO(part), body_len=part_len)
            _s3_check(status, resp, "PUT part")
            resp.read()
            resp.close()
            etag = headers.get("etag", "").strip('"')
            if not etag:
                raise StorageError("S3 分片 %d 未返回 ETag" % part_no)
            etags.append((part_no, etag))
            offset += part_len
            part_no += 1
        xml = ["<CompleteMultipartUpload>"]
        for n, etag in etags:
            xml.append("<Part><PartNumber>%d</PartNumber><ETag>\"%s\"</ETag></Part>" % (n, etag))
        xml.append("</CompleteMultipartUpload>")
        _h, body = _s3_small(cfg, "POST", key, query={"uploadId": upload_id},
                             data="".join(xml).encode())
        # Complete can return HTTP 200 with an <Error> body.
        if b"<Error>" in body:
            raise StorageError("S3 分片合并失败: %s" % body[:300].decode("utf-8", "replace"))
    except Exception:
        try:
            _s3_small(cfg, "DELETE", key, query={"uploadId": upload_id})
        except Exception:
            pass
        raise


# ---- WebDAV --------------------------------------------------------------- #
def _dav_cfg():
    s = get_settings()
    return {
        "url": s["webdav_url"].strip().rstrip("/"),
        "username": s["webdav_username"].strip(),
        "password": s["webdav_password"],
        "prefix": s["webdav_prefix"].strip().strip("/"),
    }


def _dav_object_key(cfg, code):
    prefix = cfg["prefix"]
    return (prefix + "/" if prefix else "") + code + ".bin"


def _dav_digest_header(cfg, method, uri, challenge):
    params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    qop = params.get("qop", "")
    algorithm = params.get("algorithm", "MD5")
    if algorithm.upper() not in ("MD5", ""):
        raise StorageError("WebDAV 服务器要求不支持的 Digest 算法: " + algorithm)
    ha1 = hashlib.md5((cfg["username"] + ":" + realm + ":" + cfg["password"]).encode()).hexdigest()
    ha2 = hashlib.md5((method + ":" + uri).encode()).hexdigest()
    parts = [
        'username="%s"' % cfg["username"],
        'realm="%s"' % realm,
        'nonce="%s"' % nonce,
        'uri="%s"' % uri,
    ]
    if "auth" in qop.split(","):
        cnonce = secrets.token_hex(8)
        response = hashlib.md5(
            ("%s:%s:00000001:%s:auth:%s" % (ha1, nonce, cnonce, ha2)).encode()).hexdigest()
        parts += ['qop=auth', 'nc=00000001', 'cnonce="%s"' % cnonce]
    else:
        response = hashlib.md5(("%s:%s:%s" % (ha1, nonce, ha2)).encode()).hexdigest()
    parts.append('response="%s"' % response)
    if params.get("opaque"):
        parts.append('opaque="%s"' % params["opaque"])
    return "Digest " + ", ".join(parts)


def _dav_open(cfg, method, path, body_file=None, body_len=None, extra=None):
    """One WebDAV request with Basic/Digest auth and redirect following.
    body_file must be seekable so it can be resent after 401/redirect."""
    if not cfg["url"]:
        raise StorageError("WebDAV 尚未配置地址")
    url = cfg["url"] + "/" + urllib.parse.quote(path, safe="/")
    auth = None
    if cfg["username"]:
        token = base64.b64encode((cfg["username"] + ":" + cfg["password"]).encode()).decode()
        auth = "Basic " + token
    for _attempt in range(8):
        headers = dict(extra or {})
        if auth:
            headers["Authorization"] = auth
        if body_len is not None:
            headers["Content-Type"] = "application/octet-stream"
        if body_file is not None:
            body_file.seek(0)
        try:
            status, resp_headers, resp = _http_open(url, method, headers, body_file, body_len)
        except (OSError, http.client.HTTPException) as e:
            raise StorageError("WebDAV 连接失败: %s" % e)
        if status == 401 and cfg["username"]:
            challenge = resp_headers.get("www-authenticate", "")
            resp.read()
            resp.close()
            if challenge.lower().startswith("digest") and not (auth or "").startswith("Digest"):
                uri = urllib.parse.urlsplit(url).path
                auth = _dav_digest_header(cfg, method, uri, challenge)
                continue
            raise StorageError("WebDAV 认证失败（用户名/密码不对）")
        if status in (301, 302, 307, 308) and resp_headers.get("location"):
            location = urllib.parse.urljoin(url, resp_headers["location"])
            resp.read()
            resp.close()
            # Credentials only follow redirects to the same host.
            if urllib.parse.urlsplit(location).netloc != urllib.parse.urlsplit(url).netloc:
                auth = None
            url = location
            continue
        return status, resp_headers, resp
    raise StorageError("WebDAV 重定向/认证次数过多")


def _dav_check(status, resp, method):
    if status == 404:
        resp.close()
        raise FileNotFoundError("webdav object not found")
    if status >= 400:
        raise StorageError("WebDAV %s 失败 HTTP %s: %s" % (method, status, _read_error_body(resp)))


def _dav_mkdirs(cfg, object_key):
    parts = object_key.split("/")[:-1]
    cur = ""
    for part in parts:
        cur = (cur + "/" + part) if cur else part
        try:
            status, _h, resp = _dav_open(cfg, "MKCOL", cur)
            resp.read()
            resp.close()
        except (StorageError, FileNotFoundError):
            pass  # already exists etc.


# ---- FTP / FTPS ----------------------------------------------------------- #
def _ftp_cfg():
    s = get_settings()
    return {
        "host": s["ftp_host"].strip(),
        "port": setting_int("ftp_port", 21) or 21,
        "username": s["ftp_username"].strip(),
        "password": s["ftp_password"],
        "prefix": s["ftp_prefix"].strip().strip("/"),
        "tls": s["ftp_tls"] == "1",
    }


def _ftp_connect(cfg):
    if not cfg["host"]:
        raise StorageError("FTP 尚未配置主机")
    try:
        ftp = ftplib.FTP_TLS(timeout=60) if cfg["tls"] else ftplib.FTP(timeout=60)
        ftp.connect(cfg["host"], cfg["port"], timeout=60)
        ftp.login(cfg["username"] or "anonymous", cfg["password"] or "anonymous@")
        if cfg["tls"]:
            ftp.prot_p()
    except (OSError, ftplib.Error) as e:
        raise StorageError("FTP 连接/登录失败: %s" % e)
    return ftp


def _ftp_mkdirs(ftp, prefix):
    if not prefix:
        return
    cur = ""
    for part in prefix.split("/"):
        cur = (cur + "/" + part) if cur else part
        try:
            ftp.mkd(cur)
        except ftplib.Error:
            pass  # already exists etc.


# ---- SFTP ----------------------------------------------------------------- #
def _sftp_cfg():
    s = get_settings()
    return {
        "host": s["sftp_host"].strip(),
        "port": setting_int("sftp_port", 22) or 22,
        "username": s["sftp_username"].strip(),
        "password": s["sftp_password"],
        "prefix": s["sftp_prefix"].strip().strip("/"),
    }


def _sftp_connect(cfg):
    """Returns (transport, sftp_client). Host keys are accepted on first
    connect (TOFU without persistence) — acceptable for a ciphertext store,
    and documented in the install guide."""
    if not cfg["host"] or not cfg["username"]:
        raise StorageError("SFTP 尚未配置完整（主机 / 用户名）")
    try:
        import paramiko
    except ImportError:
        raise StorageError("服务器未安装 paramiko，SFTP 不可用（Docker 镜像已内置）")
    transport = None
    try:
        transport = paramiko.Transport((cfg["host"], cfg["port"]))
        transport.connect(username=cfg["username"], password=cfg["password"])
        return transport, paramiko.SFTPClient.from_transport(transport)
    except Exception as e:
        if transport is not None:
            transport.close()
        raise StorageError("SFTP 连接/登录失败: %s" % e)


def _sftp_mkdirs(sftp, prefix):
    if not prefix:
        return
    cur = ""
    for part in prefix.split("/"):
        cur = (cur + "/" + part) if cur else part
        try:
            sftp.stat(cur)
        except OSError:
            sftp.mkdir(cur)


def _prefixed_key(prefix, code):
    return (prefix + "/" if prefix else "") + code + ".bin"


# ---- dispatch ------------------------------------------------------------- #
def storage_save(backend, code, tmp_path):
    """Move/copy the spooled temp file into the backend. Returns storage_key.
    Remote backends stream from disk; the caller removes tmp_path."""
    size = os.path.getsize(tmp_path)
    if backend == "local":
        key = code + ".bin"
        os.replace(tmp_path, _local_path(key))
        return key
    if backend == "s3":
        cfg = _s3_cfg()
        key = _s3_object_key(cfg, code)
        _s3_put_file(cfg, key, tmp_path, size)
        return key
    if backend == "webdav":
        cfg = _dav_cfg()
        key = _dav_object_key(cfg, code)
        _dav_mkdirs(cfg, key)
        with open(tmp_path, "rb") as fh:
            status, _h, resp = _dav_open(cfg, "PUT", key, body_file=fh, body_len=size)
        _dav_check(status, resp, "PUT")
        resp.read()
        resp.close()
        return key
    if backend == "ftp":
        cfg = _ftp_cfg()
        key = _prefixed_key(cfg["prefix"], code)
        ftp = _ftp_connect(cfg)
        try:
            _ftp_mkdirs(ftp, cfg["prefix"])
            with open(tmp_path, "rb") as fh:
                ftp.storbinary("STOR " + key, fh, blocksize=STREAM_CHUNK)
        except (OSError, ftplib.Error) as e:
            raise StorageError("FTP 上传失败: %s" % e)
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        return key
    if backend == "sftp":
        cfg = _sftp_cfg()
        key = _prefixed_key(cfg["prefix"], code)
        transport, sftp = _sftp_connect(cfg)
        try:
            _sftp_mkdirs(sftp, cfg["prefix"])
            with open(tmp_path, "rb") as fh:
                sftp.putfo(fh, key, file_size=size)
        except OSError as e:
            raise StorageError("SFTP 上传失败: %s" % e)
        finally:
            sftp.close()
            transport.close()
        return key
    raise StorageError("未知存储后端: " + backend)


def _stream_from(resp, limit):
    remaining = limit
    try:
        while remaining is None or remaining > 0:
            want = STREAM_CHUNK if remaining is None else min(STREAM_CHUNK, remaining)
            data = resp.read(want)
            if not data:
                break
            if remaining is not None:
                remaining -= len(data)
            yield data
    finally:
        resp.close()


def storage_stream(backend, key, start=0, end=None):
    """Open ciphertext for streaming read of bytes [start, end] (end None =
    to EOF). Opens eagerly so missing objects raise before the response
    starts; returns an iterator the caller must exhaust or close."""
    limit = None if end is None else end - start + 1
    if backend == "local":
        path = _local_path(key)
        if not os.path.exists(path):
            raise FileNotFoundError("local blob missing")
        fh = open(path, "rb")
        fh.seek(start)
        return _stream_from(fh, limit)
    if backend == "s3":
        cfg = _s3_cfg()
        extra = {}
        if start or end is not None:
            extra["Range"] = "bytes=%d-%s" % (start, "" if end is None else end)
        status, _h, resp = _s3_open(cfg, "GET", key, extra=extra or None)
        _s3_check(status, resp, "GET")
        return _stream_from(resp, limit)
    if backend == "webdav":
        cfg = _dav_cfg()
        extra = {}
        if start or end is not None:
            extra["Range"] = "bytes=%d-%s" % (start, "" if end is None else end)
        status, _h, resp = _dav_open(cfg, "GET", key, extra=extra or None)
        _dav_check(status, resp, "GET")
        # A server ignoring Range returns 200 with the whole object; skip
        # the prefix ourselves so the caller still gets the right slice.
        if start and status == 200:
            to_skip = start
            while to_skip > 0:
                skipped = resp.read(min(STREAM_CHUNK, to_skip))
                if not skipped:
                    break
                to_skip -= len(skipped)
        return _stream_from(resp, limit)
    if backend == "ftp":
        cfg = _ftp_cfg()
        ftp = _ftp_connect(cfg)
        try:
            ftp.voidcmd("TYPE I")
            sock = ftp.transfercmd("RETR " + key, rest=start or None)
        except ftplib.error_perm as e:
            ftp.close()
            if str(e).startswith("550"):
                raise FileNotFoundError("ftp object not found")
            raise StorageError("FTP 读取失败: %s" % e)
        except (OSError, ftplib.Error) as e:
            ftp.close()
            raise StorageError("FTP 读取失败: %s" % e)

        def gen():
            remaining = limit
            try:
                while remaining is None or remaining > 0:
                    want = STREAM_CHUNK if remaining is None else min(STREAM_CHUNK, remaining)
                    data = sock.recv(want)
                    if not data:
                        break
                    if remaining is not None:
                        remaining -= len(data)
                    yield data
            finally:
                sock.close()
                try:
                    ftp.voidresp()
                    ftp.quit()
                except Exception:
                    ftp.close()
        return gen()
    if backend == "sftp":
        cfg = _sftp_cfg()
        transport, sftp = _sftp_connect(cfg)
        try:
            fh = sftp.open(key, "rb")
        except OSError:
            sftp.close()
            transport.close()
            raise FileNotFoundError("sftp object not found")
        fh.seek(start)
        fh.set_pipelined(True)

        def gen():
            try:
                yield from _stream_from(fh, limit)
            finally:
                transport.close()
        return gen()
    raise StorageError("未知存储后端: " + backend)


def storage_read(backend, key):
    return b"".join(storage_stream(backend, key))


def storage_delete(backend, key):
    try:
        if backend == "local":
            os.remove(_local_path(key))
        elif backend == "s3":
            _s3_small(_s3_cfg(), "DELETE", key)
        elif backend == "webdav":
            status, _h, resp = _dav_open(_dav_cfg(), "DELETE", key)
            resp.read()
            resp.close()
            if status >= 400 and status != 404:
                raise StorageError("WebDAV DELETE HTTP %s" % status)
        elif backend == "ftp":
            ftp = _ftp_connect(_ftp_cfg())
            try:
                ftp.delete(key)
            finally:
                try:
                    ftp.quit()
                except Exception:
                    ftp.close()
        elif backend == "sftp":
            transport, sftp = _sftp_connect(_sftp_cfg())
            try:
                sftp.remove(key)
            finally:
                sftp.close()
                transport.close()
    except (OSError, FileNotFoundError, StorageError, ftplib.Error):
        pass


def storage_test(backend):
    """Write + read back + delete a tiny probe object. Returns (ok, message)."""
    probe_code = "probe" + secrets.token_hex(3)
    tmp = os.path.join(TMP_DIR, probe_code + ".part")
    payload = ("wjkdg-storage-test-" + probe_code).encode()
    try:
        with open(tmp, "wb") as fh:
            fh.write(payload)
        key = storage_save(backend, probe_code, tmp)
        back = storage_read(backend, key)
        storage_delete(backend, key)
        if back != payload:
            return False, "回读内容不一致"
        return True, "连接正常，写入/读取/删除都通过"
    except FileNotFoundError:
        return False, "写入后回读不到（对象不存在）"
    except StorageError as e:
        return False, str(e)
    except Exception as e:  # keep the admin UI informative
        return False, "异常: %s" % e
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


# --------------------------------------------------------------------------- #
# items
# --------------------------------------------------------------------------- #
def delete_item(code):
    with db() as conn:
        row = conn.execute("SELECT backend, storage_key FROM items WHERE code = ?", (code,)).fetchone()
    if row:
        storage_delete(row["backend"], row["storage_key"] or (code + ".bin"))
    with db() as conn:
        conn.execute("DELETE FROM items WHERE code = ?", (code,))


def get_item(code):
    with db() as conn:
        row = conn.execute("SELECT * FROM items WHERE code = ?", (code,)).fetchone()
    if row is None:
        return None
    if row["expires"] <= int(time.time()):
        delete_item(code)
        return "expired"
    return row


def new_code():
    with db() as conn:
        while True:
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
            if conn.execute("SELECT 1 FROM items WHERE code = ?", (code,)).fetchone() is None:
                return code


# --------------------------------------------------------------------------- #
# public routes
# --------------------------------------------------------------------------- #
@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if request.path.startswith("/static/") or request.path in (
        "/favicon.ico",
        "/favicon.svg",
        "/apple-touch-icon.png",
    ):
        resp.headers["Cache-Control"] = "public, max-age=604800"
    return resp


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/admin")
def admin_page():
    return send_from_directory(app.static_folder, "admin.html")


@app.route("/favicon.ico")
def favicon_ico():
    return send_from_directory(app.static_folder, "favicon.ico", mimetype="image/x-icon")


@app.route("/favicon.svg")
def favicon_svg():
    return send_from_directory(app.static_folder, "favicon.svg", mimetype="image/svg+xml")


@app.route("/apple-touch-icon.png")
def apple_touch_icon():
    return send_from_directory(app.static_folder, "apple-touch-icon.png")


@app.route("/api/health")
def health():
    return jsonify({"ok": True})


@app.route("/api/config")
def public_config():
    return jsonify(
        {
            "uploads_enabled": get_setting("uploads_enabled") == "1",
            "max_file_size_mb": effective_max_bytes() // (1024 * 1024),
            "max_file_bytes": effective_max_bytes(),
            "max_text_chars": setting_int("max_text_chars", 200000),
            "expiry_options": sorted(EXPIRY_OPTIONS),
        }
    )


@app.route("/api/upload", methods=["POST"])
def upload():
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    blob = request.files.get("blob")
    if blob is None:
        return jsonify({"error": "missing_blob"}), 400
    kind = request.form.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    try:
        expires_in = int(request.form.get("expires_in", "86400"))
    except ValueError:
        return jsonify({"error": "bad_expiry"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    burn = 1 if request.form.get("burn") == "1" else 0
    kdf = _kdf_version(request.form.get("kdf"))
    requested_code = (request.form.get("code") or "").strip().upper()
    if requested_code:
        if len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code):
            return jsonify({"error": "bad_code"}), 400
        with db() as conn:
            taken = conn.execute("SELECT 1 FROM items WHERE code = ?", (requested_code,)).fetchone()
        if taken:
            return jsonify({"error": "code_taken"}), 409

    max_bytes = effective_max_bytes()
    if kind == "text":
        # ciphertext is ~1x the UTF-8 text; allow 3 bytes/char + overhead
        max_bytes = min(max_bytes, setting_int("max_text_chars", 200000) * 3 + 4096)

    ip_hash = client_ip_hash()
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
        max_total = setting_int("max_items_total", 0)
        if max_total > 0 and total >= max_total:
            return jsonify({"error": "storage_full"}), 429
        per_day = setting_int("max_uploads_per_ip_day", 0)
        if per_day > 0:
            day_start = int(time.time()) - int(time.time()) % 86400
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM items WHERE ip_hash = ? AND created >= ?",
                (ip_hash, day_start),
            ).fetchone()["c"]
            if cnt >= per_day:
                return jsonify({"error": "rate_limited"}), 429

    tmp_path = os.path.join(TMP_DIR, secrets.token_hex(8) + ".part")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = blob.stream.read(1024 * 256)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    return jsonify({"error": "too_large"}), 413
                out.write(chunk)
        if size == 0:
            return jsonify({"error": "empty"}), 400
        err = _disk_guard_error(size, already_on_disk=size)
        if err:
            return err

        backend = get_setting("default_backend")
        if backend not in BACKENDS:
            backend = "local"
        code = requested_code or new_code()
        try:
            storage_key = storage_save(backend, code, tmp_path)
        except StorageError as e:
            return jsonify({"error": "storage_error", "detail": str(e)}), 502

        now = int(time.time())
        with db() as conn:
            conn.execute(
                "INSERT INTO items (code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (code, kind, size, now, now + expires_in, burn, backend, storage_key, ip_hash, kdf),
            )
        return jsonify({"code": code, "expires_at": now + expires_in, "size": size, "backend": backend})
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


# --------------------------------------------------------------------------- #
# chunked upload (parallel parts -> assemble -> store)
# Long-haul single streams get throttled/lossy; the browser uploads the
# ciphertext in 4 MB parts with several connections in parallel and retries
# per part. Sessions live in TMP_DIR/up-<id>/ and are cleaned up after 1 h.
# --------------------------------------------------------------------------- #
UPLOAD_CHUNK_MAX = 8 * 1024 * 1024


def _validate_code(requested_code):
    if len(requested_code) != 6 or any(c not in CODE_ALPHABET for c in requested_code):
        return jsonify({"error": "bad_code"}), 400
    with db() as conn:
        taken = conn.execute("SELECT 1 FROM items WHERE code = ?", (requested_code,)).fetchone()
    if taken:
        return jsonify({"error": "code_taken"}), 409
    return None


def _disk_guard_error(total_size, already_on_disk=0):
    """Refuse a local-backend upload that would eat into the free-disk reserve.

    The locker shares its host (and disk) with other sites, and uploads are
    anonymous: without this, a handful of max-size items can fill the disk
    and take every site on the box down. already_on_disk counts bytes of
    this same upload already written (chunk parts / assembled tmp), so the
    check at completion does not double-count them.
    """
    if not total_size or get_setting("default_backend") != "local":
        return None
    reserve_gb = setting_int("min_free_disk_gb", 15)
    if reserve_gb <= 0:
        return None
    try:
        free = shutil.disk_usage(DATA_DIR).free
    except OSError:
        return None
    if free + already_on_disk - total_size < reserve_gb * 1024 ** 3:
        return jsonify({"error": "storage_full"}), 429
    return None


def _limits_error(kind, total_size, ip_hash, already_on_disk=0):
    """Shared quota checks for single-shot and chunked uploads."""
    if get_setting("uploads_enabled") != "1":
        return jsonify({"error": "uploads_disabled"}), 403
    max_bytes = effective_max_bytes()
    if kind == "text":
        max_bytes = min(max_bytes, setting_int("max_text_chars", 200000) * 3 + 4096)
    if total_size is not None and total_size > max_bytes:
        return jsonify({"error": "too_large"}), 413
    with db() as conn:
        max_total = setting_int("max_items_total", 0)
        if max_total > 0:
            total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
            if total >= max_total:
                return jsonify({"error": "storage_full"}), 429
        per_day = setting_int("max_uploads_per_ip_day", 0)
        if per_day > 0:
            day_start = int(time.time()) - int(time.time()) % 86400
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM items WHERE ip_hash = ? AND created >= ?",
                (ip_hash, day_start),
            ).fetchone()["c"]
            if cnt >= per_day:
                return jsonify({"error": "rate_limited"}), 429
    return _disk_guard_error(total_size, already_on_disk)


def _store_and_insert(tmp_path, code, kind, size, expires_in, burn, kdf, ip_hash):
    backend = get_setting("default_backend")
    if backend not in BACKENDS:
        backend = "local"
    storage_key = storage_save(backend, code, tmp_path)
    now = int(time.time())
    with db() as conn:
        conn.execute(
            "INSERT INTO items (code, kind, size, created, expires, burn, backend, storage_key, ip_hash, kdf)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (code, kind, size, now, now + expires_in, burn, backend, storage_key, ip_hash, kdf),
        )
    return {"code": code, "expires_at": now + expires_in, "size": size, "backend": backend}


def _session_dir(upload_id):
    if not upload_id or not re.fullmatch(r"[a-f0-9]{16}", upload_id):
        return None
    return os.path.join(TMP_DIR, "up-" + upload_id)


def _load_session(upload_id):
    sdir = _session_dir(upload_id)
    if not sdir or not os.path.isdir(sdir):
        return None, None
    try:
        with open(os.path.join(sdir, "meta.json")) as fh:
            return sdir, json.load(fh)
    except (OSError, ValueError):
        return None, None


@app.route("/api/upload/init", methods=["POST"])
def upload_init():
    data = request.get_json(silent=True) or {}
    kind = data.get("kind", "")
    if kind not in ("file", "text"):
        return jsonify({"error": "bad_kind"}), 400
    try:
        expires_in = int(data.get("expires_in", 86400))
        total_size = int(data.get("total_size", 0))
        chunks = int(data.get("chunks", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "bad_params"}), 400
    if expires_in not in EXPIRY_OPTIONS:
        return jsonify({"error": "bad_expiry"}), 400
    if total_size <= 0 or not (1 <= chunks <= 3000):
        return jsonify({"error": "bad_params"}), 400
    requested_code = (data.get("code") or "").strip().upper()
    if requested_code:
        err = _validate_code(requested_code)
        if err:
            return err
    ip_hash = client_ip_hash()
    err = _limits_error(kind, total_size, ip_hash)
    if err:
        return err
    upload_id = secrets.token_hex(8)
    sdir = _session_dir(upload_id)
    os.makedirs(sdir, exist_ok=True)
    meta = {
        "kind": kind,
        "expires_in": expires_in,
        "burn": 1 if data.get("burn") else 0,
        "code": requested_code,
        "kdf": _kdf_version(data.get("kdf")),
        "total_size": total_size,
        "chunks": chunks,
        "ip_hash": ip_hash,
        "created": int(time.time()),
    }
    with open(os.path.join(sdir, "meta.json"), "w") as fh:
        json.dump(meta, fh)
    return jsonify({"upload_id": upload_id})


@app.route("/api/upload/part", methods=["POST"])
def upload_part():
    upload_id = request.form.get("upload_id", "")
    sdir, meta = _load_session(upload_id)
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    try:
        index = int(request.form.get("index", "-1"))
    except ValueError:
        return jsonify({"error": "bad_index"}), 400
    if not (0 <= index < meta["chunks"]):
        return jsonify({"error": "bad_index"}), 400
    chunk = request.files.get("chunk")
    if chunk is None:
        return jsonify({"error": "missing_chunk"}), 400
    path = os.path.join(sdir, "part-%05d" % index)
    size = 0
    with open(path, "wb") as out:
        while True:
            data = chunk.stream.read(1024 * 256)
            if not data:
                break
            size += len(data)
            if size > UPLOAD_CHUNK_MAX:
                out.close()
                os.remove(path)
                return jsonify({"error": "chunk_too_large"}), 413
            out.write(data)
    part_names = [n for n in os.listdir(sdir) if n.startswith("part-")]
    received_bytes = sum(os.path.getsize(os.path.join(sdir, n)) for n in part_names)
    if received_bytes > meta["total_size"]:
        # Declared total was checked at init; parts beyond it are abuse and
        # would otherwise let one session park far more than the cap on disk.
        shutil.rmtree(sdir, ignore_errors=True)
        return jsonify({"error": "too_large"}), 413
    return jsonify({"ok": True, "received": len(part_names)})


@app.route("/api/upload/complete", methods=["POST"])
def upload_complete():
    data = request.get_json(silent=True) or {}
    upload_id = data.get("upload_id", "")
    sdir, meta = _load_session(upload_id)
    if meta is None:
        return jsonify({"error": "no_session"}), 404
    parts = []
    for i in range(meta["chunks"]):
        p = os.path.join(sdir, "part-%05d" % i)
        if not os.path.exists(p):
            return jsonify({"error": "missing_parts"}), 400
        parts.append(p)
    tmp_path = os.path.join(TMP_DIR, secrets.token_hex(8) + ".part")
    size = 0
    try:
        with open(tmp_path, "wb") as out:
            for p in parts:
                with open(p, "rb") as fh:
                    while True:
                        data = fh.read(1024 * 256)
                        if not data:
                            break
                        size += len(data)
                        out.write(data)
        if size != meta["total_size"]:
            os.remove(tmp_path)
            shutil.rmtree(sdir, ignore_errors=True)
            return jsonify({"error": "size_mismatch"}), 400
        err = _limits_error(meta["kind"], size, meta["ip_hash"], already_on_disk=size)
        if err:
            os.remove(tmp_path)
            shutil.rmtree(sdir, ignore_errors=True)
            return err
        code = meta["code"] or new_code()
        if meta["code"]:
            err = _validate_code(meta["code"])
            if err:
                os.remove(tmp_path)
                shutil.rmtree(sdir, ignore_errors=True)
                return err
        result = _store_and_insert(
            tmp_path, code, meta["kind"], size, meta["expires_in"],
            meta["burn"], meta["kdf"], meta["ip_hash"],
        )
        return jsonify(result)
    except StorageError as e:
        return jsonify({"error": "storage_error", "detail": str(e)}), 502
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        shutil.rmtree(sdir, ignore_errors=True)


@app.route("/api/upload/abort", methods=["POST"])
def upload_abort():
    data = request.get_json(silent=True) or {}
    sdir = _session_dir(data.get("upload_id", ""))
    if sdir:
        shutil.rmtree(sdir, ignore_errors=True)
    return jsonify({"ok": True})


@app.route("/api/item/<code>")
def item_info(code):
    row = get_item(code.upper())
    if row is None:
        return jsonify({"error": "not_found"}), 404
    if row == "expired":
        return jsonify({"error": "expired"}), 410
    return jsonify(
        {
            "code": row["code"],
            "kind": row["kind"],
            "size": row["size"],
            "created": row["created"],
            "expires": row["expires"],
            "burn": bool(row["burn"]),
            "downloads": row["downloads"],
            "kdf": int(row["kdf"]) if "kdf" in row.keys() and row["kdf"] is not None else 0,
        }
    )


@app.route("/api/fetch/<code>")
def fetch(code):
    code = code.upper()
    row = get_item(code)
    if row is None:
        abort(404)
    if row == "expired":
        abort(410)
    total = row["size"]
    status = 200
    start, end = 0, total - 1
    count_download = True
    range_header = request.headers.get("Range")
    if range_header and not row["burn"]:
        # Range lets the browser pull the ciphertext over several parallel
        # connections; burn-after-read items always go in one full response.
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
        if m and (m.group(1) or m.group(2)):
            if not m.group(1):  # suffix range: last N bytes
                start = max(0, total - int(m.group(2)))
                end = total - 1
            else:
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else total - 1
            end = min(end, total - 1)
            if start >= total:
                return app.response_class(b"", status=416, headers={"Content-Range": "bytes */%d" % total})
            if start > 0 or end < total - 1:
                status = 206
                count_download = start == 0
    try:
        stream = storage_stream(row["backend"], row["storage_key"] or (code + ".bin"), start, end)
    except FileNotFoundError:
        abort(404)
    except StorageError:
        abort(502)
    if count_download and not row["burn"]:
        with db() as conn:
            conn.execute("UPDATE items SET downloads = downloads + 1 WHERE code = ?", (code,))
    burn = bool(row["burn"])

    def body():
        try:
            yield from stream
        finally:
            # Burn-after-read: destroy once the response is done (or the
            # client disconnects mid-stream — the code is spent either way).
            if burn:
                delete_item(code)

    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(end - start + 1),
        "Content-Disposition": "attachment; filename=cipher.bin",
    }
    if status == 206:
        headers["Content-Range"] = "bytes %d-%d/%d" % (start, end, total)
    return app.response_class(body(), status=status,
                              mimetype="application/octet-stream", headers=headers)


# --------------------------------------------------------------------------- #
# admin
# --------------------------------------------------------------------------- #
_login_failures = {}


def admin_required(fn):
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return jsonify({"error": "unauthorized"}), 401
        return fn(*args, **kwargs)

    wrapper.__name__ = fn.__name__
    return wrapper


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    # behind nginx/Cloudflare remote_addr is always 127.0.0.1; key the
    # failure counter by the real client IP so one person's typos cannot
    # lock everyone out
    ip = (
        request.headers.get("CF-Connecting-IP")
        or request.headers.get("X-Real-IP")
        or (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        or request.remote_addr
        or "?"
    )
    now = time.time()
    fails = [t for t in _login_failures.get(ip, []) if now - t < 600]
    if len(fails) >= 10:
        return jsonify({"error": "too_many_attempts"}), 429
    data = request.get_json(silent=True) or {}
    pw = data.get("password", "")
    if pw and check_password_hash(get_setting("admin_password_hash"), pw):
        session["admin"] = True
        session.permanent = True
        _login_failures.pop(ip, None)
        return jsonify({"ok": True})
    fails.append(now)
    _login_failures[ip] = fails
    return jsonify({"error": "bad_password"}), 403


@app.route("/api/admin/logout", methods=["POST"])
def admin_logout():
    session.pop("admin", None)
    return jsonify({"ok": True})


@app.route("/api/admin/me")
def admin_me():
    return jsonify({"logged_in": bool(session.get("admin"))})


@app.route("/api/admin/stats")
@admin_required
def admin_stats():
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM items").fetchone()
        by_backend = conn.execute(
            "SELECT backend, COUNT(*) AS c, COALESCE(SUM(size),0) AS s FROM items GROUP BY backend"
        ).fetchall()
        day_start = int(time.time()) - int(time.time()) % 86400
        today = conn.execute(
            "SELECT COUNT(*) AS c FROM items WHERE created >= ?", (day_start,)
        ).fetchone()["c"]
    usage = shutil.disk_usage(DATA_DIR)
    return jsonify(
        {
            "items": total["c"],
            "bytes": total["s"],
            "today_uploads": today,
            "by_backend": {r["backend"]: {"items": r["c"], "bytes": r["s"]} for r in by_backend},
            "disk": {"total": usage.total, "used": usage.used, "free": usage.free},
            "default_backend": get_setting("default_backend"),
        }
    )


@app.route("/api/admin/settings")
@admin_required
def admin_settings_get():
    s = get_settings()
    out = {k: v for k, v in s.items() if k not in SECRET_SETTING_KEYS}
    out["s3_secret_key_set"] = bool(s["s3_secret_key"])
    out["webdav_password_set"] = bool(s["webdav_password"])
    out["ftp_password_set"] = bool(s["ftp_password"])
    out["sftp_password_set"] = bool(s["sftp_password"])
    return jsonify(out)


@app.route("/api/admin/settings", methods=["POST"])
@admin_required
def admin_settings_post():
    data = request.get_json(silent=True) or {}
    pairs = {}
    editable = set(DEFAULT_SETTINGS) - {"admin_password_hash"}
    for key, value in data.items():
        if key.endswith("_clear") and key[:-6] in SECRET_SETTING_KEYS:
            if str(value) == "1":
                pairs[key[:-6]] = ""  # explicit clear of a saved secret
            continue
        if key not in editable:
            continue
        if key in SECRET_SETTING_KEYS and (value is None or str(value) == ""):
            continue  # empty secret field = keep existing
        pairs[key] = str(value)
    # validation
    for key in ("max_file_size_mb", "max_items_total", "max_uploads_per_ip_day", "max_text_chars", "min_free_disk_gb"):
        if key in pairs:
            try:
                v = int(pairs[key])
            except ValueError:
                return jsonify({"error": "bad_number", "field": key}), 400
            if v < 0:
                return jsonify({"error": "bad_number", "field": key}), 400
    if "max_file_size_mb" in pairs and not (1 <= int(pairs["max_file_size_mb"]) <= ABS_MAX_BYTES // (1024 * 1024)):
        return jsonify({"error": "max_file_size_out_of_range"}), 400
    if pairs.get("uploads_enabled") not in (None, "0", "1"):
        return jsonify({"error": "bad_bool", "field": "uploads_enabled"}), 400
    if pairs.get("s3_path_style") not in (None, "0", "1"):
        return jsonify({"error": "bad_bool", "field": "s3_path_style"}), 400
    if pairs.get("ftp_tls") not in (None, "0", "1"):
        return jsonify({"error": "bad_bool", "field": "ftp_tls"}), 400
    for key in ("ftp_port", "sftp_port"):
        if key in pairs:
            try:
                v = int(pairs[key])
            except ValueError:
                return jsonify({"error": "bad_number", "field": key}), 400
            if not (1 <= v <= 65535):
                return jsonify({"error": "bad_number", "field": key}), 400
    if pairs.get("default_backend") not in (None,) + BACKENDS:
        return jsonify({"error": "bad_backend"}), 400
    set_settings(pairs)
    return jsonify({"ok": True})


@app.route("/api/admin/storage/test", methods=["POST"])
@admin_required
def admin_storage_test():
    data = request.get_json(silent=True) or {}
    backend = data.get("backend", "")
    if backend not in BACKENDS:
        return jsonify({"error": "bad_backend"}), 400
    ok, message = storage_test(backend)
    return jsonify({"ok": ok, "message": message})


@app.route("/api/admin/items")
@admin_required
def admin_items():
    try:
        limit = max(1, min(int(request.args.get("limit", 50)), 200))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        limit, offset = 50, 0
    q = (request.args.get("q") or "").strip().upper()
    with db() as conn:
        if q:
            rows = conn.execute(
                "SELECT code, kind, size, created, expires, burn, downloads, backend FROM items"
                " WHERE code LIKE ? ORDER BY created DESC LIMIT ? OFFSET ?",
                ("%" + q + "%", limit, offset),
            ).fetchall()
            total = conn.execute("SELECT COUNT(*) AS c FROM items WHERE code LIKE ?", ("%" + q + "%",)).fetchone()["c"]
        else:
            rows = conn.execute(
                "SELECT code, kind, size, created, expires, burn, downloads, backend FROM items"
                " ORDER BY created DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = conn.execute("SELECT COUNT(*) AS c FROM items").fetchone()["c"]
    return jsonify({"total": total, "items": [dict(r) for r in rows]})


@app.route("/api/admin/items/<code>", methods=["DELETE"])
@admin_required
def admin_item_delete(code):
    delete_item(code.upper())
    return jsonify({"ok": True})


@app.route("/api/admin/password", methods=["POST"])
@admin_required
def admin_password():
    data = request.get_json(silent=True) or {}
    current = data.get("current", "")
    new = data.get("new", "")
    if not check_password_hash(get_setting("admin_password_hash"), current):
        return jsonify({"error": "bad_current_password"}), 403
    if len(new) < 8:
        return jsonify({"error": "password_too_short"}), 400
    set_settings({"admin_password_hash": generate_password_hash(new)})
    return jsonify({"ok": True})


# --------------------------------------------------------------------------- #
# cleanup
# --------------------------------------------------------------------------- #
def cleanup_loop():
    while True:
        time.sleep(600)
        now = int(time.time())
        try:
            with db() as conn:
                rows = conn.execute("SELECT code FROM items WHERE expires <= ?", (now,)).fetchall()
            for r in rows:
                delete_item(r["code"])
            for name in os.listdir(TMP_DIR):
                path = os.path.join(TMP_DIR, name)
                if os.path.isdir(path) and name.startswith("up-"):
                    if now - os.path.getmtime(path) > 3600:
                        shutil.rmtree(path, ignore_errors=True)
                elif os.path.isfile(path) and now - os.path.getmtime(path) > 3600:
                    os.remove(path)
        except Exception:
            pass


init_db()
threading.Thread(target=cleanup_loop, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
