import json
import csv
import io
import sys
import pwd
import ipaddress
import concurrent.futures
from contextvars import ContextVar
from urllib.request import build_opener, HTTPRedirectHandler
from runtime_support import (bounded_run, mount_entries, mount_options, password_hash, valid_password_hash, verify_password, token_hash, backup_encode, backup_decode, csv_safe, BACKUP_LIMIT)
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
import uuid
import threading
from functools import wraps
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request as URLRequest, urlopen
from typing import Any, Dict, List, Optional

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse
from remote_browser import discover
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field, field_validator, model_validator

APP_VERSION = (Path(__file__).resolve().parent / "VERSION").read_text().strip() if (Path(__file__).resolve().parent / "VERSION").exists() else (Path(__file__).resolve().parent.parent / "VERSION").read_text().strip()
APP_NAME = "PackMount"

CONFIG_DIR = Path(os.getenv("PACKMOUNT_CONFIG_DIR", "/config"))
DB_PATH = CONFIG_DIR / "packmount.db"
FERNET_KEY_PATH = CONFIG_DIR / "fernet.key"
SESSION_SECRET_PATH = CONFIG_DIR / "session.secret"

MOUNT_ROOT = Path(os.getenv("PACKMOUNT_MOUNT_ROOT", "/mnt/packmount")).resolve()
REMOTE_ROOT = Path(os.getenv("PACKMOUNT_REMOTE_ROOT", "/run/packmount/sources")).resolve()
CREDENTIAL_ROOT = Path(os.getenv("PACKMOUNT_CREDENTIAL_ROOT", "/run/packmount/credentials")).resolve()
SMB_CONF_PATH = Path(os.getenv("PACKMOUNT_SMB_CONF", "/etc/samba/smb.conf"))
NFS_EXPORTS_PATH = Path(os.getenv("PACKMOUNT_NFS_EXPORTS", "/etc/exports.d/packmount.exports"))

DEFAULT_ALLOWED_ROOTS = "/data"
LOCK = threading.RLock()
STOP = threading.Event()
RETRY = max(15, int(os.getenv("PACKMOUNT_RETRY_SECONDS", "60")))
LOG_LIMIT = max(100, int(os.getenv("PACKMOUNT_LOG_LIMIT", "10000")))
LOGIN_ATTEMPTS = deque()
SETTINGS = {}
MOUNT_CONTEXT = ContextVar('mount_id', default=None)
RECOVERY_THREAD = None
SERVICE_OBSERVATION = {}
SUSPENDED_SHARES = set()
PROBE_TIMEOUT = 5
PROBE_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix='packmount-probe')
PROBES = {}
PROBE_LOCK = threading.Lock()

def enabled(kind):
    return bool(SETTINGS.get("samba_enabled" if kind == "smb" else "nfs_enabled", os.getenv("PACKMOUNT_ENABLE_SAMBA" if kind == "smb" else "PACKMOUNT_ENABLE_NFSD", "true").lower() == "true"))

def serialized(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        with LOCK:
            return fn(*args, **kwargs)
    return wrapped
ALLOWED_LOCAL_ROOTS = [
    Path(p.strip()).resolve()
    for p in os.getenv("PACKMOUNT_ALLOWED_LOCAL_ROOTS", DEFAULT_ALLOWED_ROOTS).split(",")
    if p.strip()
]

TRUSTED_LOCAL_ROOTS = tuple(ALLOWED_LOCAL_ROOTS)
WEB_USERNAME = os.getenv("PACKMOUNT_USER", "admin")
WEB_PASSWORD = os.getenv("PACKMOUNT_PASSWORD", "change-me-now")
SMB_WORKGROUP = os.getenv("PACKMOUNT_SMB_WORKGROUP", "WORKGROUP")
SESSION_MAX_AGE = int(os.getenv("PACKMOUNT_SESSION_MAX_AGE", "86400"))
COMMAND_TIMEOUT = int(os.getenv("PACKMOUNT_COMMAND_TIMEOUT", "45"))

SAFE_SHARE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
SAFE_MOUNT_NAME_RE = re.compile(r"^[A-Za-z0-9_. -]{1,80}$")
NFS_SOURCE_RE = re.compile(r"^[A-Za-z0-9_.:-]+:/.*$")

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title=APP_NAME, version=APP_VERSION)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_runtime_dirs() -> None:
    for path in [CONFIG_DIR, MOUNT_ROOT, REMOTE_ROOT, CREDENTIAL_ROOT]:
        path.mkdir(parents=True, exist_ok=True)
    try:
        (CONFIG_DIR / ".keep").touch(exist_ok=True)
    except Exception:
        pass


def load_or_create_text_secret(path: Path, length: int = 64) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.chmod(0o600)
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = secrets.token_urlsafe(length)
    with path.open("x", encoding="utf-8") as secret_file:
        os.fchmod(secret_file.fileno(), 0o600)
        secret_file.write(value)
    return value


def get_serializer() -> URLSafeTimedSerializer:
    secret = os.getenv("PACKMOUNT_SESSION_SECRET") or load_or_create_text_secret(SESSION_SECRET_PATH)
    return URLSafeTimedSerializer(secret_key=secret, salt="packmount-session")


def get_fernet() -> Fernet:
    FERNET_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if FERNET_KEY_PATH.exists():
        FERNET_KEY_PATH.chmod(0o600)
        key = FERNET_KEY_PATH.read_bytes().strip()
        try:
            return Fernet(key)
        except Exception as exc:
            raise RuntimeError("Invalid Fernet key; restore /config/fernet.key from backup") from exc
    key = Fernet.generate_key()
    with FERNET_KEY_PATH.open("xb") as secret_file:
        os.fchmod(secret_file.fileno(), 0o600)
        secret_file.write(key)
    return Fernet(key)


def encrypt_secret(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    return get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_secret(value: Optional[str]) -> str:
    if not value:
        return ""
    try:
        return get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise RuntimeError("Cannot decrypt stored source password; check /config/fernet.key") from exc


@contextmanager
def db() -> sqlite3.Connection:
    ensure_runtime_dirs()
    conn = sqlite3.connect(DB_PATH, timeout=30)
    DB_PATH.chmod(0o600)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA trusted_schema=OFF")
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mounts (
                id TEXT PRIMARY KEY,
                source_type TEXT NOT NULL,
                source_path TEXT NOT NULL,
                source_username TEXT,
                source_password_enc TEXT,
                mount_to TEXT NOT NULL UNIQUE,
                mount_name TEXT NOT NULL,
                automount INTEGER NOT NULL DEFAULT 0,
                read_only INTEGER NOT NULL DEFAULT 0,
                remote_mount_point TEXT,
                status TEXT NOT NULL DEFAULT 'Created',
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS shares (
                id TEXT PRIMARY KEY,
                share_type TEXT NOT NULL,
                share_name TEXT NOT NULL,
                path TEXT NOT NULL,
                permission TEXT NOT NULL DEFAULT 'rw',
                allow_guest INTEGER NOT NULL DEFAULT 0,
                allow_network INTEGER NOT NULL DEFAULT 1,
                allowed_clients TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                level TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_created ON logs(id DESC)")
        conn.execute("CREATE TABLE IF NOT EXISTS sequences (name TEXT PRIMARY KEY, value INTEGER NOT NULL)")
        if "fsid" not in {row[1] for row in conn.execute("PRAGMA table_info(shares)")}:
            conn.execute("ALTER TABLE shares ADD COLUMN fsid INTEGER")
        if "desired_running" not in {row[1] for row in conn.execute("PRAGMA table_info(mounts)")}:
            conn.execute("ALTER TABLE mounts ADD COLUMN desired_running INTEGER NOT NULL DEFAULT 1")
        for row in conn.execute("SELECT id FROM shares WHERE fsid IS NULL").fetchall():
            conn.execute("UPDATE shares SET fsid=? WHERE id=?", (next_fsid(conn), row[0]))
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS share_fsid ON shares(fsid)")
        conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        mount_columns = {row[1] for row in conn.execute('PRAGMA table_info(mounts)')}
        additions = {
            'mount_group': "TEXT NOT NULL DEFAULT ''", 'timeout_seconds': 'INTEGER',
            'startup_delay': 'INTEGER', 'retry_limit': 'INTEGER', 'nfs_version': "TEXT NOT NULL DEFAULT 'auto'",
            'smb_version': "TEXT NOT NULL DEFAULT '3.0'", 'remote_options': "TEXT NOT NULL DEFAULT ''",
            'fuse_options': "TEXT NOT NULL DEFAULT ''", 'retry_count': 'INTEGER NOT NULL DEFAULT 0',
            'next_retry_at': 'REAL', 'mounted_since': 'TEXT', 'checked_at': 'TEXT',
            'health': "TEXT NOT NULL DEFAULT 'Unknown'", 'free_bytes': 'INTEGER', 'total_bytes': 'INTEGER',
        }
        for column, definition in additions.items():
            if column not in mount_columns:
                conn.execute(f'ALTER TABLE mounts ADD COLUMN {column} {definition}')
        if 'mount_id' not in {row[1] for row in conn.execute('PRAGMA table_info(logs)')}:
            conn.execute('ALTER TABLE logs ADD COLUMN mount_id TEXT')
        conn.execute('CREATE INDEX IF NOT EXISTS logs_mount_id ON logs(mount_id, id DESC)')


def next_fsid(conn):
    maximum=conn.execute('SELECT COALESCE(MAX(fsid),999) FROM shares').fetchone()[0]
    previous=conn.execute("SELECT value FROM sequences WHERE name='fsid'").fetchone()
    value=max(maximum,previous[0] if previous else 999)+1
    if value>=2**31:
        raise RuntimeError('NFS fsid sequence exhausted')
    conn.execute("INSERT INTO sequences(name,value) VALUES('fsid',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",(value,))
    return value


def add_log(level: str, message: str, details: Optional[Any] = None, mount_id=None) -> None:
    try:
        details_text = json.dumps(details, ensure_ascii=True) if details is not None else None
        with db() as conn:
            conn.execute(
                "INSERT INTO logs(created_at, level, message, details, mount_id) VALUES (?, ?, ?, ?, ?)",
                (now_iso(), level.upper(), message, details_text, mount_id or MOUNT_CONTEXT.get()),
            )
            conn.execute("DELETE FROM logs WHERE id <= (SELECT MAX(id)-? FROM logs)", (LOG_LIMIT,))
    except Exception:
        pass


def row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {k: row[k] for k in row.keys()}


def run_cmd(args: List[str], timeout: Optional[int] = None, check: bool = True, **kwargs) -> subprocess.CompletedProcess:
    return bounded_run(args, timeout=timeout or COMMAND_TIMEOUT, check=check, **kwargs)

def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def is_mounted(path: Path) -> bool:
    return bool(mount_type(path))


def mount_type(path):
    return mount_entries().get(str(path), {}).get('type', '')

def rar_mounted(path):
    return mount_type(path) == "fuse.rar2fs"


def assert_under_mount_root(path: Path) -> None:
    if not path.is_absolute() or path.parent != MOUNT_ROOT or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) or path.name in ('.','..'):
        raise HTTPException(400, detail=f"Mount destination must be a direct child of {MOUNT_ROOT}")
    if not is_mounted(path) and (path.is_symlink() or path.resolve() != path):
        raise HTTPException(400, detail="Symlink mount destinations are not allowed")

def assert_allowed_local_path(path: Path) -> None:
    candidate=resolve_local_path(path)
    protected=(MOUNT_ROOT,REMOTE_ROOT,CONFIG_DIR.resolve(),CREDENTIAL_ROOT)
    if any(candidate.is_relative_to(root) for root in ALLOWED_LOCAL_ROOTS) and not any(candidate.is_relative_to(p) or p.is_relative_to(candidate) for p in protected):
        return
    raise HTTPException(400,detail='Local source is outside the permitted roots or overlaps a protected directory')


def normalize_smb_path(value: str) -> str:
    value = value.strip().replace("\\", "/")
    if not re.fullmatch(r"//[^/\s,=]+/[^/,=]+(?:/[^\r\n]*)?", value) or any(ord(c)<32 or ord(c)==127 for c in value) or any(part in ("", ".", "..") for part in value[2:].split("/")):
        raise HTTPException(status_code=400, detail="SMB source must look like //server/share or //server/share/path")
    return value


def normalize_nfs_path(value: str) -> str:
    value = value.strip()
    if not NFS_SOURCE_RE.fullmatch(value) or any(c in value for c in "\r\n\x00, "):
        raise HTTPException(status_code=400, detail="NFS source must look like server:/export/path")
    return value


def sanitize_share_name(name: str) -> str:
    name = name.strip()
    if not SAFE_SHARE_RE.fullmatch(name) or name.lower() in {".", "..", "global", "homes", "printers", "ipc$"}:
        raise HTTPException(status_code=400, detail="Share name may contain letters, numbers, dot, dash and underscore only")
    return name


def sanitize_mount_name(name: str) -> str:
    name = name.strip()
    if not SAFE_MOUNT_NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="Mount name contains unsupported characters")
    return name


def mount_state(record):
    """One observed state for UI, export eligibility and access checks.

    mounted describes the physical rar2fs mount, not its accessibility.
    Only Mounted means the entire chain has passed a recent access probe.
    """
    item = dict(record)
    dest = mount_type(Path(item['mount_to']))
    mounted = dest == 'fuse.rar2fs'
    source_type = item['source_type']
    remote_fs = mount_type(remote_mount_path(item['id'])) if source_type != 'local' else ''
    expected = {'cifs', 'smb3'} if source_type == 'smb' else {'nfs', 'nfs4'}
    status = item['status']
    health = item.get('health', 'Unknown')
    error = item.get('last_error')
    if item['mount_to'] in SUSPENDED:
        status = 'Stopping'
    elif dest and not mounted:
        status, health, error = 'Error', 'Unreachable', 'Destination occupied by an unexpected filesystem'
    elif status in {'Mounting', 'Reconnecting', 'Stopping'}:
        health = 'Unknown'
    elif not item.get('desired_running'):
        if mounted or remote_fs:
            status, health = 'Error', 'Unreachable'
            error = error or 'Filesystem remains mounted after stop'
        elif status != 'Error':
            status, health = 'Stopped', 'Unknown'
    elif status in {'Error', 'Retry limit reached'}:
        health = 'Unreachable'
    elif mounted and source_type != 'local' and remote_fs not in expected:
        status, health, error = 'Unreachable', 'Unreachable', 'Remote source mount is missing or has an unexpected filesystem'
    elif mounted:
        if health == 'Unreachable':
            status = 'Unreachable'
        else:
            try:
                age = time.time() - datetime.fromisoformat(item['checked_at']).timestamp()
            except (TypeError, ValueError, KeyError, OverflowError, OSError):
                age = float('inf')
            fresh = health == 'OK' and 0 <= age <= max(45, min(RETRY,30)+PROBE_TIMEOUT+10)
            status, health = ('Mounted', 'OK') if fresh else ('Checking', 'Unknown')
    elif status not in {'Waiting', 'Created'}:
        status, health = 'Unreachable', 'Unreachable'
        error = error or 'rar2fs mount is missing'
    else:
        health = 'Unknown'
    return {'status':status, 'health':health, 'last_error':error, 'mounted':mounted}


def serialize_mount(row: sqlite3.Row) -> Dict[str, Any]:
    item = row_to_dict(row)
    item['has_password'] = bool(item.pop('source_password_enc', None))
    item.update(mount_state(item))
    if item['status'] != 'Mounted':
        item['total_bytes'] = item['free_bytes'] = None
    item['retry_limit_effective'] = mount_retry_limit(item)
    item['timeout_effective'] = mount_timeout(item)
    return item


def serialize_share(row: sqlite3.Row) -> Dict[str, Any]:
    item = row_to_dict(row)
    for key in ('enabled','allow_guest','allow_network'):
        item[key] = bool(item[key])
    kind = item['share_type']
    # Never use an expired or invalidated export observation.
    observed = None
    if SHARE_LOCK.acquire(blocking=False):
        try:
            if 0 <= time.monotonic()-OBSERVATION_TIME < EXPORT_OBSERVATION_TTL:
                observed = SERVICE_OBSERVATION.get(kind)
        finally:
            SHARE_LOCK.release()
    key = item['share_name'].lower() if kind == 'smb' else item['path']
    published = observed is not None and key in observed
    # Host ACLs can hide SMB shares from a local enumeration. Absence is
    # not proof of failure (or of removal) in that case.
    restricted = kind == 'smb' and bool(item.get('allowed_clients')) and item['allow_network']
    if item.get('last_error'):
        status = 'Error'
    elif not item['enabled'] or not enabled(kind):
        status = 'Error' if published else 'Disabled' if not item['enabled'] else 'Suspended'
    elif item['id'] in SUSPENDED_SHARES or not mount_available(item['path']):
        status = 'Error' if published else 'Suspended'
        if published:
            item['last_error'] = 'Export still advertised while its mount is unavailable'
    elif observed is None:
        status = 'Unknown'
    elif published:
        status = 'Active'
    else:
        status = 'Unknown' if restricted else 'Error'
        if status == 'Error':
            item['last_error'] = 'Share not found in the observed server export table'
    item['status'] = status
    return item

def update_mount_status(mount_id: str, status: str, error: Optional[str] = None) -> None:
    with db() as conn:
        conn.execute("UPDATE mounts SET status=?, last_error=?, updated_at=? WHERE id=?", (status, error, now_iso(), mount_id))
        if status == 'Mounted':
            conn.execute("UPDATE mounts SET mounted_since=COALESCE(mounted_since,?), health='Unknown' WHERE id=?", (now_iso(), mount_id))
        elif status == 'Stopped':
            conn.execute("UPDATE mounts SET mounted_since=NULL, health='Unknown', checked_at=NULL, total_bytes=NULL, free_bytes=NULL WHERE id=?", (mount_id,))

def update_share_error(share_id: str, error: Optional[str]) -> None:
    with db() as conn:
        conn.execute(
            "UPDATE shares SET last_error=?, updated_at=? WHERE id=?",
            (error, now_iso(), share_id),
        )


def remote_mount_path(mount_id: str) -> Path:
    return REMOTE_ROOT / mount_id


def credentials_file_path(mount_id: str) -> Path:
    return CREDENTIAL_ROOT / f"{mount_id}.credentials"


def mount_remote_source(record: Dict[str, Any]) -> Path:
    source_type = record["source_type"]
    source_path = record["source_path"]
    mount_id = record["id"]
    remote_path = remote_mount_path(mount_id)
    if record.get("remote_mount_point") not in (None,str(remote_path)):
        raise RuntimeError("Stored remote mount path does not match this deployment")
    if is_mounted(remote_path):
        if mount_type(remote_path) not in ({"cifs", "smb3"} if source_type == "smb" else {"nfs", "nfs4"}):
            raise RuntimeError("Unexpected source filesystem")
        return remote_path

    remote_path.mkdir(parents=True, exist_ok=True)
    if source_type == "smb":
        username = record.get("source_username") or "guest"
        password = decrypt_secret(record.get("source_password_enc"))
        cred_file = credentials_file_path(mount_id)
        cred_file.parent.mkdir(parents=True, exist_ok=True)
        if any(c in username + password for c in "\r\n\x00"):
            raise RuntimeError("SMB credentials must not contain newlines")
        with cred_file.open("w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(f"username={username}\npassword={password}\n")
        opts = [
            f"credentials={cred_file}",
            "iocharset=utf8",
            f"vers={record.get('smb_version', '3.0')}",
            "file_mode=0775",
            "dir_mode=0775",
            "noperm", "nosuid", "nodev", "noexec",
            "ro" if record.get("read_only") else "rw",
        ]
        opts.extend(mount_options(record.get("remote_options", ""), "smb"))
        try:
            run_cmd(["mount", "-t", "cifs", source_path, str(remote_path), "-o", ",".join(opts)], timeout=mount_timeout(record), key=("source", mount_id))
        finally:
            cred_file.unlink(missing_ok=True)
        return remote_path

    if source_type == "nfs":
        custom = mount_options(record.get('remote_options',''), 'nfs')
        keys = {x.split('=')[0] for x in custom}
        opts = ['ro' if record.get('read_only') else 'rw','hard','nosuid','nodev','noexec']
        opts += [x for x in ('timeo=600','retrans=2') if x.split('=')[0] not in keys]
        if record.get('nfs_version','auto') != 'auto':
            opts.append('vers='+record['nfs_version'])
        opts += custom
        run_cmd(['mount','-t','nfs',source_path,str(remote_path),'-o',','.join(opts)], timeout=mount_timeout(record), key=('source',mount_id))
        return remote_path

    raise RuntimeError(f"Unsupported remote source type: {source_type}")


def rar2fs_mount(record: Dict[str, Any]) -> None:
    try:
        _rar2fs_mount(record)
    except Exception:
        remote = remote_mount_path(record["id"])
        if record["source_type"] in {"smb", "nfs"} and not rar_mounted(Path(record["mount_to"])) and mount_type(remote) in ({"cifs", "smb3"} if record["source_type"] == "smb" else {"nfs", "nfs4"}):
            try:
                try_unmount_path(remote)
            except Exception as exc:
                add_log("ERROR", "Remote cleanup failed", str(exc))
        raise


def _rar2fs_mount(record: Dict[str, Any]) -> None:
    mount_id = record["id"]
    source_type = record["source_type"]
    mount_to = Path(record["mount_to"])
    assert_under_mount_root(mount_to)
    if is_mounted(mount_to):
        if not rar_mounted(mount_to):
            raise RuntimeError("Destination occupied by another filesystem")
        update_mount_status(mount_id, "Mounted", None)
        return

    mount_to.mkdir(parents=True, exist_ok=True)
    if source_type == "local":
        source = Path(record["source_path"])
        assert_allowed_local_path(source)
        probe_path(str(source),timeout=mount_timeout(record),key=("local-source",mount_id))
    else:
        source = mount_remote_source(record)

    if not command_exists("rar2fs"):
        raise RuntimeError("rar2fs is not installed in this container")

    options = ["allow_other", "nosuid", "nodev", "noexec"] + mount_options(record.get("fuse_options", ""), source_type, fuse=True)
    if int(record.get("read_only") or 0):
        options.append("ro")
    cmd = ["rar2fs", "-o", ",".join(options), str(source), str(mount_to)]
    run_cmd(cmd, timeout=mount_timeout(record), key=("rar2fs", mount_id))
    if not rar_mounted(mount_to):
        raise RuntimeError("rar2fs mount not found")
    update_mount_status(mount_id, "Mounted", None)


def try_unmount_path(path: Path) -> None:
    fs=mount_type(path)
    if not fs:
        return
    attempts=[]
    if fs.startswith('fuse'):
        for name in ('fusermount','fusermount3'):
            if command_exists(name):
                attempts.append([name,'-u',str(path)])
    attempts.append(['umount',str(path)])
    last_error='unmount failed'
    for cmd in attempts:
        result=run_cmd(cmd,timeout=min(30,COMMAND_TIMEOUT),check=False,key=('unmount',str(path),cmd[0]))
        if result.returncode==0 and not is_mounted(path):
            return
        last_error=(result.stderr or result.stdout or 'unknown error').strip()
    raise RuntimeError(f'Could not unmount {path}: {last_error}')


def unmount_record(record: Dict[str, Any]) -> None:
    mount_id = record["id"]
    mount_to = Path(record["mount_to"])
    if is_mounted(mount_to) and not rar_mounted(mount_to):
        raise RuntimeError("Refusing to unmount foreign filesystem")
    update_mount_status(mount_id,"Stopping")
    suspend_shares(mount_to)
    try_unmount_path(mount_to)
    if record["source_type"] in {"smb", "nfs"}:
        remote = remote_mount_path(mount_id)
        if record.get('remote_mount_point') not in (None,str(remote)):
            raise RuntimeError('Stored remote mount path does not match this deployment')
        expected={'cifs','smb3'} if record['source_type']=='smb' else {'nfs','nfs4'}
        if is_mounted(remote) and mount_type(remote) not in expected:
            raise RuntimeError('Refusing to unmount a foreign source filesystem')
        try_unmount_path(remote)
    credentials_file_path(mount_id).unlink(missing_ok=True)
    update_mount_status(mount_id, "Stopped", None)
    add_log("INFO", f"Stopped mount {record['source_path']}", {"mount_to": str(mount_to)}, mount_id=mount_id)


def samba_global_config() -> str:
    return f"""# Generated by PackMount. Manual changes may be overwritten.\n[global]\n   workgroup = {SMB_WORKGROUP}\n   server string = PackMount\n   security = user\n   map to guest = Bad User\n   guest account = nobody\n   server min protocol = {SETTINGS.get('smb_min_protocol', 'SMB3')}\n   load printers = no\n   printing = bsd\n   disable spoolss = yes\n   log file = /var/log/samba/log.%m\n   max log size = 1000\n   smb ports = 445 139\n   unix extensions = no\n\n"""


def apply_samba_config() -> None:
    if not enabled("smb"):
        return
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM shares WHERE enabled=1 AND share_type='smb' ORDER BY created_at ASC"
        ).fetchall()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", SMB_WORKGROUP):
        raise ValueError("Invalid Samba workgroup")
    parts = [samba_global_config()]
    applied = set()
    for row in rows:
        item = row_to_dict(row)
        if not mount_available(item["path"]) or item["id"] in SUSPENDED_SHARES:
            continue
        applied.add(item['id'])
        name = sanitize_share_name(item["share_name"])
        path = Path(item["path"])
        assert_under_mount_root(path)
        read_only = "no" if item["permission"] == "rw" else "yes"
        guest_ok = "yes" if item["allow_guest"] else "no"
        parts.append(f"[{name}]\n")
        parts.append(f"   path = {path}\n")
        parts.append("   browsable = yes\n")
        parts.append(f"   read only = {read_only}\n")
        parts.append(f"   guest ok = {guest_ok}\n")
        parts.append("   force user = " + smb_user() + "\n")
        if not item["allow_guest"]:
            parts.append("   valid users = " + smb_user() + "\n")
        parts.append("   create mask = 0664\n")
        parts.append("   directory mask = 0775\n")
        if not item["allow_network"]:
            parts.append("   hosts allow = 127. ::1\n")
        elif item.get("allowed_clients"):
            if item["allowed_clients"].strip() != "*":
                validate_clients(item["allowed_clients"])
            parts.append("   hosts allow = " + " ".join(re.split(r"[,\s]+", item["allowed_clients"].strip())) + "\n")
        parts.append("\n")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", smb_user()):
        raise ValueError("Invalid Samba username")
    SMB_CONF_PATH.parent.mkdir(parents=True, exist_ok=True)
    old = SMB_CONF_PATH.read_text() if SMB_CONF_PATH.exists() else None
    temp = SMB_CONF_PATH.with_suffix(".tmp")
    temp.write_text("".join(parts), encoding="utf-8")
    try:
        run_cmd(["testparm", "-s", str(temp)], timeout=20)
        temp.replace(SMB_CONF_PATH)
    except Exception as exc:
        add_log("ERROR", "Samba config validation failed", str(exc))
        raise
    try:
        running=run_cmd(['pgrep','-x','smbd'],timeout=2,check=False).returncode==0
        if running:
            run_cmd(['smbcontrol','all','reload-config'],timeout=20)
        else:
            run_cmd(['smbd','-D'],timeout=20)
        if run_cmd(['pgrep','-x','smbd'],timeout=2,check=False).returncode!=0:
            raise RuntimeError('Samba is not running after applying configuration')
    except Exception:
        if old is not None:
            SMB_CONF_PATH.write_text(old,encoding='utf-8')
            run_cmd(['smbcontrol','all','reload-config'],timeout=10,check=False)
        raise
    add_log("INFO", "Samba configuration reloaded")
    return applied


def nfs_client_specs(share: Dict[str, Any]) -> List[str]:
    if not share["allow_network"]:
        return ["127.0.0.1"]
    allowed = (share.get("allowed_clients") or "127.0.0.1").strip()
    # Existing 1.4 wildcard client restrictions remain valid until edited.
    if allowed != "*":
        validate_clients(allowed)
    clients = [c.strip() for c in re.split(r"[,\s]+", allowed) if c.strip()]
    return clients or ["127.0.0.1"]


def apply_nfs_exports() -> None:
    if not enabled("nfs"):
        return
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM shares WHERE enabled=1 AND share_type='nfs' ORDER BY created_at ASC"
        ).fetchall()
    lines = ["# Generated by PackMount. Manual changes may be overwritten.\n"]
    applied = set()
    for index, row in enumerate(rows, start=1):
        item = row_to_dict(row)
        if not mount_available(item["path"]) or item["id"] in SUSPENDED_SHARES:
            continue
        applied.add(item['id'])
        path = Path(item["path"])
        assert_under_mount_root(path)
        mode = "rw" if item["permission"] == "rw" else "ro"
        opts = f"{mode},sync,no_subtree_check,root_squash,fsid={item['fsid']}"
        for client in nfs_client_specs(item):
            lines.append(f"{path} {client}({opts})\n")
    NFS_EXPORTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    old = NFS_EXPORTS_PATH.read_text() if NFS_EXPORTS_PATH.exists() else ""
    temp = NFS_EXPORTS_PATH.with_suffix(".tmp")
    temp.write_text("".join(lines), encoding="utf-8")
    temp.replace(NFS_EXPORTS_PATH)
    result = run_cmd(["exportfs", "-ra"], timeout=30, check=False)
    if result.returncode != 0:
        NFS_EXPORTS_PATH.write_text(old, encoding="utf-8")
        run_cmd(["exportfs", "-ra"], timeout=30, check=False)
        add_log("ERROR", "NFS export reload failed", result.stderr or result.stdout)
        raise RuntimeError((result.stderr or result.stdout or "exportfs failed").strip())
    add_log("INFO", "NFS exports reloaded")
    return applied


SUSPENDED = set()


def apply_all_shares(strict=True,kinds=None):
    with SHARE_LOCK:
        return _apply_all_shares(strict,kinds)

def _apply_all_shares(strict=True,kinds=None):
    global OBSERVATION_TIME
    SERVICE_OBSERVATION.clear()
    OBSERVATION_TIME=0.0
    errors = []
    for kind, fn in [("smb", apply_samba_config), ("nfs", apply_nfs_exports)]:
        if kinds is not None and kind not in kinds:
            continue
        error = None
        try:
            applied = fn()
            APPLIED_SHARES[kind] = set(applied or ())
            FAILED_SHARE_APPLIES.discard(kind)
        except Exception as exc:
            FAILED_SHARE_APPLIES.add(kind)
            # Keep the last successfully applied eligibility set; retry later.
            error = str(exc)
            errors.append(error)
            add_log("ERROR", f"Could not apply {kind} configuration", error)
        SHARE_APPLY_TIME[kind] = time.monotonic()
        with db() as conn:
            conn.execute("UPDATE shares SET last_error=? WHERE share_type=?", (error, kind))
    if errors and strict:
        raise HTTPException(503, detail="; ".join(errors))


def suspend_shares(path):
    with SHARE_LOCK:
        with db() as conn:
            kinds={r[0] for r in conn.execute('SELECT DISTINCT share_type FROM shares WHERE path=? AND enabled=1',(str(path),))}
        SUSPENDED.add(str(path))
        try:
            if kinds:
                apply_all_shares(kinds=kinds)
        finally:
            SUSPENDED.discard(str(path))


def recover_loop():
    # Startup restoration is scheduled rather than blocking the web API.
    while not STOP.is_set():
        try:
            recovery_tick()
        except Exception as exc:
            add_log('ERROR','Recovery cycle failed', str(exc)[:500])
        STOP.wait(2)

def notify_mount(mount_id, name, mounted):
    url = webhook_url()
    if not url:
        return
    try:
        validate_webhook_url(url)
    except Exception:
        add_log("WARN", "Invalid HTTPS webhook configuration")
        return
    payload = json.dumps({"event": "mount_recovered" if mounted else "mount_lost", "mount_id": mount_id, "mount_name": name, "timestamp": now_iso()}).encode()
    try:
        with webhook_opener().open(URLRequest(url, data=payload, headers={"Content-Type": "application/json"}), timeout=5) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError("Unexpected HTTP status")
    except Exception:
        add_log("WARN", "Mount webhook delivery failed")


def restore_automounts() -> None:
    with db() as conn:
        rows = conn.execute('SELECT * FROM mounts').fetchall()
        for row in rows:
            item = row_to_dict(row)
            desired = bool(item['automount'] and item['desired_running'])
            conn.execute("UPDATE mounts SET status=?, health='Unknown', checked_at=NULL, free_bytes=NULL, total_bytes=NULL, mounted_since=NULL, retry_count=0, next_retry_at=?, desired_running=? WHERE id=?", ('Waiting' if desired else 'Stopped',time.time()+mount_delay(item) if desired else None,int(desired),item['id']))

class LoginRequest(BaseModel):
    username: str
    password: str
    remember: bool = True


class MountCreate(BaseModel):
    source_type: str = Field(pattern="^(local|smb|nfs)$")
    source_path: str = Field(min_length=1, max_length=4096)
    username: Optional[str] = Field(default=None, max_length=256)
    password: Optional[str] = Field(default=None, max_length=4096)
    mount_to: str = Field(min_length=1, max_length=4096)
    mount_name: str = Field(min_length=1, max_length=80)
    automount: bool = True
    read_only: bool = True
    mount_group: str = Field(default='', max_length=80)
    timeout_seconds: Optional[int] = Field(default=None, ge=5, le=300)
    startup_delay: Optional[int] = Field(default=None, ge=0, le=3600)
    retry_limit: Optional[int] = Field(default=None, ge=0, le=1000)
    nfs_version: str = Field(default='auto', pattern=r'^(auto|3|4|4\.0|4\.1|4\.2)$')
    smb_version: str = Field(default='3.0', pattern=r'^(2\.1|3\.0|3\.02|3\.1\.1)$')
    remote_options: str = Field(default='', max_length=512)
    fuse_options: str = Field(default='', max_length=512)

    @model_validator(mode='after')
    def validate_options(self):
        if self.mount_group and not SAFE_MOUNT_NAME_RE.fullmatch(self.mount_group):
            raise ValueError('Invalid mount group')
        mount_options(self.remote_options, self.source_type)
        mount_options(self.fuse_options, self.source_type, fuse=True)
        if self.username and any(c in self.username for c in '\r\n\x00'):
            raise ValueError('Invalid username')
        if self.password and any(c in self.password for c in '\r\n\x00'):
            raise ValueError('Invalid password')
        return self

    @field_validator("source_path", "mount_to", "mount_name", mode="before")
    @classmethod
    def strip_values(cls, value: str) -> str:
        return value.strip()


class ShareCreate(BaseModel):
    share_type: str = Field(pattern="^(smb|nfs)$")
    share_name: str = Field(min_length=1, max_length=64)
    path: str = Field(min_length=1, max_length=4096)
    permission: str = Field(default="ro", pattern="^(rw|ro)$")
    allow_guest: bool = False
    allow_network: bool = True
    allowed_clients: Optional[str] = Field(default=None, max_length=512)

    @field_validator("share_name", "path", mode="before")
    @classmethod
    def strip_values(cls, value: str) -> str:
        return value.strip()


def require_user(request: Request) -> str:
    token = request.cookies.get("packmount_session")
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        data = get_serializer().loads(token, max_age=SESSION_MAX_AGE)
    except SignatureExpired:
        raise HTTPException(status_code=401, detail="Session expired")
    except BadSignature:
        raise HTTPException(status_code=401, detail="Invalid session")
    username = data.get("sub")
    if username != WEB_USERNAME or data.get("epoch",0) != SETTINGS.get("session_epoch",0):
        raise HTTPException(status_code=401, detail="Invalid session")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin = request.headers.get("origin")
        if origin:
            host = request.headers.get("host", "")
            parsed = urlsplit(origin)
            if parsed.scheme not in {"http", "https"} or parsed.netloc != host:
                raise HTTPException(status_code=403, detail="Cross-origin request blocked")
    return username


@app.on_event('startup')
def on_startup() -> None:
    global RECOVERY_THREAD
    ensure_runtime_dirs()
    init_db()
    load_settings()
    if not SETTINGS.get('web_password_hash') and WEB_PASSWORD in {'change-me-now','admin','packmount','','REPLACE_WITH_STRONG_UNIQUE_PASSWORD'}:
        raise RuntimeError('Set a unique PACKMOUNT_PASSWORD in .env before starting')
    STOP.clear()
    restore_automounts()
    # Clear stale exports before restoring mounts. Startup service failures are visible in health/logs.
    for kind in ('smb','nfs'):
        if enabled(kind):
            try:
                prepare_service(kind)
            except Exception as exc:
                add_log('ERROR',f'{kind} startup failed',str(exc)[:500])
    apply_all_shares(strict=False)
    RECOVERY_THREAD = threading.Thread(target=recover_loop, daemon=True, name='packmount-recovery')
    RECOVERY_THREAD.start()
    add_log('INFO','PackMount started',{'version':APP_VERSION})

@app.get("/api/health")
def health() -> Dict[str, Any]:
    checks = system_health()
    return {"status": "ok" if all(v != "Error" for v in checks.values()) else "degraded", "version": APP_VERSION, "checks": checks}


def system_health():
    def process(name):
        try:
            return run_cmd(["pgrep", "-x", name], timeout=2, check=False).returncode == 0
        except RuntimeError:
            return False
    return {"API": "OK", "FUSE": "OK" if Path("/dev/fuse").exists() and command_exists("rar2fs") else "Error", "SMB": ("OK" if process("smbd") else "Error") if enabled("smb") else "Disabled", "NFS": ("OK" if nfs_service_running() else "Error") if enabled("nfs") else "Disabled"}


def nfs_service_running():
    try:
        return int(Path("/proc/fs/nfsd/threads").read_text().strip()) > 0 and run_cmd(["pgrep", "-x", "rpc.mountd"], timeout=2, check=False).returncode == 0
    except (OSError, ValueError, RuntimeError):
        return False


@app.on_event('shutdown')
def shutdown():
    STOP.set()
    if RECOVERY_THREAD and RECOVERY_THREAD.is_alive():
        RECOVERY_THREAD.join(timeout=3)
    if not LOCK.acquire(timeout=3):
        add_log('ERROR','Shutdown could not acquire mount lock; check remaining host mounts')
        return
    try:
        with db() as conn:
            rows=[row_to_dict(r) for r in conn.execute('SELECT * FROM mounts')]
        SUSPENDED.update(r['mount_to'] for r in rows)
        apply_all_shares(strict=False)
        running=[f for f in RECOVERY_JOBS.values() if not f.done()]
        if running:
            concurrent.futures.wait(running,timeout=10)
        for record in rows:
            job=RECOVERY_JOBS.get(record['id'])
            if job and not job.done():
                add_log('ERROR','Mount operation still running at shutdown; inspect host mount',mount_id=record['id'])
                continue
            try:
                unmount_record(record)
            except Exception as exc:
                add_log('ERROR','Shutdown unmount failed',error_text(exc),mount_id=record['id'])
        SUSPENDED.clear()
    finally:
        LOCK.release()


@app.get("/")
def index() -> HTMLResponse:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    for asset in ("styles.css", "app.js"):
        html = html.replace(f"/static/{asset}\"", f"/static/{asset}?v={APP_VERSION}\"")
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@app.post("/api/login")
@serialized
def login(payload: LoginRequest, response: Response) -> Dict[str, Any]:
    now = time.monotonic()
    while LOGIN_ATTEMPTS and LOGIN_ATTEMPTS[0] < now - 60:
        LOGIN_ATTEMPTS.popleft()
    if len(LOGIN_ATTEMPTS) >= 10:
        raise HTTPException(429, detail="Too many login attempts; retry in one minute")
    ok_user = secrets.compare_digest(payload.username.encode(), WEB_USERNAME.encode())
    ok_pass = check_web_password(payload.password)
    if not (ok_user and ok_pass):
        LOGIN_ATTEMPTS.append(now)
        add_log("WARN", "Failed login attempt", {"username": payload.username})
        raise HTTPException(status_code=401, detail="Invalid username or password")
    LOGIN_ATTEMPTS.clear()
    token = get_serializer().dumps({"sub": WEB_USERNAME, "iat": int(time.time()), "epoch": SETTINGS.get("session_epoch",0)})
    max_age = SESSION_MAX_AGE if payload.remember else None
    response.set_cookie(
        "packmount_session",
        token,
        httponly=True,
        samesite="lax",
        secure=os.getenv("PACKMOUNT_SECURE_COOKIE", "false").lower() == "true",
        max_age=max_age,
    )
    add_log("INFO", "User logged in", {"username": payload.username})
    return {"ok": True, "username": WEB_USERNAME}


@app.post("/api/logout")
def logout(response: Response, user: str = Depends(require_user)) -> Dict[str, Any]:
    response.delete_cookie("packmount_session")
    add_log("INFO", "User logged out", {"username": user})
    return {"ok": True}


@app.get("/api/me")
def me(user: str = Depends(require_user)) -> Dict[str, Any]:
    return {"username": user, "version": APP_VERSION}


@app.get("/api/system")
def system(user: str = Depends(require_user)) -> Dict[str, Any]:
    return {
        "app": APP_NAME,
        "version": APP_VERSION,
        "mount_root": str(MOUNT_ROOT),
        "allowed_local_roots": [str(p) for p in ALLOWED_LOCAL_ROOTS],
        "defaults": {k: (SETTINGS or environment_defaults())[k] for k in ("default_read_only","default_automount","startup_delay","mount_timeout","retry_limit","retry_seconds")},
        "health": system_health(),
        "tools": {
            "rar2fs": command_exists("rar2fs"),
            "mount.cifs": command_exists("mount.cifs"),
            "mount.nfs": command_exists("mount.nfs"),
            "smbd": command_exists("smbd"),
            "exportfs": command_exists("exportfs"),
            "fusermount": command_exists("fusermount") or command_exists("fusermount3"),
        },
    }


@app.get("/api/mounts")
def list_mounts(user: str = Depends(require_user)) -> Dict[str, Any]:
    with db() as conn:
        rows = conn.execute("SELECT * FROM mounts ORDER BY created_at DESC").fetchall()
    return {"items": [serialize_mount(row) for row in rows]}


@app.post('/api/mounts')
@serialized
def create_mount(payload: MountCreate, user: str = Depends(require_user)) -> Dict[str, Any]:
    record = build_mount_record(payload, str(uuid.uuid4()))
    automatic_backup()
    with db() as conn:
        validate_destination(conn, record)
        insert_record(conn,'mounts',record)
    try:
        start_record(record, reset=True)
    except HTTPException as exc:
        raise HTTPException(exc.status_code,detail='Mount registered, but start failed. Use Edit or Start: '+error_text(exc)) from exc
    apply_all_shares(strict=False)
    return {'item': get_serialized_mount(record['id'])}

@app.post('/api/mounts/{mount_id}/start')
@serialized
def start_mount(mount_id: str, user: str = Depends(require_user)) -> Dict[str, Any]:
    record = get_mount_record(mount_id)
    start_record(record, reset=True)
    apply_all_shares(strict=False)
    return {'item': get_serialized_mount(mount_id)}

@app.post('/api/mounts/{mount_id}/stop')
@serialized
def stop_mount(mount_id: str, user: str = Depends(require_user)) -> Dict[str, Any]:
    record = get_mount_record(mount_id)
    stop_record(record)
    return {'item': get_serialized_mount(mount_id)}

@app.delete("/api/mounts/{mount_id}")
@serialized
def delete_mount(mount_id: str, user: str = Depends(require_user)) -> Dict[str, Any]:
    with db() as conn:
        row = conn.execute("SELECT * FROM mounts WHERE id=?", (mount_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Mount not found")
    record = row_to_dict(row)
    ensure_mount_idle(mount_id)
    automatic_backup()
    try:
        unmount_record(record)
    except Exception as exc:
        update_mount_status(mount_id,"Error",error_text(exc))
        add_log("WARN", "Unmount during delete failed", str(exc), mount_id=mount_id)
        raise HTTPException(409, detail=str(exc)) from exc
    with db() as conn:
        old_shares=[row_to_dict(r) for r in conn.execute('SELECT * FROM shares WHERE path=?',(record['mount_to'],))]
        conn.execute("DELETE FROM mounts WHERE id=?", (mount_id,))
        conn.execute("DELETE FROM shares WHERE path=?", (record["mount_to"],))
    try:
        apply_all_shares(kinds={r['share_type'] for r in old_shares})
    except Exception as exc:
        with db() as conn:
            record.update(status='Stopped',desired_running=0,health='Unknown')
            insert_record(conn,'mounts',record)
            for share in old_shares:
                insert_record(conn,'shares',share)
        apply_all_shares(strict=False)
        raise HTTPException(409,detail='Delete failed; mount configuration retained in stopped state') from exc
    OBSERVED_MOUNTS.pop(mount_id,None)
    add_log("INFO", f"Deleted mount {record['mount_name']}")
    return {"ok": True}


@app.get("/api/shares")
def list_shares(user: str = Depends(require_user)) -> Dict[str, Any]:
    observe_exports()
    with db() as conn:
        rows = conn.execute("SELECT * FROM shares ORDER BY created_at DESC").fetchall()
    return {"items": [serialize_share(row) for row in rows]}


@app.post("/api/shares")
@serialized
def create_share(payload: ShareCreate, user: str = Depends(require_user)) -> Dict[str, Any]:
    if not enabled(payload.share_type):
        raise HTTPException(409, detail="Sharing service is disabled")
    share_id = str(uuid.uuid4())
    share_name = sanitize_share_name(payload.share_name)
    share_path = Path(payload.path)
    if not share_path.is_absolute():
        raise HTTPException(status_code=400, detail="Share path must be absolute")
    assert_under_mount_root(share_path)
    with db() as conn:
        known_mounts = {row[0] for row in conn.execute("SELECT mount_to FROM mounts").fetchall()}
    if str(share_path) not in known_mounts:
        raise HTTPException(status_code=400, detail="Share path must refer to a registered mount")
    if not mount_available(str(share_path)):
        raise HTTPException(409, detail="Mount must be active")

    if payload.share_type == "nfs" and payload.allow_network and not payload.allowed_clients:
        raise HTTPException(400, detail="Specify allowed NFS clients")
    validate_clients(payload.allowed_clients)
    record = {
        "id": share_id,
        "share_type": payload.share_type,
        "share_name": share_name,
        "path": str(share_path),
        "permission": payload.permission,
        "allow_guest": 1 if payload.allow_guest else 0,
        "allow_network": 1 if payload.allow_network else 0,
        "allowed_clients": payload.allowed_clients.strip() if payload.allowed_clients else None,
        "enabled": 1,
        "last_error": None,
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    automatic_backup()
    try:
        with db() as conn:
            if conn.execute("SELECT 1 FROM shares WHERE share_type=? AND (lower(share_name)=lower(?) OR (share_type='nfs' AND path=?))", (payload.share_type, share_name, str(share_path))).fetchone():
                raise HTTPException(409, detail="Duplicate share")
            conn.execute(
                """
                INSERT INTO shares(id, share_type, share_name, path, permission, allow_guest, allow_network,
                                   allowed_clients, enabled, last_error, created_at, updated_at)
                VALUES(:id, :share_type, :share_name, :path, :permission, :allow_guest, :allow_network,
                       :allowed_clients, :enabled, :last_error, :created_at, :updated_at)
                """,
                record,
            )
            conn.execute("UPDATE shares SET fsid=? WHERE id=?", (next_fsid(conn), share_id))
        try:
            apply_all_shares(kinds={payload.share_type})
        except Exception:
            with db() as conn:
                conn.execute('DELETE FROM shares WHERE id=?',(share_id,))
            apply_all_shares(strict=False)
            raise
        return {'item': verify_share_operation(share_id, 'Enabled')}
    except HTTPException:
        raise
    except Exception as exc:
        update_share_error(share_id, str(exc))
        add_log("ERROR", f"Share activation failed for {share_name}", str(exc))
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post('/api/shares/{share_id}/toggle')
@serialized
def toggle_share(share_id: str, user: str = Depends(require_user)) -> Dict[str, Any]:
    row = get_share_record(share_id)
    if not row['enabled'] and (not enabled(row['share_type']) or not mount_available(row['path'])):
        raise HTTPException(409, detail='Mount or sharing service unavailable')
    change_share(row, {'enabled':int(not row['enabled'])})
    return {'item': verify_share_operation(share_id, 'Disabled' if row['enabled'] else 'Enabled')}

@app.delete('/api/shares/{share_id}')
@serialized
def delete_share(share_id: str, user: str = Depends(require_user)) -> Dict[str, Any]:
    row = get_share_record(share_id)
    change_share(row, None)
    return {'ok':True}

@app.get('/api/logs')
def logs(limit: int=100, search: str='', severity: str='', mount_id: str='', user: str=Depends(require_user)):
    return {'items': query_logs(limit,search,severity,mount_id)}

@app.get('/api/path')
def browse_path(path: Optional[str]=None,user:str=Depends(require_user)):
    selected=Path(path or str(ALLOWED_LOCAL_ROOTS[0]))
    if not selected.is_absolute():
        raise HTTPException(400,detail='Path must be absolute')
    selected=resolve_local_path(selected)
    assert_allowed_local_path(selected)
    code="import os,json,sys,itertools; p=sys.argv[1]; print(json.dumps(sorted([{'name':e.name,'path':e.path,'type':'directory'} for e in itertools.islice(os.scandir(p),2000) if e.is_dir(follow_symlinks=False)],key=lambda x:x['name'].lower())[:500]))"
    try:
        entries=json.loads(run_cmd([sys.executable,'-c',code,str(selected)],timeout=5,key=('browse',str(selected))).stdout)
    except Exception as exc:
        raise HTTPException(400,detail='Directory unavailable: '+error_text(exc)) from exc
    return {'path':str(selected),'parent':str(selected.parent),'roots':[str(p) for p in ALLOWED_LOCAL_ROOTS],'entries':entries}


class RemoteBrowseRequest(BaseModel):
    source_type: str = Field(pattern=r'^(smb|nfs)$')
    source_path: str = Field(min_length=1, max_length=4096)
    username: str = Field(default='', max_length=256)
    password: str = Field(default='', max_length=4096)
    smb_version: str = Field(default='3.0', pattern=r'^(2\.1|3\.0|3\.02|3\.1\.1)$')
    nfs_version: str = Field(default='auto', pattern=r'^(auto|3|4|4\.0|4\.1|4\.2)$')


@app.post('/api/remote-browse')
async def browse_remote(request: Request, user: str = Depends(require_user)):
    # Do not echo invalid request bodies containing a password.
    try:
        payload = RemoteBrowseRequest.model_validate(await request.json())
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, detail='Invalid discovery request.') from exc
    # Discovery never writes a mount record or logs supplied credentials.
    try:
        return await run_in_threadpool(discover, payload.source_type, payload.source_path,
                        payload.username if payload.source_type=='smb' else '',
                        payload.password if payload.source_type=='smb' else '',
                        payload.smb_version, payload.nfs_version, run_cmd,
                        normalize_smb_path if payload.source_type=='smb' else normalize_nfs_path,
                        CREDENTIAL_ROOT, REMOTE_ROOT)
    except ValueError as exc:
        raise HTTPException(400, detail='Invalid discovery server or credentials.') from exc
    except RuntimeError as exc:
        raise HTTPException(503, detail='Discovery unavailable; check network, dependencies or retry shortly.') from exc
    except OSError as exc:
        raise HTTPException(503, detail='Discovery temporary storage unavailable.') from exc


def require_monitoring(request: Request):
    token = request.headers.get('authorization','')
    if token:
        expected = SETTINGS.get('monitoring_token_hash','')
        if token.startswith('Bearer ') and expected and secrets.compare_digest(token_hash(token[7:]), expected):
            return 'monitoring'
        raise HTTPException(401, detail='Invalid monitoring token')
    return require_user(request)

@app.get("/api/monitoring")
def monitoring(user: str = Depends(require_monitoring)):
    return {"health": health(), "mounts": [{k:m[k] for k in ("id", "mount_name", "status", "mounted")} for m in list_mounts(user)["items"]], "shares": [{k:m[k] for k in ("id", "share_name", "status", "enabled")} for m in list_shares(user)["items"]]}


@app.post('/api/test-source')
@serialized
def test_source(payload: MountCreate, mount_id: Optional[str] = None, user: str = Depends(require_user)):
    old=get_mount_record(mount_id) if mount_id else None
    record = build_mount_record(payload,str(uuid.uuid4()),old=old,check_destination=False)
    record['read_only'] = 1
    if payload.source_type == 'local':
        try:
            probe_path(record['source_path'],timeout=mount_timeout(record))
        except Exception as exc:
            raise HTTPException(400,detail=error_text(exc)) from exc
        return {'ok':True}
    path = remote_mount_path(record['id'])
    try:
        mount_remote_source(record)
        if not is_mounted(path):
            raise RuntimeError('Source mount not detected')
        probe_path(str(path),timeout=mount_timeout(record))
    except Exception as exc:
        raise HTTPException(400,detail=str(exc)) from exc
    finally:
        try:
            try_unmount_path(path)
            if path.exists(): path.rmdir()
        except Exception as exc:
            add_log('ERROR','Connection test cleanup failed',str(exc)[:500])
            raise HTTPException(409,detail='Connection test cleanup failed; inspect mounts') from exc
    return {'ok':True}

@app.put('/api/mounts/{mount_id}')
@serialized
def edit_mount(mount_id: str, payload: MountCreate, user: str = Depends(require_user)):
    ensure_mount_idle(mount_id)
    old = get_mount_record(mount_id)
    record = build_mount_record(payload,mount_id,old=old)
    with db() as conn:
        validate_destination(conn,record)
    automatic_backup()
    was_running = rar_mounted(Path(old['mount_to']))
    token=MOUNT_CONTEXT.set(mount_id)
    replaced=False
    try:
        unmount_record(old)
        with db() as conn:
            write_record(conn,'mounts',record)
            conn.execute('UPDATE shares SET path=? WHERE path=?',(record['mount_to'],old['mount_to']))
            kinds={r[0] for r in conn.execute('SELECT DISTINCT share_type FROM shares WHERE path=?',(record['mount_to'],))}
        replaced=True
        if old['desired_running']:
            start_record(record,reset=True)
        else:
            update_mount_status(mount_id,'Stopped')
        apply_all_shares(kinds=kinds)
    except Exception as exc:
        try:
            if replaced:
                # Always detach the new filesystem, even if its target is unchanged.
                unmount_record(record)
            with db() as conn:
                write_record(conn,'mounts',old)
                if replaced:
                    conn.execute('UPDATE shares SET path=? WHERE path=?',(old['mount_to'],record['mount_to']))
            if was_running and old['desired_running']:
                if not rar_mounted(Path(old['mount_to'])):
                    start_record(old,reset=False)
                else:
                    save_probe(mount_id,probe_mount(old))
            apply_all_shares(strict=False)
        except Exception as rollback_exc:
            update_mount_status(mount_id,'Error','Edit rollback requires manual intervention')
            add_log('ERROR','Mount edit rollback failed',error_text(rollback_exc))
            raise HTTPException(409,detail='Edit failed and rollback requires manual intervention') from exc
        raise HTTPException(409,detail='Edit failed; previous configuration restored: '+error_text(exc)) from exc
    finally:
        MOUNT_CONTEXT.reset(token)
    return {'item':get_serialized_mount(mount_id)}


@app.put('/api/shares/{share_id}')
@serialized
def edit_share(share_id: str, payload: ShareCreate, user: str=Depends(require_user)):
    row=get_share_record(share_id)
    name=sanitize_share_name(payload.share_name)
    if not (payload.allowed_clients=='*' and row.get('allowed_clients')=='*'):
        validate_clients(payload.allowed_clients)
    if payload.share_type=='nfs' and payload.allow_network and not payload.allowed_clients:
        raise HTTPException(400,detail='Specify allowed NFS clients')
    if payload.path!=row['path'] or payload.share_type!=row['share_type']:
        raise HTTPException(400,detail='Share path and protocol cannot be changed; recreate the share')
    with db() as conn:
        if conn.execute('SELECT 1 FROM shares WHERE id!=? AND share_type=? AND lower(share_name)=lower(?)',(share_id,payload.share_type,name)).fetchone():
            raise HTTPException(409,detail='Duplicate share name')
    change_share(row,{'share_name':name,'permission':payload.permission,'allow_guest':int(payload.allow_guest),'allow_network':int(payload.allow_network),'allowed_clients':payload.allowed_clients})
    return {'item':verify_share_operation(share_id, 'Updated')}

@app.get('/api/mounts/{mount_id}/preview')

def preview_mount(mount_id: str, user: str=Depends(require_user)):
    row=get_mount_record(mount_id)
    if not mount_available(row['mount_to']):
        raise HTTPException(409,detail='Mount must be accessible')
    code="import os,json,itertools,sys; print(json.dumps([{'name':e.name,'directory':e.is_dir(follow_symlinks=False)} for e in itertools.islice(os.scandir(sys.argv[1]),200)]))"
    try:
        result=run_cmd([sys.executable,'-c',code,row['mount_to']],timeout=5,key=('preview',mount_id))
        return {'items':json.loads(result.stdout)}
    except Exception as exc:
        raise HTTPException(503,detail='Mounted directory not accessible: '+error_text(exc)) from exc

# 1.5 management, health and administration

SHARE_LOCK = threading.RLock()
RECOVERY_JOBS = {}
MOUNT_WORKERS = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix='packmount-mount')
NOTIFY_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix='packmount-notify')
OBSERVATION_TIME = 0.0
EXPORT_OBSERVATION_TTL = 10
APPLIED_SHARES = {}
SHARE_APPLY_TIME = {}
FAILED_SHARE_APPLIES = set()
OBSERVED_MOUNTS = {}


def error_text(exc):
    if isinstance(exc, HTTPException):
        return str(exc.detail)[:1000]
    return str(exc)[:1000] or type(exc).__name__


def stored_settings():
    with db() as conn:
        return {r['key']:json.loads(r['value']) for r in conn.execute('SELECT key,value FROM settings')}


def environment_defaults():
    return {
        'default_read_only': True, 'default_automount': True,
        'retry_seconds': max(15,min(3600,int(os.getenv('PACKMOUNT_RETRY_SECONDS','60')))),
        'log_limit': max(100,min(100000,int(os.getenv('PACKMOUNT_LOG_LIMIT','10000')))),
        'startup_delay': 0, 'mount_timeout': max(5,min(300,int(os.getenv('PACKMOUNT_COMMAND_TIMEOUT','60')))),
        'retry_limit': 0, 'session_max_age': max(300,min(2592000,int(os.getenv('PACKMOUNT_SESSION_MAX_AGE','86400')))),
        'allowed_local_roots': [str(p) for p in TRUSTED_LOCAL_ROOTS],
        'samba_enabled': os.getenv('PACKMOUNT_ENABLE_SAMBA','true').lower()=='true',
        'nfs_enabled': os.getenv('PACKMOUNT_ENABLE_NFSD','true').lower()=='true',
        'smb_min_protocol': 'SMB3',
        'smb_username': os.getenv('PACKMOUNT_SMB_USER',os.getenv('PACKMOUNT_SAMBA_USER','packmount')),
        'webhook_enabled': bool(os.getenv('PACKMOUNT_WEBHOOK_URL','').strip()),
        'session_epoch': 0,
    }


class SettingsUpdate(BaseModel):
    default_read_only: bool
    default_automount: bool
    retry_seconds: int = Field(ge=15,le=3600)
    log_limit: int = Field(ge=100,le=100000)
    startup_delay: int = Field(ge=0,le=3600)
    mount_timeout: int = Field(ge=5,le=300)
    retry_limit: int = Field(ge=0,le=1000)
    session_max_age: int = Field(ge=300,le=2592000)
    allowed_local_roots: List[str] = Field(min_length=1,max_length=32)
    samba_enabled: bool
    nfs_enabled: bool
    smb_min_protocol: str = Field(pattern=r'^(SMB2_02|SMB2_10|SMB3|SMB3_00|SMB3_11)$')
    smb_username: str = Field(pattern=r'^[a-z_][a-z0-9_-]{0,31}$')
    webhook_enabled: bool

    @field_validator('allowed_local_roots')
    @classmethod
    def validate_roots(cls,roots):
        output=[]
        for raw in roots:
            if not isinstance(raw,str) or not raw.startswith('/') or '\x00' in raw or len(raw)>4096:
                raise ValueError('Local roots must be absolute paths')
            try:
                root=resolve_local_path(Path(raw))
            except HTTPException as exc:
                raise ValueError('Local root cannot be resolved') from exc
            if not any(root.is_relative_to(base) for base in TRUSTED_LOCAL_ROOTS):
                raise ValueError('Local roots must remain within PACKMOUNT_ALLOWED_LOCAL_ROOTS in .env')
            if any(root.is_relative_to(p) for p in (MOUNT_ROOT,REMOTE_ROOT,CONFIG_DIR.resolve(),CREDENTIAL_ROOT)):
                raise ValueError('Root overlaps a protected directory')
            if str(root) not in output:
                output.append(str(root))
        return output

    @field_validator('smb_username')
    @classmethod
    def validate_smb_user(cls,value):
        if value in {'root','nobody','daemon','bin','sys','sync','www-data'}:
            raise ValueError('System accounts are not allowed')
        return value


SECRET_SETTINGS = {'web_password_hash','smb_password_enc','webhook_url_enc','monitoring_token_hash','session_epoch'}


def validate_settings_values(values):
    if not isinstance(values,dict):
        raise ValueError('Invalid settings')
    allowed=set(SettingsUpdate.model_fields)|SECRET_SETTINGS
    if not set(values).issubset(allowed):
        raise ValueError('Unknown settings key')
    merged={**environment_defaults(),**values}
    public=SettingsUpdate.model_validate({k:merged[k] for k in SettingsUpdate.model_fields}).model_dump()
    private={k:merged[k] for k in SECRET_SETTINGS if k in merged}
    if 'web_password_hash' in private and not valid_password_hash(private['web_password_hash']):
        raise ValueError('Invalid password hash')
    if 'monitoring_token_hash' in private and not re.fullmatch(r'[0-9a-f]{64}',private['monitoring_token_hash'] or ''):
        raise ValueError('Invalid monitoring token hash')
    if not isinstance(private.get('session_epoch',0),int) or not 0<=private.get('session_epoch',0)<2**63:
        raise ValueError('Invalid session generation')
    return {**public,**private}


def load_settings():
    global SETTINGS, RETRY, LOG_LIMIT, SESSION_MAX_AGE, COMMAND_TIMEOUT, ALLOWED_LOCAL_ROOTS
    values=validate_settings_values(stored_settings())
    SETTINGS=values
    RETRY=values['retry_seconds']
    LOG_LIMIT=values['log_limit']
    SESSION_MAX_AGE=values['session_max_age']
    COMMAND_TIMEOUT=values['mount_timeout']
    ALLOWED_LOCAL_ROOTS=[Path(p) for p in values['allowed_local_roots']]
    return values


def set_settings(values):
    with db() as conn:
        conn.execute('DELETE FROM settings')
        conn.executemany('INSERT INTO settings(key,value) VALUES(?,?)',[(k,json.dumps(v)) for k,v in values.items()])
    return load_settings()


def check_web_password(password):
    value=SETTINGS.get('web_password_hash')
    return verify_password(password,value) if value else secrets.compare_digest(password.encode(),WEB_PASSWORD.encode())


def smb_user():
    return SETTINGS.get('smb_username',os.getenv('PACKMOUNT_SMB_USER',os.getenv('PACKMOUNT_SAMBA_USER','packmount')))


def smb_password():
    if SETTINGS.get('smb_password_enc'):
        return decrypt_secret(SETTINGS['smb_password_enc'])
    return os.getenv('PACKMOUNT_SMB_PASSWORD',os.getenv('PACKMOUNT_SAMBA_PASSWORD',''))


def webhook_url():
    if not SETTINGS.get('webhook_enabled',bool(os.getenv('PACKMOUNT_WEBHOOK_URL',''))):
        return ''
    if SETTINGS.get('webhook_url_enc'):
        return decrypt_secret(SETTINGS['webhook_url_enc'])
    return os.getenv('PACKMOUNT_WEBHOOK_URL','').strip()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def webhook_opener():
    return build_opener(NoRedirect())


def validate_webhook_url(value):
    parsed=urlsplit(value)
    if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or any(c in value for c in '\r\n\x00'):
        raise HTTPException(400,detail='Webhook must be an HTTPS URL without embedded credentials or fragments')
    return value


def prepare_service(kind):
    if kind=='smb':
        username=smb_user()
        password=smb_password()
        if not password or password in {'packmount','REPLACE_WITH_DIFFERENT_STRONG_PASSWORD'} or any(c in password for c in '\r\n\x00'):
            raise RuntimeError('Set a unique SMB password in .env or Settings')
        if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}',username):
            raise RuntimeError('Invalid SMB username')
        try:
            account=pwd.getpwnam(username)
        except KeyError:
            run_cmd(['useradd','-M','-s','/usr/sbin/nologin',username],timeout=15)
            account=pwd.getpwnam(username)
        if account.pw_uid<1000 or account.pw_uid==65534:
            raise RuntimeError('Refusing to use a system account for SMB')
        # Never pass a password as a process argument.
        run_cmd(['smbpasswd','-a','-s',username],timeout=15,input_text=password+'\n'+password+'\n')
        run_cmd(['smbpasswd','-e',username],timeout=10)
        apply_samba_config()
    else:
        if not is_mounted(Path('/proc/fs/nfsd')):
            run_cmd(['mount','-t','nfsd','nfsd','/proc/fs/nfsd'],timeout=10)
        for cmd in (['rpcbind','-w'],['rpc.statd','--no-notify']):
            run_cmd(cmd,timeout=10,check=False)
        threads=int(os.getenv('PACKMOUNT_NFSD_THREADS','8'))
        port=int(os.getenv('PACKMOUNT_MOUNTD_PORT','20048'))
        if not 1<=threads<=128 or not 1<=port<=65535:
            raise RuntimeError('Invalid NFS thread/port configuration')
        run_cmd(['rpc.nfsd',str(threads)],timeout=15)
        if run_cmd(['pgrep','-x','rpc.mountd'],timeout=2,check=False).returncode:
            run_cmd(['rpc.mountd','--manage-gids','--port',str(port)],timeout=10)
        apply_nfs_exports()


def stop_service(kind):
    # Only remove exports managed by this application. Never blindly exportfs -au.
    if kind=='smb':
        SMB_CONF_PATH.parent.mkdir(parents=True,exist_ok=True)
        SMB_CONF_PATH.write_text(samba_global_config(),encoding='utf-8')
        run_cmd(['smbcontrol','all','shutdown'],timeout=10,check=False)
        for proc in ('smbd','nmbd'):
            run_cmd(['pkill','-TERM','-x',proc],timeout=5,check=False)
        if run_cmd(['pgrep','-x','smbd'],timeout=2,check=False).returncode==0:
            raise RuntimeError('Samba is still running')
    else:
        NFS_EXPORTS_PATH.parent.mkdir(parents=True,exist_ok=True)
        NFS_EXPORTS_PATH.write_text('# PackMount NFS disabled\n',encoding='utf-8')
        run_cmd(['exportfs','-ra'],timeout=20)
        run_cmd(['rpc.nfsd','0'],timeout=15)
        run_cmd(['pkill','-TERM','-x','rpc.mountd'],timeout=5,check=False)
    SERVICE_OBSERVATION.pop(kind,None)


def apply_service_changes(old,new,force_smb=False,force_all=False):
    affected=set()
    for kind,flag in (('smb','samba_enabled'),('nfs','nfs_enabled')):
        if new[flag] and (not old[flag] or (kind=='smb' and force_smb)):
            prepare_service(kind)
            affected.add(kind)
        elif old[flag] and not new[flag]:
            stop_service(kind)
            affected.add(kind)
    if force_all:
        affected.update(('smb','nfs'))
    if affected:
        apply_all_shares(kinds=affected)


def mount_timeout(record):
    return int(record.get('timeout_seconds') or SETTINGS.get('mount_timeout',60))


def mount_delay(record):
    val=record.get('startup_delay')
    return int(SETTINGS.get('startup_delay',0) if val is None else val)


def mount_retry_limit(record):
    val=record.get('retry_limit')
    return int(SETTINGS.get('retry_limit',0) if val is None else val)


def get_mount_record(mount_id):
    with db() as conn:
        row=conn.execute('SELECT * FROM mounts WHERE id=?',(mount_id,)).fetchone()
    if row is None:
        raise HTTPException(404,detail='Mount not found')
    return row_to_dict(row)


def get_serialized_mount(mount_id):
    with db() as conn:
        row=conn.execute('SELECT * FROM mounts WHERE id=?',(mount_id,)).fetchone()
    if row is None:
        raise HTTPException(404,detail='Mount not found')
    return serialize_mount(row)


def get_share_record(share_id):
    with db() as conn:
        row=conn.execute('SELECT * FROM shares WHERE id=?',(share_id,)).fetchone()
    if row is None:
        raise HTTPException(404,detail='Share not found')
    return row_to_dict(row)


def get_serialized_share(share_id):
    observe_exports(force=True)
    with db() as conn:
        row=conn.execute('SELECT * FROM shares WHERE id=?',(share_id,)).fetchone()
    if row is None:
        raise HTTPException(404,detail='Share not found')
    return serialize_share(row)


def verify_share_operation(share_id, action):
    item = get_serialized_share(share_id)
    expected = 'Active' if item['enabled'] else 'Disabled'
    name = f"{item['share_type'].upper()} share {item['share_name']}"
    if item['status'] == expected:
        add_log('INFO', f'{action} {name}', {'path':item['path']})
    else:
        add_log('ERROR' if item['status']=='Error' else 'WARN', f'{action} operation not verified for {name}', {'status':item['status'], 'error':item.get('last_error')})
    return item


def insert_record(conn,table,record):
    if table not in {'mounts','shares'}:
        raise ValueError('Invalid table')
    keys=list(record)
    columns={r[1] for r in conn.execute(f'PRAGMA table_info({table})')}
    if not set(keys).issubset(columns):
        raise ValueError('Unknown record fields')
    conn.execute(f'INSERT INTO {table}({",".join(keys)}) VALUES({",".join("?" for _ in keys)})',tuple(record[k] for k in keys))


def write_record(conn,table,record):
    if table not in {'mounts','shares'}:
        raise ValueError('Invalid table')
    columns={r[1] for r in conn.execute(f'PRAGMA table_info({table})')}
    keys=[k for k in record if k!='id']
    if not set(keys).issubset(columns):
        raise ValueError('Unknown record fields')
    conn.execute(f'UPDATE {table} SET '+','.join(k+'=?' for k in keys)+' WHERE id=?',tuple(record[k] for k in keys)+(record['id'],))


def validate_destination(conn,record):
    target=Path(record['mount_to'])
    assert_under_mount_root(target)
    for row in conn.execute('SELECT id,mount_to FROM mounts WHERE id!=?',(record['id'],)):
        other=Path(row['mount_to'])
        if target.is_relative_to(other) or other.is_relative_to(target):
            raise HTTPException(409,detail='Duplicate or overlapping mount destination')
    if is_mounted(target):
        existing=conn.execute('SELECT mount_to FROM mounts WHERE id=?',(record['id'],)).fetchone()
        if not existing or existing[0]!=str(target) or not rar_mounted(target):
            raise HTTPException(409,detail='Destination is already occupied by another filesystem')
    elif target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise HTTPException(409,detail='Mount destination must be an empty directory')


def build_mount_record(payload,mount_id,old=None,check_destination=True,validate_local=True):
    source_type=payload.source_type
    path=Path(payload.mount_to)
    if check_destination:
        assert_under_mount_root(path)
    source=payload.source_path
    if source_type=='local':
        if not Path(source).is_absolute():
            raise HTTPException(400,detail='Local source must be absolute')
        if validate_local:
            source=str(resolve_local_path(Path(source)))
            assert_allowed_local_path(Path(source))
    elif source_type=='smb':
        source=normalize_smb_path(source)
    else:
        source=normalize_nfs_path(source)
    # An omitted SMB password preserves a saved password only for an edit of
    # the same SMB source/account. A changed endpoint never receives old credentials silently.
    same_credentials=old and source_type=='smb' and old['source_type']=='smb' and source==old['source_path'] and (payload.username or None)==old['source_username']
    encrypted=(old['source_password_enc'] if same_credentials and payload.password is None else encrypt_secret(payload.password)) if source_type=='smb' else None
    old=old or {}
    fields=payload.model_dump()
    defaults=SETTINGS or environment_defaults()
    for key in ('automount','read_only'):
        if key not in payload.model_fields_set:
            fields[key]=bool(defaults['default_'+key])
    return {**old,'id':mount_id,'source_type':source_type,'source_path':source,
            'source_username':payload.username or None if source_type=='smb' else None,
            'source_password_enc':encrypted,'mount_to':str(path),'mount_name':sanitize_mount_name(payload.mount_name),
            'automount':int(fields['automount']),'read_only':int(fields['read_only']),
            'remote_mount_point':str(remote_mount_path(mount_id)) if source_type!='local' else None,
            'status':'Created','last_error':None,'created_at':old.get('created_at',now_iso()),'updated_at':now_iso(),
            'desired_running':old.get('desired_running',1),'mount_group':payload.mount_group.strip(),
            'timeout_seconds':payload.timeout_seconds,'startup_delay':payload.startup_delay,'retry_limit':payload.retry_limit,
            'nfs_version':payload.nfs_version,'smb_version':payload.smb_version,'remote_options':payload.remote_options,
            'fuse_options':payload.fuse_options,'retry_count':0,'next_retry_at':None,'mounted_since':None,
            'checked_at':None,'health':'Unknown','free_bytes':None,'total_bytes':None}


def ensure_mount_idle(mount_id):
    future=RECOVERY_JOBS.get(mount_id)
    if future and not future.done():
        raise HTTPException(409,detail='Mount is currently being recovered; try again after the attempt finishes')
    if mount_id in PROBES and not PROBES[mount_id][0].done():
        raise HTTPException(409,detail='Filesystem probe is in progress; retry shortly')


def start_record(record,reset=False,recovery=False):
    mid=record['id']
    if not recovery:
        ensure_mount_idle(mid)
    if mid in PROBES and not PROBES[mid][0].done():
        raise HTTPException(409,detail='A filesystem probe is in progress; retry shortly')
    token=MOUNT_CONTEXT.set(mid)
    try:
        with db() as conn:
            conn.execute("UPDATE mounts SET desired_running=1,status=?,last_error=NULL,health='Unknown',next_retry_at=NULL,updated_at=? WHERE id=?",('Reconnecting' if recovery else 'Mounting',now_iso(),mid))
            if reset:
                conn.execute('UPDATE mounts SET retry_count=0 WHERE id=?',(mid,))
        rar2fs_mount(record)
        # Probe both the source and the mounted view immediately; never expose
        # a mount whose first real access fails.
        result=probe_mount(record)
        save_probe(mid,result)
        if not result['ok']:
            raise RuntimeError(result['error'])
        if not mount_available(record['mount_to']):
            raise RuntimeError('Mount is no longer available after the access probe')
        add_log('INFO', f"Mounted {record['source_path']}", {'mount_to':record['mount_to']}, mount_id=mid)
        update_observed(mid,record['mount_name'],True)
    except Exception as exc:
        with db() as conn:
            current=conn.execute('SELECT retry_count FROM mounts WHERE id=?',(mid,)).fetchone()
            count=(current[0] if current else 0)+(1 if recovery else 0)
            limit=mount_retry_limit(record)
            next_retry=time.time()+RETRY if record['automount'] and (not limit or count<limit) else None
            conn.execute("UPDATE mounts SET status=?,last_error=?,health='Unreachable',retry_count=?,next_retry_at=?,updated_at=? WHERE id=?",('Retry limit reached' if limit and count>=limit else 'Error',error_text(exc),count,next_retry,now_iso(),mid))
        add_log('ERROR',f"Mount failed: {record['mount_name']}",error_text(exc))
        update_observed(mid,record['mount_name'],False)
        try:
            suspend_shares(Path(record['mount_to']))
        except Exception as share_exc:
            add_log('ERROR','Failed to suspend unhealthy mount shares',error_text(share_exc))
        raise HTTPException(503,detail=error_text(exc)) from exc
    finally:
        MOUNT_CONTEXT.reset(token)


def stop_record(record):
    ensure_mount_idle(record['id'])
    with db() as conn:
        conn.execute('UPDATE mounts SET desired_running=0,next_retry_at=NULL,retry_count=0 WHERE id=?',(record['id'],))
    try:
        unmount_record(record)
    except Exception as exc:
        update_mount_status(record['id'],'Error',error_text(exc))
        add_log('ERROR','Stop failed',error_text(exc),mount_id=record['id'])
        raise HTTPException(409,detail=error_text(exc)) from exc
    finally:
        OBSERVED_MOUNTS.pop(record['id'],None)


def resolve_local_path(path):
    code='import os,sys; print(os.path.realpath(sys.argv[1]))'
    try:
        value=run_cmd([sys.executable,'-c',code,str(path)],timeout=5,key=('resolve',str(path))).stdout.rstrip('\n')
        if not value.startswith('/') or '\n' in value or '\r' in value:
            raise RuntimeError('Invalid local path')
        return Path(value)
    except Exception as exc:
        raise HTTPException(400,detail='Local path could not be resolved') from exc


PROBE_CODE='''import json,os,sys
source,view=sys.argv[1:3]
with os.scandir(source) as entries:
    next(entries,None)
if view and source!=view:
    with os.scandir(view) as entries:
        next(entries,None)
s=os.statvfs(source)
print(json.dumps({'total_bytes':s.f_blocks*s.f_frsize,'free_bytes':s.f_bavail*s.f_frsize}))
'''


def probe_path(path,view='',timeout=PROBE_TIMEOUT,key=None):
    result=run_cmd([sys.executable,'-c',PROBE_CODE,path,view],timeout=timeout,key=key or ('probe',path,view))
    return json.loads(result.stdout)


def probe_mount(record):
    try:
        if not rar_mounted(Path(record['mount_to'])):
            raise RuntimeError('rar2fs mount is missing')
        source=record['source_path'] if record['source_type']=='local' else str(remote_mount_path(record['id']))
        if record['source_type']!='local':
            actual=mount_type(Path(source))
            if actual not in ({'cifs','smb3'} if record['source_type']=='smb' else {'nfs','nfs4'}):
                raise RuntimeError('Remote source mount is missing')
        stats=probe_path(source,record['mount_to'],timeout=PROBE_TIMEOUT,key=('health',record['id']))
        return {'ok':True,**stats}
    except Exception as exc:
        return {'ok':False,'error':error_text(exc)}


def save_probe(mid,result):
    with db() as conn:
        row=conn.execute('SELECT * FROM mounts WHERE id=?',(mid,)).fetchone()
        if not row or not row['desired_running'] or row['status']=='Stopping':
            return
        if result['ok']:
            conn.execute("UPDATE mounts SET health='OK',status='Mounted',last_error=NULL,checked_at=?,total_bytes=?,free_bytes=?,mounted_since=COALESCE(mounted_since,?),retry_count=0,next_retry_at=NULL WHERE id=?",(now_iso(),result['total_bytes'],result['free_bytes'],now_iso(),mid))
        else:
            retry= row['next_retry_at']
            limit=mount_retry_limit(row_to_dict(row))
            if retry is None and row['automount'] and (not limit or row['retry_count']<limit):
                retry=time.time()+RETRY
            conn.execute("UPDATE mounts SET health='Unreachable',status=?,last_error=?,checked_at=?,total_bytes=NULL,free_bytes=NULL,next_retry_at=? WHERE id=?",('Retry limit reached' if limit and row['retry_count']>=limit else 'Unreachable',result['error'],now_iso(),retry,mid))


def update_observed(mid,name,ok):
    previous=OBSERVED_MOUNTS.get(mid)
    OBSERVED_MOUNTS[mid]=ok
    if previous is not None and previous!=ok:
        add_log('INFO' if ok else 'WARN',f"Mount {'recovered' if ok else 'unavailable'}: {name}",mount_id=mid)
        if webhook_url():
            NOTIFY_POOL.submit(notify_mount,mid,name,ok)


def mount_available(path):
    with db() as conn:
        row=conn.execute('SELECT * FROM mounts WHERE mount_to=?',(str(path),)).fetchone()
    return bool(row and mount_state(row)['status']=='Mounted')


def reconcile_share_eligibility():
    """Reapply exports when freshness or a source filesystem changes, even
    if the persisted health field has not changed. Retry failed reloads
    at a bounded interval rather than every recovery tick.
    """
    with SHARE_LOCK:
        with db() as conn:
            shares=[row_to_dict(r) for r in conn.execute('SELECT * FROM shares WHERE enabled=1')]
        desired={'smb':set(),'nfs':set()}
        for share in shares:
            if enabled(share['share_type']) and share['id'] not in SUSPENDED_SHARES and mount_available(share['path']):
                desired[share['share_type']].add(share['id'])
        kinds=set()
        for kind, ids in desired.items():
            if not enabled(kind):
                continue
            different = ids != APPLIED_SHARES.get(kind, set())
            failed = kind in FAILED_SHARE_APPLIES
            if (different or failed) and (not failed or time.monotonic()-SHARE_APPLY_TIME.get(kind, -float('inf')) >= 15):
                kinds.add(kind)
        if kinds:
            apply_all_shares(strict=False,kinds=kinds)


def auto_attempt(record):
    mid=record['id']
    if STOP.is_set():
        return
    try:
        # A stale FUSE mount is never lazily detached. Busy mounts must be
        # released by their clients before a clean reconnect is possible.
        if rar_mounted(Path(record['mount_to'])) or is_mounted(remote_mount_path(mid)):
            unmount_record(record)
        if not STOP.is_set():
            start_record(record,recovery=True)
        if STOP.is_set() and (rar_mounted(Path(record['mount_to'])) or is_mounted(remote_mount_path(mid))):
            unmount_record(record)
    except Exception as exc:
        # start_record already accounts for failures that reached it.
        current=get_mount_record(mid)
        if current['status'] in {'Stopping','Stopped','Reconnecting','Waiting','Mounted'}:
            count=current['retry_count']+1
            limit=mount_retry_limit(record)
            with db() as conn:
                conn.execute("UPDATE mounts SET health='Unreachable',status=?,last_error=?,retry_count=?,next_retry_at=? WHERE id=?",('Retry limit reached' if limit and count>=limit else 'Error',error_text(exc),count,None if limit and count>=limit else time.time()+RETRY,mid))
            add_log('ERROR','Recovery attempt failed',error_text(exc),mount_id=mid)


def recovery_tick():
    if not LOCK.acquire(blocking=False):
        return
    try:
        changed=False
        for mid,future in list(RECOVERY_JOBS.items()):
            if future.done():
                RECOVERY_JOBS.pop(mid,None)
                try:
                    future.result()
                except Exception as exc:
                    add_log('ERROR','Recovery worker failed',error_text(exc),mount_id=mid)
                changed=True
        with db() as conn:
            records=[row_to_dict(r) for r in conn.execute('SELECT * FROM mounts')]
        current={r['id']:r for r in records}
        now=time.time()
        for mid,(future,stamp) in list(PROBES.items()):
            if not future.done():
                continue
            PROBES.pop(mid,None)
            record=current.get(mid)
            if not record or record['updated_at']!=stamp or mid in RECOVERY_JOBS or not record['desired_running']:
                continue
            result=future.result()
            previous=record['health']=='OK'
            save_probe(mid,result)
            accessible=mount_available(record['mount_to'])
            update_observed(mid,record['mount_name'],accessible)
            changed |= previous!=accessible
        # Re-read after the probe updates; a timed-out probe may have just set retry time.
        with db() as conn:
            records=[row_to_dict(r) for r in conn.execute('SELECT * FROM mounts')]
        for record in records:
            mid=record['id']
            if mid in RECOVERY_JOBS or not record['desired_running']:
                continue
            observed=rar_mounted(Path(record['mount_to']))
            if not observed and record['status'] in {'Mounted','Checking','Unreachable'} and record['health']!='Unreachable':
                save_probe(mid,{'ok':False,'error':'rar2fs mount is missing'})
                update_observed(mid,record['mount_name'],False)
                changed=True
                record=get_mount_record(mid)
            due=record['next_retry_at'] is not None and record['next_retry_at']<=now
            limit=mount_retry_limit(record)
            if record['automount'] and due and (not limit or record['retry_count']<limit) and (not observed or record['health']=='Unreachable'):
                if len(RECOVERY_JOBS)<4 and mid not in PROBES:
                    with db() as conn:
                        conn.execute("UPDATE mounts SET status='Reconnecting' WHERE id=?",(mid,))
                    RECOVERY_JOBS[mid]=MOUNT_WORKERS.submit(auto_attempt,record)
                continue
            if observed and mid not in PROBES and len(PROBES)<16 and record['status'] not in {'Mounting','Stopping','Reconnecting'}:
                try:
                    checked=datetime.fromisoformat(record['checked_at']).timestamp() if record['checked_at'] else 0
                except ValueError:
                    checked=0
                if now-checked>=min(RETRY,30):
                    PROBES[mid]=(PROBE_POOL.submit(probe_mount,record),record['updated_at'])
        if changed:
            apply_all_shares(strict=False)
        reconcile_share_eligibility()
    finally:
        LOCK.release()


def validate_clients(value):
    if not value:
        return
    for client in re.split(r'[,\s]+',value.strip()):
        if not client:
            continue
        try:
            ipaddress.ip_network(client,strict=False)
        except ValueError:
            if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?',client):
                raise HTTPException(400,detail='Allowed clients must be IP addresses, CIDR ranges or hostnames')


def observe_exports(force=False):
    global OBSERVATION_TIME
    if not SHARE_LOCK.acquire(blocking=force):
        return
    try:
        if not force and time.monotonic()-OBSERVATION_TIME<EXPORT_OBSERVATION_TTL:
            return
        observed={}
        if enabled('nfs'):
            try:
                if not nfs_service_running():
                    raise RuntimeError('NFS service is not running')
                result=run_cmd(['exportfs','-s'],timeout=3)
                observed['nfs']={line.split()[0] for line in result.stdout.splitlines() if line.startswith('/')}
            except Exception:
                observed['nfs']=None
        if enabled('smb'):
            # Query the running server's share table via smbclient rather than
            # treating a saved configuration as proof of a live export.
            import tempfile
            filename=None
            try:
                with tempfile.NamedTemporaryFile(mode='w',dir=CREDENTIAL_ROOT,delete=False) as handle:
                    filename=handle.name
                    os.fchmod(handle.fileno(),0o600)
                    handle.write('username='+smb_user()+'\npassword='+smb_password()+'\n')
                result=run_cmd(['smbclient','-g','-L','127.0.0.1','-A',filename,'-m','SMB3'],timeout=4,key=('observe','smb'))
                if re.search(r'NT_STATUS_(?:ACCESS_DENIED|LOGON_FAILURE|CONNECTION_REFUSED|IO_TIMEOUT|UNSUCCESSFUL)', result.stdout+'\n'+result.stderr):
                    raise RuntimeError('SMB export observation failed')
                observed['smb']={line.split('|')[1].lower() for line in result.stdout.splitlines() if line.startswith('Disk|') and len(line.split('|'))>1}
            except Exception:
                observed['smb']=None
            finally:
                if filename:
                    Path(filename).unlink(missing_ok=True)
        SERVICE_OBSERVATION.clear()
        SERVICE_OBSERVATION.update(observed)
        OBSERVATION_TIME=time.monotonic()
    finally:
        SHARE_LOCK.release()


def change_share(old,updates):
    automatic_backup()
    with db() as conn:
        if updates is None:
            conn.execute('DELETE FROM shares WHERE id=?',(old['id'],))
        else:
            write_record(conn,'shares',{**old,**updates,'updated_at':now_iso()})
    try:
        apply_all_shares(kinds={old['share_type']})
    except Exception as exc:
        with db() as conn:
            if updates is None:
                insert_record(conn,'shares',old)
            else:
                write_record(conn,'shares',old)
        apply_all_shares(strict=False)
        raise HTTPException(409,detail='Share change failed; previous configuration restored: '+error_text(exc)) from exc
    if updates is None:
        add_log('INFO',f"Deleted share {old['share_name']}")


def query_logs(limit,search='',severity='',mount_id='',maximum=500):
    if severity not in ('','INFO','WARN','WARNING','ERROR'):
        raise HTTPException(400,detail='Invalid log severity')
    clauses=[]
    params=[]
    if search:
        clauses.append('(instr(lower(message),lower(?))>0 OR instr(lower(COALESCE(details,\'\')),lower(?))>0)')
        params.extend([search[:512],search[:512]])
    if severity in ('WARN','WARNING'):
        clauses.append("level IN ('WARN','WARNING')")
    elif severity:
        clauses.append('level=?')
        params.append(severity)
    if mount_id:
        clauses.append('mount_id=?')
        params.append(mount_id)
    params.append(min(max(int(limit),1),maximum))
    with db() as conn:
        return [row_to_dict(row) for row in conn.execute('SELECT * FROM logs'+(' WHERE '+' AND '.join(clauses) if clauses else '')+' ORDER BY id DESC LIMIT ?',params)]


@app.get('/api/logs/export')
def export_logs(search:str='',severity:str='',mount_id:str='',user:str=Depends(require_user)):
    rows=query_logs(LOG_LIMIT,search,severity,mount_id,maximum=LOG_LIMIT)
    stream=io.StringIO()
    writer=csv.writer(stream)
    fields=['created_at','level','mount_id','message','details']
    writer.writerow(fields)
    writer.writerows([csv_safe(row.get(k)) for k in fields] for row in rows)
    return Response(content=stream.getvalue(),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':'attachment; filename="packmount-logs.csv"'})


class ConfirmRequest(BaseModel):
    confirm: bool=False


@app.post('/api/logs/clear')
@serialized
def clear_logs(payload:ConfirmRequest,user:str=Depends(require_user)):
    if not payload.confirm:
        raise HTTPException(400,detail='Confirmation required')
    with db() as conn:
        conn.execute('DELETE FROM logs')
    add_log('INFO','Logs cleared by administrator')
    return {'ok':True}


@app.post('/api/mounts/{mount_id}/restart')
@serialized
def restart_mount(mount_id:str,user:str=Depends(require_user)):
    record=get_mount_record(mount_id)
    stop_record(record)
    start_record(record,reset=True)
    apply_all_shares(strict=False)
    return {'item':get_serialized_mount(mount_id)}


class BulkRequest(BaseModel):
    action:str=Field(pattern=r'^(start|stop|restart)$')
    group:Optional[str]=Field(default=None,max_length=80)
    ids:Optional[List[str]]=Field(default=None,max_length=500)


@app.post('/api/mounts/bulk')
@serialized
def bulk_mounts(payload:BulkRequest,user:str=Depends(require_user)):
    with db() as conn:
        rows=[row_to_dict(r) for r in conn.execute('SELECT * FROM mounts ORDER BY created_at')]
    selected=[r for r in rows if (payload.group is None or r['mount_group']==payload.group) and (payload.ids is None or r['id'] in payload.ids)]
    results=[]
    for record in selected:
        try:
            if payload.action in ('stop','restart'):
                stop_record(record)
            if payload.action in ('start','restart'):
                start_record(record,reset=True)
            results.append({'id':record['id'],'name':record['mount_name'],'ok':True})
        except Exception as exc:
            results.append({'id':record['id'],'name':record['mount_name'],'ok':False,'error':error_text(exc)})
    apply_all_shares(strict=False)
    return {'items':results,'ok':all(r['ok'] for r in results)}


class CloneRequest(BaseModel):
    mount_name:str=Field(min_length=1,max_length=80)
    mount_to:str=Field(min_length=1,max_length=4096)


@app.post('/api/mounts/{mount_id}/clone')
@serialized
def clone_mount(mount_id:str,payload:CloneRequest,user:str=Depends(require_user)):
    old=get_mount_record(mount_id)
    mid=str(uuid.uuid4())
    record={**old,'id':mid,'mount_name':sanitize_mount_name(payload.mount_name),'mount_to':payload.mount_to,
            'remote_mount_point':str(remote_mount_path(mid)) if old['source_type']!='local' else None,
            'status':'Stopped','desired_running':0,'last_error':None,'created_at':now_iso(),'updated_at':now_iso(),
            'retry_count':0,'next_retry_at':None,'mounted_since':None,'checked_at':None,'health':'Unknown','free_bytes':None,'total_bytes':None}
    automatic_backup()
    with db() as conn:
        validate_destination(conn,record)
        insert_record(conn,'mounts',record)
    add_log('INFO','Cloned mount configuration',mount_id=mid)
    return {'item':get_serialized_mount(mid)}


@app.post('/api/shares/{share_id}/restart')
@serialized
def restart_share(share_id:str,user:str=Depends(require_user)):
    row=get_share_record(share_id)
    if not row['enabled'] or not enabled(row['share_type']) or not mount_available(row['path']):
        raise HTTPException(409,detail='Share and mount must be available')
    try:
        SUSPENDED_SHARES.add(share_id)
        apply_all_shares(kinds={row['share_type']})
        if row['share_type']=='smb':
            run_cmd(['smbcontrol','smbd','close-share',row['share_name']],timeout=5,check=False)
    finally:
        SUSPENDED_SHARES.discard(share_id)
        apply_all_shares(kinds={row['share_type']})
    return {'item':verify_share_operation(share_id, 'Restarted')}


@app.get('/api/shares/clients')
def smb_clients(user:str=Depends(require_user)):
    if not enabled('smb'):
        return {'available':False,'reason':'Samba is disabled','sessions':[], 'open_files':[]}
    try:
        result=run_cmd(['smbstatus','--json'],timeout=5)
        payload=json.loads(result.stdout)
        # Samba releases use dictionaries keyed by session ID / file ID.
        # Return the actual report to the authenticated administrator, not an invented count.
        return {'available':True,'format':'json','sessions':payload.get('sessions',{}),'shares':payload.get('tcons',{}),'open_files':payload.get('open_files',{})}
    except Exception:
        try:
            shares=run_cmd(['smbstatus','-S'],timeout=4)
            files=run_cmd(['smbstatus','-L'],timeout=4)
            return {'available':True,'format':'text','sessions':shares.stdout[:100000],'open_files':files.stdout[:100000]}
        except Exception:
            return {'available':False,'reason':'SMB session information unavailable','sessions':[],'open_files':[]}


class ArchiveRequest(BaseModel):
    archive:str=Field(min_length=1,max_length=4096)
    timeout:int=Field(default=120,ge=10,le=600)


@app.post('/api/mounts/{mount_id}/validate-archive')
@serialized
def validate_archive(mount_id:str,payload:ArchiveRequest,user:str=Depends(require_user)):
    record=get_mount_record(mount_id)
    if not mount_available(record['mount_to']):
        raise HTTPException(409,detail='Mount must be accessible')
    relative=Path(payload.archive)
    if relative.is_absolute() or '..' in relative.parts or relative.suffix.lower()!='.rar' or any(c in payload.archive for c in '\r\n\x00'):
        raise HTTPException(400,detail='Enter a relative .rar archive path from the original source')
    source=Path(record['source_path']) if record['source_type']=='local' else remote_mount_path(mount_id)
    # Verify the path in a bounded subprocess, including symlink escape checks.
    code='''import os,sys
base=os.path.realpath(sys.argv[1]); path=os.path.realpath(os.path.join(base,sys.argv[2]))
if os.path.commonpath([base,path])!=base or not os.path.isfile(path): raise SystemExit(2)
print(path)
'''
    try:
        path=run_cmd([sys.executable,'-c',code,str(source),str(relative)],timeout=5,key=('archive-path',mount_id)).stdout.strip()
        if not path.startswith('/'):
            raise RuntimeError('Invalid archive path')
        result=run_cmd(['unrar','t','-p-','-idq',path],timeout=payload.timeout,key=('archive',mount_id),check=False)
        response={'ok':result.returncode==0,'exit_code':result.returncode,'message':(result.stdout+'\n'+result.stderr).strip()[-6000:] or ('Archive test passed' if result.returncode==0 else 'Archive test failed')}
        add_log('INFO' if response['ok'] else 'WARN','RAR archive validation '+('passed' if response['ok'] else 'failed'),{'exit_code':result.returncode},mount_id=mount_id)
        return response
    except Exception as exc:
        raise HTTPException(409,detail='Archive test failed: '+error_text(exc)) from exc

# Persistent administration and portable configuration backups.


def public_settings():
    values=SETTINGS or environment_defaults()
    return {**{k:values[k] for k in SettingsUpdate.model_fields},
            'webhook_configured':bool(values.get('webhook_url_enc') or os.getenv('PACKMOUNT_WEBHOOK_URL')),
            'smb_password_configured':bool(values.get('smb_password_enc') or os.getenv('PACKMOUNT_SMB_PASSWORD') or os.getenv('PACKMOUNT_SAMBA_PASSWORD')),
            'monitoring_token_configured':bool(values.get('monitoring_token_hash')),
            'trusted_local_roots':[str(p) for p in TRUSTED_LOCAL_ROOTS],
            'health':system_health(), 'version':APP_VERSION}


def ensure_no_recovery():
    if any(not future.done() for future in RECOVERY_JOBS.values()):
        raise HTTPException(409,detail='An automatic mount operation is running. Retry after it completes.')


def snapshot_config():
    # SQLite read transaction gives a consistent view without copying a live WAL file.
    get_fernet()
    with db() as conn:
        conn.execute('BEGIN')
        settings={row['key']:json.loads(row['value']) for row in conn.execute('SELECT key,value FROM settings')}
        mounts=[row_to_dict(row) for row in conn.execute('SELECT * FROM mounts ORDER BY created_at')]
        shares=[row_to_dict(row) for row in conn.execute('SELECT * FROM shares ORDER BY created_at')]
    return {'format':'packmount-config-v1','version':APP_VERSION,'created_at':now_iso(),
            'settings':settings,'mounts':mounts,'shares':shares,'fernet_key':FERNET_KEY_PATH.read_text().strip()}


def automatic_backup():
    # This is deliberately not a recursive copy of /config or of mounted data.
    # Keep the five newest config snapshots, private to the container user.
    folder=CONFIG_DIR/'backups'
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    folder.chmod(0o700)
    filename=folder/('config-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+uuid.uuid4().hex[:8]+'.json')
    content=backup_encode(snapshot_config())
    with filename.open('x',encoding='utf-8') as stream:
        os.fchmod(stream.fileno(),0o600)
        stream.write(content)
    files=sorted(folder.glob('config-*.json'),key=lambda f:f.name,reverse=True)
    for old in files[5:]:
        old.unlink(missing_ok=True)
    return filename


@app.get('/api/settings')
def get_settings(user:str=Depends(require_user)):
    return public_settings()


class SettingsRequest(SettingsUpdate):
    smb_password:Optional[str]=Field(default=None,max_length=512)
    webhook_url:Optional[str]=Field(default=None,max_length=4096)


@app.put('/api/settings')
@serialized
def update_settings(payload:SettingsRequest,user:str=Depends(require_user)):
    ensure_no_recovery()
    old_stored=stored_settings()
    old=dict(SETTINGS)
    new={**old,**payload.model_dump(exclude={'smb_password','webhook_url'})}
    if payload.smb_password is not None:
        if len(payload.smb_password)<12 or any(c in payload.smb_password for c in '\r\n\x00'):
            raise HTTPException(400,detail='SMB password must contain at least 12 characters and no newlines')
        new['smb_password_enc']=encrypt_secret(payload.smb_password)
    if new['smb_username']!=old['smb_username'] and not payload.smb_password:
        raise HTTPException(400,detail='Set a new password when changing the SMB username')
    if payload.webhook_url is not None:
        new['webhook_url_enc']=encrypt_secret(validate_webhook_url(payload.webhook_url))
    if new['webhook_enabled'] and not (new.get('webhook_url_enc') or os.getenv('PACKMOUNT_WEBHOOK_URL')):
        raise HTTPException(400,detail='Configure an HTTPS webhook URL')
    # Do not silently strand previously registered sources when restricting roots.
    with db() as conn:
        for row in conn.execute("SELECT source_path FROM mounts WHERE source_type='local'"):
            path=Path(row['source_path'])
            if not any(path.is_relative_to(Path(root)) for root in new['allowed_local_roots']):
                raise HTTPException(409,detail='A registered local source would be outside the new roots. Edit or remove it first.')
    new=validate_settings_values(new)
    automatic_backup()
    smb_changed=any(old.get(k)!=new.get(k) for k in ('smb_username','smb_password_enc','smb_min_protocol'))
    try:
        set_settings(new)
        apply_service_changes(old,new,force_smb=smb_changed)
        if old['smb_username']!=new['smb_username'] and old['samba_enabled']:
            run_cmd(['smbpasswd','-d',old['smb_username']],timeout=5,check=False)
        with db() as conn:
            conn.execute('DELETE FROM logs WHERE id <= (SELECT MAX(id)-? FROM logs)',(LOG_LIMIT,))
    except Exception as exc:
        try:
            set_settings(old_stored)
            apply_service_changes(new,old,force_smb=smb_changed)
            if old['smb_username']!=new['smb_username'] and new['samba_enabled']:
                run_cmd(['smbpasswd','-d',new['smb_username']],timeout=5,check=False)
        except Exception as rollback_exc:
            add_log('ERROR','Settings rollback could not restore service state',error_text(rollback_exc))
            raise HTTPException(409,detail='Settings failed; previous values restored, but service recovery requires attention') from exc
        raise HTTPException(409,detail='Settings failed; previous configuration restored: '+error_text(exc)) from exc
    add_log('INFO','Administration settings updated')
    return public_settings()


class PasswordRequest(BaseModel):
    current_password:str=Field(max_length=4096)
    new_password:str=Field(min_length=12,max_length=4096)


@app.post('/api/settings/password')
@serialized
def change_password(payload:PasswordRequest,response:Response,user:str=Depends(require_user)):
    if not check_web_password(payload.current_password):
        raise HTTPException(403,detail='Current password is incorrect')
    if payload.new_password==payload.current_password or payload.new_password in {'REPLACE_WITH_STRONG_UNIQUE_PASSWORD','change-me-now'} or '\x00' in payload.new_password:
        raise HTTPException(400,detail='Choose a new, unique password')
    automatic_backup()
    values=stored_settings()
    values['web_password_hash']=password_hash(payload.new_password)
    values['session_epoch']=secrets.randbelow(2**62)+1
    set_settings(values)
    response.delete_cookie('packmount_session')
    add_log('INFO','Web password changed; previous sessions revoked')
    return {'ok':True,'login_required':True}


@app.post('/api/settings/monitoring-token')
@serialized
def create_monitoring_token(user:str=Depends(require_user)):
    automatic_backup()
    token=secrets.token_urlsafe(32)
    values=stored_settings()
    values['monitoring_token_hash']=token_hash(token)
    set_settings(values)
    add_log('INFO','Monitoring token generated')
    return {'token':token}


@app.delete('/api/settings/monitoring-token')
@serialized
def revoke_monitoring_token(user:str=Depends(require_user)):
    automatic_backup()
    values=stored_settings()
    values.pop('monitoring_token_hash',None)
    set_settings(values)
    add_log('INFO','Monitoring token revoked')
    return {'ok':True}


@app.post('/api/settings/webhook/test')
def test_webhook(user:str=Depends(require_user)):
    url=webhook_url()
    if not url:
        raise HTTPException(409,detail='Webhook is disabled or not configured')
    validate_webhook_url(url)
    try:
        payload=json.dumps({'event':'test','timestamp':now_iso(),'application':APP_NAME}).encode()
        with webhook_opener().open(URLRequest(url,data=payload,headers={'Content-Type':'application/json'}),timeout=5) as response:
            if not 200<=response.status<300:
                raise RuntimeError('Non-success HTTP response')
    except Exception as exc:
        raise HTTPException(502,detail='Webhook delivery failed; check the URL, certificate and network') from exc
    add_log('INFO','Webhook test delivered')
    return {'ok':True}


class BackupRequest(BaseModel):
    password:str=Field(default='',max_length=4096)


@app.post('/api/settings/backup')
@serialized
def download_backup(payload:BackupRequest,user:str=Depends(require_user)):
    if payload.password and len(payload.password)<12:
        raise HTTPException(400,detail='Use a backup password of at least 12 characters')
    content=backup_encode(snapshot_config(),payload.password)
    add_log('INFO','Configuration backup exported')
    return Response(content=content,media_type='application/json',headers={'Content-Disposition':f'attachment; filename="packmount-config-{datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")}.json"','Cache-Control':'no-store'})


class RestoreRequest(BackupRequest):
    content:str=Field(min_length=2,max_length=BACKUP_LIMIT*2)
    confirm:bool=False


def valid_uuid(value):
    return isinstance(value,str) and str(uuid.UUID(value))==value


def validate_snapshot(snapshot):
    """Validate all restored configuration before stopping the current deployment.

    Never accept arbitrary database SQL, tar paths, remote mount paths or filesystem
    options from a backup. Re-encrypt source credentials using the current key.
    """
    settings=validate_settings_values(snapshot.get('settings',{}))
    original=Fernet(snapshot['fernet_key'].encode())
    private={k:settings[k] for k in ('smb_password_enc','webhook_url_enc') if settings.get(k)}
    for key,value in private.items():
        plain=original.decrypt(value.encode()).decode('utf-8')
        if key=='webhook_url_enc':
            validate_webhook_url(plain)
        elif not plain or any(c in plain for c in '\r\n\x00') or len(plain)>512:
            raise ValueError('Invalid SMB service password')
        settings[key]=encrypt_secret(plain)
    settings['session_epoch']=secrets.randbelow(2**62)+1
    mounts=snapshot.get('mounts')
    shares=snapshot.get('shares')
    if not isinstance(mounts,list) or not isinstance(shares,list) or len(mounts)>2000 or len(shares)>4000:
        raise ValueError('Invalid number of mounts or shares')
    result_mounts=[]
    ids=set()
    targets=set()
    for item in mounts:
        if not isinstance(item,dict) or not valid_uuid(item.get('id')) or item['id'] in ids:
            raise ValueError('Invalid or duplicate mount ID')
        target=Path(item['mount_to'])
        assert_under_mount_root(target)
        if any(target.is_relative_to(Path(other)) or Path(other).is_relative_to(target) for other in targets):
            raise ValueError('Overlapping mount destinations')
        password=original.decrypt(item['source_password_enc'].encode()).decode('utf-8') if item.get('source_password_enc') else None
        data={k:item[k] for k in MountCreate.model_fields if k in item}
        data['username']=item.get('source_username')
        data['password']=password
        payload=MountCreate.model_validate(data)
        record=build_mount_record(payload,item['id'],validate_local=False)
        if payload.source_type=='local':
            path=resolve_local_path(Path(payload.source_path))
            if not any(path.is_relative_to(Path(root)) for root in settings['allowed_local_roots']):
                raise ValueError('Backup contains a local source outside permitted roots')
            if any(path.is_relative_to(protected) or protected.is_relative_to(path) for protected in (MOUNT_ROOT,REMOTE_ROOT,CONFIG_DIR.resolve(),CREDENTIAL_ROOT)):
                raise ValueError('Backup contains a protected local source')
            record['source_path']=str(path)
        record['desired_running']=int(bool(item.get('desired_running',1)))
        record['created_at']=str(item.get('created_at',now_iso()))[:100]
        ids.add(record['id'])
        targets.add(record['mount_to'])
        result_mounts.append(record)
    result_shares=[]
    ids=set()
    fsids=set()
    names=set()
    nfs_paths=set()
    for item in shares:
        if not isinstance(item,dict) or not valid_uuid(item.get('id')) or item['id'] in ids:
            raise ValueError('Invalid or duplicate share ID')
        payload=ShareCreate.model_validate({k:item[k] for k in ShareCreate.model_fields if k in item})
        name=sanitize_share_name(payload.share_name)
        if payload.path not in targets:
            raise ValueError('Share does not refer to a registered mount')
        if payload.allowed_clients!='*':
            validate_clients(payload.allowed_clients)
        if payload.share_type=='nfs' and payload.allow_network and not payload.allowed_clients:
            raise ValueError('Allowed NFS clients are required')
        fsid=item.get('fsid')
        if not isinstance(fsid,int) or not 1<=fsid<2**31 or fsid in fsids:
            raise ValueError('Invalid or duplicate NFS fsid')
        name_key=(payload.share_type,name.lower())
        if name_key in names or (payload.share_type=='nfs' and payload.path in nfs_paths):
            raise ValueError('Duplicate share name or NFS export path')
        if payload.share_type=='nfs': nfs_paths.add(payload.path)
        names.add(name_key);fsids.add(fsid);ids.add(item['id'])
        result_shares.append({'id':item['id'],'share_type':payload.share_type,'share_name':name,'path':payload.path,
            'permission':payload.permission,'allow_guest':int(payload.allow_guest),'allow_network':int(payload.allow_network),
            'allowed_clients':payload.allowed_clients,'enabled':int(bool(item.get('enabled',1))),'last_error':None,
            'created_at':str(item.get('created_at',now_iso()))[:100],'updated_at':now_iso(),'fsid':fsid})
    return settings,result_mounts,result_shares


def replace_config(settings,mounts,shares):
    with db() as conn:
        conn.execute('DELETE FROM shares')
        conn.execute('DELETE FROM mounts')
        conn.execute('DELETE FROM settings')
        for record in mounts:
            insert_record(conn,'mounts',record)
        for record in shares:
            insert_record(conn,'shares',record)
        conn.executemany('INSERT INTO settings(key,value) VALUES(?,?)',[(k,json.dumps(v)) for k,v in settings.items()])
    load_settings()
    OBSERVED_MOUNTS.clear()
    SERVICE_OBSERVATION.clear()


def restore_previous_mounts(mounts,active):
    for record in mounts:
        if record['id'] not in active:
            continue
        try:
            if not rar_mounted(Path(record['mount_to'])):
                start_record(record,reset=False)
            else:
                save_probe(record['id'],probe_mount(record))
        except Exception as exc:
            add_log('ERROR','Previous mount could not be restored',error_text(exc),mount_id=record['id'])
    apply_all_shares(strict=False)


@app.post('/api/settings/restore')
@serialized
def restore_backup(payload:RestoreRequest,user:str=Depends(require_user)):
    if not payload.confirm:
        raise HTTPException(400,detail='Confirmation required')
    ensure_no_recovery()
    # Refuse to change configuration while an outstanding probe is touching a filesystem.
    if any(not f.done() for f,_ in PROBES.values()):
        raise HTTPException(409,detail='A filesystem probe is in progress; retry shortly')
    try:
        restored=backup_decode(payload.content,payload.password)
        new_settings,new_mounts,new_shares=validate_snapshot(restored)
    except Exception as exc:
        raise HTTPException(400,detail='Backup validation failed: '+error_text(exc)) from exc
    old=snapshot_config()
    old_effective=dict(SETTINGS)
    active={m['id'] for m in old['mounts'] if rar_mounted(Path(m['mount_to']))}
    automatic_backup()
    replaced=False
    try:
        for record in old['mounts']:
            unmount_record(record)
        replaced=True
        replace_config(new_settings,new_mounts,new_shares)
        restore_automounts()
        apply_service_changes(old_effective,SETTINGS,force_smb=True,force_all=True)
    except Exception as exc:
        try:
            # No recovery worker can run while the restore holds LOCK.
            if replaced:
                replace_config(old['settings'],old['mounts'],old['shares'])
                apply_service_changes(new_settings,old_effective,force_smb=True,force_all=True)
            else:
                with db() as conn:
                    for row in old['mounts']:
                        write_record(conn,'mounts',row)
            restore_previous_mounts(old['mounts'],active)
        except Exception as rollback_exc:
            add_log('ERROR','Restore rollback requires intervention',error_text(rollback_exc))
            raise HTTPException(409,detail='Restore failed and rollback requires manual intervention; previous backup retained') from exc
        raise HTTPException(409,detail='Restore failed; previous configuration restored: '+error_text(exc)) from exc
    PROBES.clear()
    add_log('INFO','Configuration restored; sign in again')
    return {'ok':True,'login_required':True,'mounts':len(new_mounts),'shares':len(new_shares)}


def diagnostic_report():
    versions={}
    for name,args in {'rar2fs':['rar2fs','--version'],'UnRAR':['unrar'],'Samba':['smbd','--version'],
                      'CIFS':['mount.cifs','-V'],'NFS':['mount.nfs','-V'],'FUSE':['fusermount','-V'],
                      'exportfs':['exportfs','--version']}.items():
        if not command_exists(args[0]):
            versions[name]='Not installed'
            continue
        try:
            result=run_cmd(args,timeout=3,check=False)
            lines=[line.strip() for line in (result.stdout+'\n'+result.stderr).splitlines() if line.strip()]
            # Only version/help header; never dump raw environment or credentials.
            versions[name]=lines[0][:240] if lines and 'password' not in lines[0].lower() else 'Installed (version unavailable)'
        except Exception:
            versions[name]='Installed (version unavailable)'
    entries=mount_entries()
    propagation={}
    for path in ('/data',str(MOUNT_ROOT)):
        entry=entries.get(path)
        propagation[path]={'mounted':entry is not None,'shared':bool(entry and any(x.startswith('shared:') for x in entry['optional']))}
    mounts=list_mounts('diagnostic')['items']
    shares=list_shares('diagnostic')['items']
    return {'version':APP_VERSION,'generated_at':now_iso(),'kernel':os.uname().release,'architecture':os.uname().machine,
            'health':system_health(),'versions':versions,'propagation':propagation,'fuse_device':Path('/dev/fuse').exists(),
            'config_writable':os.access(CONFIG_DIR,os.W_OK),'mount_root_writable':os.access(MOUNT_ROOT,os.W_OK),
            'mounts':[{k:m[k] for k in ('mount_name','source_type','mount_group','status','health','mounted','checked_at','total_bytes','free_bytes')} for m in mounts],
            'shares':[{k:s[k] for k in ('share_name','share_type','status','enabled')} for s in shares],
            'note':'Directory probes and server export checks are not a full client-side read test. No passwords, keys, source addresses or client file listings are included.'}


@app.get('/api/diagnostics')
def diagnostics(user:str=Depends(require_user)):
    return diagnostic_report()


@app.get('/api/diagnostics/export')
def export_diagnostics(user:str=Depends(require_user)):
    return Response(content=json.dumps(diagnostic_report(),indent=2),media_type='application/json',headers={'Content-Disposition':'attachment; filename="packmount-diagnostics.json"','Cache-Control':'no-store'})


@app.get('/api/settings/update-check')
def update_check(user:str=Depends(require_user)):
    def version_tuple(value):
        match=re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)',value)
        return tuple(map(int,match.groups())) if match else None
    try:
        request=URLRequest('https://api.github.com/repos/dosenthegit/PackMount/tags?per_page=100',headers={'User-Agent':'PackMount/'+APP_VERSION,'Accept':'application/vnd.github+json'})
        with webhook_opener().open(request,timeout=5) as response:
            tags=json.loads(response.read(1024*1024))
        versions=[(version_tuple(tag['name']),tag['name']) for tag in tags if isinstance(tag,dict) and isinstance(tag.get('name'),str) and version_tuple(tag['name'])]
        if not versions:
            return {'current':APP_VERSION,'latest':None,'update_available':None,'message':'No stable version tags found'}
        latest,name=max(versions)
        return {'current':APP_VERSION,'latest':name,'update_available':latest>version_tuple(APP_VERSION),'url':'https://github.com/dosenthegit/PackMount/releases'}
    except Exception as exc:
        raise HTTPException(503,detail='Version check unavailable; check GitHub connectivity') from exc
