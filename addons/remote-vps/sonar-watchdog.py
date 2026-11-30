#!/usr/bin/env python3
"""Health watchdog for sonar.service on Linux/VPS + cleanup of detached sonar-mcp orphans."""
from __future__ import annotations
import argparse
import http.client
import json
import os
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_SOCK = "/run/sonar/mcp.sock"
DEFAULT_CONFIG = "/etc/sonar/config.json"
DEFAULT_SERVICE = "sonar.service"
DEFAULT_ORPHAN_PATTERNS = (
    "python3 /usr/local/bin/sonar-mcp",
    "python3 /opt/sonar/server/client.py",
)
MAX_HEALTH_BYTES = 65536
SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}$")
SAFE_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
SAFE_ORPHAN_PATTERN_RE = re.compile(r"^(?:python3(?:\.[0-9]+)?\s+)?/[A-Za-z0-9_./-]{4,255}$")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_text(raw: str, max_len: int = 160) -> str:
    cleaned = ANSI_ESCAPE_RE.sub("", str(raw or ""))
    cleaned = CONTROL_CHAR_RE.sub(" ", cleaned)
    return " ".join(cleaned.split())[:max_len]


def log(msg: str) -> None:
    print(f"[sonar-watchdog] {sanitize_text(msg, 300)}", flush=True)


def find_system_bin(candidates: tuple[str, ...]) -> str:
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    raise FileNotFoundError(f"Required system binary not found in {candidates}")


def validate_service_name(name: str) -> str:
    val = str(name or "").strip()
    if not val or val.startswith("-") or not SAFE_SERVICE_RE.fullmatch(val):
        raise ValueError(f"Invalid systemd service name: {val!r}")
    return val


def resolve_orphan_uid(username: str | None) -> int | None:
    if username is None:
        return None
    val = str(username).strip()
    if not val or not SAFE_USER_RE.fullmatch(val):
        raise ValueError(f"Invalid --orphan-user: {val!r}")
    try:
        uid = pwd.getpwnam(val).pw_uid
    except KeyError as exc:
        raise ValueError(f"Unknown --orphan-user: {val!r}") from exc
    if uid == 0:
        raise ValueError("Refusing to target UID 0 (root) for orphan cleanup")
    return uid


def validate_orphan_pattern(raw: str) -> str:
    val = str(raw or "").strip()
    if not val or CONTROL_CHAR_RE.search(val) or not SAFE_ORPHAN_PATTERN_RE.fullmatch(val):
        raise ValueError(f"Invalid --orphan-pattern (must be an absolute command path): {val!r}")
    path_part = val.split()[-1]
    if ".." in Path(path_part).parts or path_part == "/":
        raise ValueError(f"Invalid path inside --orphan-pattern: {val!r}")
    return val


def validate_socket_path(raw: str) -> str:
    path = os.path.expanduser(str(raw or "").strip())
    if not path or not os.path.isabs(path) or CONTROL_CHAR_RE.search(path) or ".." in Path(path).parts:
        raise ValueError(f"Invalid socket path: {raw!r}")
    return path


def load_trusted_config(cfg_path: str) -> dict:
    """Load config only if it is a regular non-symlink owned by root (or current UID when unprivileged) and not group/world-writable."""
    st = os.lstat(cfg_path)
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular or symlinked config: {cfg_path}")
    my_uid = os.getuid()
    allowed_uids = (0,) if my_uid == 0 else (0, my_uid)
    if st.st_uid not in allowed_uids:
        raise PermissionError(f"Refusing config not owned by trusted UID {allowed_uids}: {cfg_path}")
    if (st.st_mode & 0o022) != 0:
        raise PermissionError(f"Refusing group/world-writable config (chmod 0640 or 0600 required): {cfg_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(cfg_path, flags)
    try:
        fst = os.fstat(fd)
        if fst.st_ino != st.st_ino or fst.st_dev != st.st_dev or fst.st_uid not in allowed_uids or (fst.st_mode & 0o022) != 0:
            raise PermissionError(f"Config trust check failed after open: {cfg_path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            data = json.load(fh)
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(data, dict):
        raise ValueError(f"Config must be a JSON object: {cfg_path}")
    return data


def resolve_socket_path(explicit: str | None = None) -> str:
    if explicit:
        return validate_socket_path(explicit)
    if os.environ.get("SONAR_SOCKET"):
        return validate_socket_path(os.environ["SONAR_SOCKET"])
    cfg_path = os.path.expanduser(os.environ.get("SONAR_CONFIG") or DEFAULT_CONFIG)
    try:
        data = load_trusted_config(cfg_path)
    except FileNotFoundError:
        return DEFAULT_SOCK
    sock = data.get("socket")
    if isinstance(sock, str) and sock.strip():
        return validate_socket_path(sock)
    return DEFAULT_SOCK


def check_health(sock_path: str, timeout: float = 5.0) -> tuple[bool, str]:
    try:
        st = os.lstat(sock_path)
    except FileNotFoundError:
        return False, f"socket missing: {sock_path}"
    except OSError as exc:
        return False, f"lstat failed: {sanitize_text(str(exc))}"
    if not stat.S_ISSOCK(st.st_mode):
        return False, f"refusing non-socket path: {sock_path}"
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(sock_path)
        conn = http.client.HTTPConnection("localhost", timeout=timeout)
        conn.sock = sock
        try:
            conn.request("GET", "/health")
            resp = conn.getresponse()
            raw = resp.read(MAX_HEALTH_BYTES + 1)
            if len(raw) > MAX_HEALTH_BYTES:
                return False, "oversized /health response"
            text = raw.decode("utf-8", errors="replace")
            if resp.status != 200:
                return False, f"HTTP {resp.status}: {sanitize_text(text)}"
            data = json.loads(text)
            ready = bool(isinstance(data, dict) and data.get("ok") and isinstance(data.get("status"), dict) and data["status"].get("ready"))
            if not ready:
                return False, f"not ready: {sanitize_text(text)}"
            return True, "ok"
        finally:
            conn.close()
    except Exception as exc:
        return False, f"{type(exc).__name__}: {sanitize_text(str(exc))}"


def is_allowed_orphan_uid(proc_uid: int, required_uid: int | None = None) -> bool:
    """Never allow signaling UID 0 (root); if required_uid is given, require an exact match."""
    if proc_uid <= 0:
        return False
    if required_uid is not None:
        return proc_uid == required_uid
    return True


def matches_orphan_pattern(cmd: str, patterns: tuple[str, ...]) -> bool:
    return any(cmd == pat or cmd.startswith(pat + " ") for pat in patterns)


def _inspect_linux_proc(pid: int) -> tuple[int, int, int, str, str] | None:
    """Return (uid, ppid, tty_nr, cmdline, exe_path) from /proc/<pid> or None."""
    proc_dir = f"/proc/{pid}"
    try:
        uid = os.lstat(proc_dir).st_uid
        raw_stat = Path(f"{proc_dir}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = raw_stat.rfind(")")
        if rparen < 0:
            return None
        fields = raw_stat[rparen + 2:].split()
        if len(fields) <= 4:
            return None
        ppid = int(fields[1])
        tty_nr = int(fields[4])
        raw_cmd = Path(f"{proc_dir}/cmdline").read_bytes()
        argv = [part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\x00") if part]
        if not argv:
            return None
        cmdline = " ".join(argv)
        exe_path = os.path.realpath(f"{proc_dir}/exe")
        return uid, ppid, tty_nr, cmdline, exe_path
    except (OSError, ValueError):
        return None


def _matches_exe_and_cmd(cmd: str, exe_path: str, patterns: tuple[str, ...]) -> bool:
    for pat in patterns:
        if not (cmd == pat or cmd.startswith(pat + " ")):
            continue
        if pat.startswith("python3"):
            if not os.path.basename(exe_path).startswith("python3"):
                continue
        return True
    return False


def _signal_verified_orphan(pid: int, patterns: tuple[str, ...], orphan_uid: int | None) -> bool:
    """Open pidfd when supported, re-verify /proc/<pid> identity, then send SIGTERM."""
    pidfd = -1
    try:
        if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            pidfd = os.pidfd_open(pid, 0)
        info = _inspect_linux_proc(pid)
        if info is None:
            return False
        uid, ppid, tty_nr, cmdline, exe_path = info
        if not (is_allowed_orphan_uid(uid, orphan_uid) and ppid == 1 and tty_nr == 0 and _matches_exe_and_cmd(cmdline, exe_path, patterns)):
            return False
        if pidfd >= 0:
            signal.pidfd_send_signal(pidfd, signal.SIGTERM)
        else:
            os.kill(pid, signal.SIGTERM)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False
    finally:
        if pidfd >= 0:
            try:
                os.close(pidfd)
            except OSError:
                pass


def cleanup_detached_orphans(
    patterns: tuple[str, ...] = DEFAULT_ORPHAN_PATTERNS,
    orphan_uid: int | None = None,
) -> int:
    """Terminate only non-root detached sonar-mcp helper processes reparented to PID 1 on Linux."""
    if not os.path.exists("/proc/self/stat"):
        return 0
    self_pid = os.getpid()
    killed = 0
    try:
        entries = os.listdir("/proc")
    except OSError:
        return 0
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid <= 1 or pid == self_pid:
            continue
        info = _inspect_linux_proc(pid)
        if info is None:
            continue
        uid, ppid, tty_nr, cmdline, exe_path = info
        if not (is_allowed_orphan_uid(uid, orphan_uid) and ppid == 1 and tty_nr == 0 and _matches_exe_and_cmd(cmdline, exe_path, patterns)):
            continue
        if _signal_verified_orphan(pid, patterns, orphan_uid):
            killed += 1
    if killed:
        log(f"cleaned up {killed} detached MCP orphan(s)")
    return killed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", help="Override Unix socket path")
    parser.add_argument("--service", default=os.environ.get("SONAR_SERVICE") or DEFAULT_SERVICE)
    parser.add_argument(
        "--orphan-user",
        default=os.environ.get("SONAR_ORPHAN_USER") or None,
        help="Optional non-root Linux username to restrict orphan cleanup to (UID 0 is always refused)",
    )
    parser.add_argument(
        "--orphan-pattern",
        action="append",
        dest="orphan_patterns",
        help="Optional absolute command prefix for detached PID-1 orphan cleanup (repeatable)",
    )
    parser.add_argument("--check-only", action="store_true", help="Probe /health only; do not restart or kill")
    args = parser.parse_args()

    try:
        service = validate_service_name(args.service)
        sock_path = resolve_socket_path(args.socket)
        orphan_uid = resolve_orphan_uid(args.orphan_user)
        patterns = (
            tuple(validate_orphan_pattern(p) for p in args.orphan_patterns)
            if args.orphan_patterns
            else DEFAULT_ORPHAN_PATTERNS
        )
    except (ValueError, PermissionError) as exc:
        log(f"ERROR: {exc}")
        return 2

    if args.check_only:
        ok, detail = check_health(sock_path, timeout=5.0)
        if not ok:
            log(f"unhealthy ({detail})")
        return 0 if ok else 1

    cleanup_detached_orphans(patterns, orphan_uid=orphan_uid)

    ok, detail = check_health(sock_path, timeout=5.0)
    if ok:
        return 0

    log(f"probe 1 failed ({detail}); retrying in 5s")
    time.sleep(5.0)
    ok, detail = check_health(sock_path, timeout=5.0)
    if ok:
        log("probe 2 recovered without restart")
        return 0

    log(f"probe 2 failed ({detail}); restarting {service}")
    systemctl_bin = find_system_bin(("/usr/bin/systemctl", "/bin/systemctl"))
    subprocess.run([systemctl_bin, "restart", "--", service], timeout=30, check=False)

    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        time.sleep(2.0)
        ok, detail = check_health(sock_path, timeout=5.0)
        if ok:
            log(f"{service} recovered and healthy")
            return 0

    log(f"ERROR: {service} still unhealthy after restart ({detail})")
    return 1


if __name__ == "__main__":
    sys.exit(main())
