#!/usr/bin/env python3
"""Health watchdog for sonar.service on Linux/VPS + cleanup of detached sonar-mcp orphans.

It also watches index freshness: /health can report "ready" while the index build fails or has
stopped, because the previous generation still loads. The watchdog reads `status.freshness`
from /health and reports the change to "stale" once and the recovery once.
"""
from __future__ import annotations
import argparse
import http.client
import json
import math
import os
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

DEFAULT_SOCK = "/run/sonar/mcp.sock"
DEFAULT_CONFIG = "/etc/sonar/config.json"
DEFAULT_SERVICE = "sonar.service"
DEFAULT_STATE = "/var/lib/sonar-watchdog/state.json"
# Second state location on a RAM file system: stays writable when the disk is full.
DEFAULT_FALLBACK_STATE = "/run/sonar-watchdog/state.json"
DEFAULT_NOTIFY_CONFIG = "/etc/sonar/watchdog.json"
STALE_CONFIRM_RUNS = 2          # stale in 2 consecutive runs -> 1 alert
OK_CONFIRM_RUNS = 2             # current again in 2 consecutive runs -> 1 all-clear
REMINDER_SECONDS = 24 * 3600    # after that at most 1 reminder per 24 h
MAX_ATTEMPTS = 3                # after 3 failed notifications the change counts as reported (no loop)
NOTE_EVERY_RUNS = 15            # unconfirmed stale state: journal note for reading 1, then every 15th
MAX_CHANGE_MESSAGES_PER_DAY = 6 # a flapping state sends at most 6 change messages per 24 h
NOTIFY_TIMEOUT = 30             # seconds; the unit has TimeoutStartSec=180


def _env_seconds(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except (KeyError, ValueError):
        return default


RETRY_SECONDS = _env_seconds("SONAR_WATCHDOG_RETRY_SECONDS", 30 * 60)  # gap after a failed notification
# Without any writable state: 1 notification window per 6 h; with a 2-minute timer at most 1 run falls into it.
STATELESS_SLOT = _env_seconds("SONAR_WATCHDOG_STATELESS_SLOT", 6 * 3600)
STATELESS_WINDOW = _env_seconds("SONAR_WATCHDOG_STATELESS_WINDOW", 110)
LAST_STATUS: dict = {}
DEFAULT_ORPHAN_PATTERNS = (
    "python3 /usr/local/bin/sonar-mcp",
    "python3 /opt/sonar/server/client.py",
)
MAX_HEALTH_BYTES = 65536
SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}$")
SAFE_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
SAFE_ORPHAN_PATTERN_RE = re.compile(r"^(?:python3(?:\.[0-9]+)?\s+)?/[A-Za-z0-9_./-]{4,255}$")
REASON_CODE_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# C0/C1 control characters plus bidirectional overrides and isolates (they can disguise text in a message).
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


# Unicode categories that never belong in a journal line or a message: control and format characters
# (zero-width, bidirectional marks), lone surrogates (they cannot be encoded as UTF-8), private use,
# line and paragraph separators.
UNSAFE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Co", "Zl", "Zp"))
# Invisible characters outside those categories (combining grapheme joiner, fillers, variation
# selectors, noncharacters, the tag and variation-selector block): they can hide data in a line.
IGNORABLE_RANGES = ((0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x2065, 0x2065),
                    (0x3164, 0x3164), (0xFDD0, 0xFDEF), (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
                    (0xE0000, 0xE0FFF))


def _unsafe_char(ch: str) -> bool:
    if unicodedata.category(ch) in UNSAFE_CATEGORIES:
        return True
    cp = ord(ch)
    if (cp & 0xFFFE) == 0xFFFE:  # the last two code points of every plane are noncharacters
        return True
    return cp >= 0x034F and any(lo <= cp <= hi for lo, hi in IGNORABLE_RANGES)


def sanitize_text(raw: str, max_len: int = 160) -> str:
    # Cut first: the cleaning below runs per character.
    cleaned = ANSI_ESCAPE_RE.sub("", str(raw or "")[:max_len * 16])
    cleaned = CONTROL_CHAR_RE.sub(" ", cleaned)
    cleaned = "".join(" " if _unsafe_char(ch) else ch for ch in cleaned)
    return " ".join(cleaned.split())[:max_len]


def log(msg: str, max_len: int = 300) -> None:
    line = f"[sonar-watchdog] {sanitize_text(msg, max_len)}"
    try:
        print(line, flush=True)
    except UnicodeError:
        # stdout with a narrow encoding: a journal line must never stop the run
        print(line.encode("ascii", "backslashreplace").decode("ascii"), flush=True)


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
            LAST_STATUS.clear()
            LAST_STATUS.update(data["status"])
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


def _num(value, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return number if math.isfinite(number) else default


def _past(value, now: float) -> float:
    """Timestamp from the state file; a value in the future (clock jump, tampering) counts as 0."""
    number = _num(value)
    return number if 0 <= number <= now else 0.0


def load_json(path: str | None) -> dict:
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path: str, state: dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
    except OSError:
        # Disk full: do not leave one partial file per run behind.
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def load_state(path: str, fallback: str | None) -> dict:
    """Read the state. The fallback wins when it is at least as recent (primary was not writable)."""
    primary = load_json(path)
    other = load_json(fallback)
    return other if other and _num(other.get("checkedAt")) >= _num(primary.get("checkedAt")) else primary


def store_state(path: str, fallback: str | None, state: dict) -> str:
    """Write the state. Returns "primary", "fallback" or "none" (nowhere writable)."""
    try:
        save_state(path, state)
        if fallback:
            try:
                os.remove(fallback)
            except OSError:
                pass
        return "primary"
    except OSError as exc:
        log(f"cannot write state {path}: {exc}")
    if fallback:
        try:
            save_state(fallback, state)
            return "fallback"
        except OSError as exc:
            log(f"cannot write fallback state {fallback}: {exc}")
    return "none"


def message_dirs() -> list:
    """Places for the message file. /tmp is often not writable on a full disk; a RAM file system is."""
    env = os.environ.get("SONAR_WATCHDOG_MSG_DIRS")
    if env:
        return [d for d in env.split(":") if d]
    return [None, os.path.dirname(DEFAULT_FALLBACK_STATE), "/dev/shm"]


def resolve_notify_command(config_path: str) -> list | None:
    """Return the validated notify command, or None when notifications are not configured.

    The config ({"notify_cmd": ["/abs/path/to/script", "RECIPIENT", "{file}"]}) is executed by the
    watchdog, usually as root. It is therefore loaded with the same trust check as the main config,
    and the executable must be an absolute, symlink-free path to a regular file. The file and every
    directory above it must be owned by a trusted UID and must not be group/world-writable, so that
    nobody else can swap the file between this check and the execution. The command runs without a shell.
    """
    try:
        cmd = load_trusted_config(config_path).get("notify_cmd")
    except FileNotFoundError:
        return None
    except (PermissionError, ValueError, OSError) as exc:
        log(f"notify config rejected: {exc}")
        return None
    if cmd is None:
        return None
    if not (isinstance(cmd, list) and cmd and all(isinstance(c, str) and c and not CONTROL_CHAR_RE.search(c) for c in cmd)):
        log(f"notify_cmd in {config_path} must be a non-empty list of strings")
        return None
    exe = cmd[0]
    reason = untrusted_executable_reason(exe)
    if reason:
        log(f"notify_cmd executable rejected ({reason}): {exe}")
        return None
    return cmd


def untrusted_executable_reason(exe: str) -> str | None:
    """Return why `exe` must not be executed by the watchdog, or None when it is trusted."""
    if not os.path.isabs(exe) or "{file}" in exe:
        return "absolute path required"
    try:
        if os.path.realpath(exe) != os.path.normpath(exe):
            return "path contains a symlink"
        st = os.lstat(exe)
    except OSError as exc:
        return f"not usable: {exc}"
    my_uid = os.getuid()
    allowed_uids = (0,) if my_uid == 0 else (0, my_uid)
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in allowed_uids or (st.st_mode & 0o022) != 0:
        return "regular file with trusted owner required, not group/world-writable"
    parent = os.path.dirname(exe)
    while True:
        try:
            pst = os.lstat(parent)
        except OSError as exc:
            return f"parent directory not usable: {exc}"
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid not in allowed_uids or (pst.st_mode & 0o022) != 0:
            return f"parent directory {parent} must have a trusted owner and must not be group/world-writable"
        if parent == os.path.dirname(parent):
            return None
        parent = os.path.dirname(parent)


def notify(config_path: str, text: str) -> bool:
    """Send one message through the configured command ({file} = path of a text file)."""
    cmd = resolve_notify_command(config_path)
    if not cmd:
        log(f"no usable notify_cmd in {config_path}; message not sent")
        return False
    import tempfile
    last_error = None
    for base in message_dirs():
        try:
            if base:
                os.makedirs(base, mode=0o700, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=base) as tmp:
                msg_file = os.path.join(tmp, "text.txt")
                with open(msg_file, "w", encoding="utf-8") as fh:
                    fh.write(text)
                # The placeholder is replaced in the arguments only, never in the executable path.
                argv = [cmd[0]] + [c.replace("{file}", msg_file) for c in cmd[1:]]
                try:
                    # The output of the command is not used: do not capture or decode it.
                    res = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL, timeout=NOTIFY_TIMEOUT, check=False)
                except Exception as exc:  # noqa: BLE001 - a notification must never crash the watchdog
                    log(f"notify failed: {type(exc).__name__}: {exc}")
                    return False
            if res.returncode != 0:
                log(f"notify failed with exit {res.returncode}")
            return res.returncode == 0
        except OSError as exc:
            # Message file cannot be created here (disk full, read-only): try the next place.
            last_error = exc
    log(f"notify failed: no writable place for the message file: {last_error}")
    return False


def periodic_notice(state: dict, key: str, text: str, now: float, notify_config: str, store) -> None:
    """Send a side notice at most once per 24 h.

    After a failed attempt the next one follows after RETRY_SECONDS at the earliest. After MAX_ATTEMPTS
    failed attempts the notice counts as sent (a command that delivers and still reports an error
    would otherwise produce 48 messages per day). Without writable state: only inside the time window.
    """
    if now - _past(state.get(key + "At"), now) < REMINDER_SECONDS:
        return
    if now - _past(state.get(key + "AttemptAt"), now) < RETRY_SECONDS:
        return
    state[key + "AttemptAt"] = now
    state[key + "Attempts"] = int(_num(state.get(key + "Attempts"))) + 1
    if store(state) == "none":
        if (now % STATELESS_SLOT) < STATELESS_WINDOW:
            log(text)
            notify(notify_config, text)
        return
    log(text)
    if notify(notify_config, text) or state[key + "Attempts"] >= MAX_ATTEMPTS:
        state[key + "At"] = now
        state.pop(key + "AttemptAt", None)
        state.pop(key + "Attempts", None)
        store(state)


def evaluate_freshness(state: dict, freshness: dict | None, now: float) -> tuple[dict, str | None]:
    """State machine ok <-> stale. Returns (new state, message or None).

    - Change to "stale" after 2 stale runs in a row: exactly 1 alert.
    - Change to "ok" after 2 good runs in a row: exactly 1 all-clear.
    - In between at most 1 reminder per 24 h.
    - Unknown state (no freshness field, older server, freshness.error): no change, no message.
    - After a failed notification the next attempt follows after RETRY_SECONDS (no notification loop).
    The message carries the freshness summary reported by the service, with control characters removed.
    """
    st = dict(state or {})
    if st.get("freshness") not in ("ok", "stale"):
        st["freshness"] = "ok"
    st["staleRuns"] = int(_num(st.get("staleRuns")))
    st["okRuns"] = int(_num(st.get("okRuns")))
    st.pop("pending", None)
    if not isinstance(freshness, dict) or "stale" not in freshness or freshness.get("error"):
        return st, None
    may_send = now - _past(st.get("lastAttemptAt"), now) >= RETRY_SECONDS
    if freshness.get("stale"):
        st["staleRuns"] += 1
        st["okRuns"] = 0
        summary = sanitize_text(str(freshness.get("summary") or "Search index is stale."), 600)
        if st["freshness"] == "ok" and st["staleRuns"] >= STALE_CONFIRM_RUNS and may_send:
            st["pending"] = {"to": "stale", "at": now}
            return st, ("Sonar: search index is stale\n" + summary +
                        "\nNew notes and entries are missing from search.")
        if st["freshness"] == "stale" and now - _past(st.get("lastAlertAt"), now) >= REMINDER_SECONDS and may_send:
            st["pending"] = {"to": "stale", "at": now}
            return st, "Sonar: search index is still stale\n" + summary
        return st, None
    st["okRuns"] += 1
    st["staleRuns"] = 0
    if st["freshness"] == "stale" and st["okRuns"] >= OK_CONFIRM_RUNS and may_send:
        st["pending"] = {"to": "ok", "at": now}
        return st, "Sonar: search index is current again"
    return st, None


def freshness_note(prior: dict, new_state: dict, freshness: dict | None, message: str | None) -> str | None:
    """Journal line for a reading that sends no notification.

    The state machine reports "stale" only after STALE_CONFIRM_RUNS readings in a row. Without this
    line a single stale reading leaves no trace except a restarted okRuns counter, and its reason
    cannot be found afterwards. In the reported state "stale" there is no line per run: the alert is
    already in the journal. While a stale state waits for its confirmation the line is written for
    reading 1 and then for every NOTE_EVERY_RUNS-th reading, not for every run.
    """
    if message:
        return None
    if not isinstance(freshness, dict) or "stale" not in freshness or freshness.get("error"):
        return None
    if freshness.get("stale"):
        if new_state.get("freshness") != "ok":
            return None
        reading = int(_num(new_state.get("staleRuns")))
        if reading != 1 and reading % NOTE_EVERY_RUNS != 0:
            return None
        reasons = freshness.get("reasons") if isinstance(freshness.get("reasons"), list) else []
        # A code is an identifier: any other character could imitate the layout of this line.
        codes = [REASON_CODE_UNSAFE_RE.sub("?", str(r.get("code"))[:40])
                 for r in reasons[:8] if isinstance(r, dict) and r.get("code")]
        return (f"freshness stale, reading {reading} in a row, no notification "
                f"[{','.join(codes) or 'no code'}]: {sanitize_text(str(freshness.get('summary') or ''), 500)}")
    earlier = int(_num(prior.get("staleRuns")))
    if earlier > 0 and prior.get("freshness") != "stale":
        return f"freshness ok again after {earlier} stale reading(s); the stale state was not confirmed"
    return None


def run_freshness(state_path: str, notify_config: str, now: float | None = None,
                  fallback_path: str | None = None) -> None:
    now = time.time() if now is None else now
    freshness = LAST_STATUS.get("freshness") if isinstance(LAST_STATUS.get("freshness"), dict) else None
    prior = load_state(state_path, fallback_path)
    new_state, message = evaluate_freshness(prior, freshness, now)
    note = freshness_note(prior, new_state, freshness, message)
    new_state["checkedAt"] = now
    pending = new_state.pop("pending", None)

    def store(state: dict) -> str:
        return store_state(state_path, fallback_path, state)

    if message and pending:
        # Record the attempt BEFORE sending: if the run is killed, or the command reports an error
        # although the message arrived, the next attempt follows after RETRY_SECONDS.
        new_state["lastAttemptAt"] = now
        new_state["attempts"] = int(_num(new_state.get("attempts"))) + 1
    where = store(new_state)

    # Journal notes come after the state is stored: a problem with a line never costs a counted run.
    # Without any writable state the lines below would repeat on every run; store_state reports that case.
    if where != "none":
        if not prior:
            log("freshness state missing or unreadable; counters start at 0")
        if note:
            log(note, 700)

    if where == "none":
        # No writable state: the state machine cannot count runs. Without a special path there would
        # never be an alert, with unbounded sending there would be one per run. So: 1 window per 6 h.
        if (now % STATELESS_SLOT) < STATELESS_WINDOW:
            text = (f"Sonar watchdog: state file not writable\n{state_path}: disk full or wrong "
                    "permissions. Without it the watchdog cannot count runs.")
            if isinstance(freshness, dict) and freshness.get("stale"):
                text += "\nSearch index is stale\n" + sanitize_text(str(freshness.get("summary") or ""), 600)
            log(text, 800)
            notify(notify_config, text)
        return

    if message and pending:
        # Whole message into the journal (it contains the freshness summary of the service).
        log(message, 800)
        # A state that flips back and forth must not flood the channel: cap the change messages per 24 h.
        # The history comes from the state file: accept only a list of plausible timestamps.
        sent_at = new_state.get("sentAt") if isinstance(new_state.get("sentAt"), list) else []
        stamps = (_past(t, now) for t in sent_at if isinstance(t, (int, float)) and not isinstance(t, bool))
        recent = [t for t in stamps if t > 0 and now - t < 24 * 3600]
        if len(recent) >= MAX_CHANGE_MESSAGES_PER_DAY:
            log(f"more than {MAX_CHANGE_MESSAGES_PER_DAY} change messages in 24 h; this one goes to the journal only")
            sent = True
        else:
            sent = notify(notify_config, message)
            if sent:
                recent.append(now)
        new_state["sentAt"] = recent
        if sent or new_state["attempts"] >= MAX_ATTEMPTS:
            if not sent:
                log(f"notification not confirmed after {new_state['attempts']} attempt(s); state change committed")
            new_state["freshness"] = pending["to"]
            new_state["lastAlertAt"] = pending["at"]
            new_state["staleRuns"] = 0
            new_state["okRuns"] = 0
            new_state.pop("lastAttemptAt", None)
            new_state.pop("attempts", None)
        store(new_state)

    if where == "fallback":
        periodic_notice(new_state, "stateErrorAlert",
                        f"Sonar watchdog: state file not writable\n{state_path}: disk full or wrong "
                        f"permissions. The watchdog uses the fallback {fallback_path}.",
                        now, notify_config, store)

    # Warnings that do not make the index stale (e.g. cache prune keeps failing).
    warnings = freshness.get("warnings") if isinstance(freshness, dict) else None
    if isinstance(warnings, list) and warnings:
        texts = [sanitize_text(str(w.get("text") or w.get("code") or ""), 300) for w in warnings if isinstance(w, dict)]
        if texts:
            periodic_notice(new_state, "warnAlert", "Sonar: maintenance is failing\n" + "\n".join(texts),
                            now, notify_config, store)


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
    parser.add_argument("--freshness-only", action="store_true",
                        help="Probe /health and run the freshness state machine; no restart, no orphan cleanup")
    parser.add_argument("--state", default=os.environ.get("SONAR_WATCHDOG_STATE") or DEFAULT_STATE,
                        help="State file of the freshness state machine")
    parser.add_argument("--fallback-state", default=os.environ.get("SONAR_WATCHDOG_FALLBACK_STATE") or DEFAULT_FALLBACK_STATE,
                        help="Second state location (RAM file system), used when --state is not writable")
    parser.add_argument("--notify-config", default=os.environ.get("SONAR_WATCHDOG_CONFIG") or DEFAULT_NOTIFY_CONFIG,
                        help="Trusted JSON file with notify_cmd; without it alerts go to the journal only")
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

    def freshness() -> None:
        run_freshness(args.state, args.notify_config, fallback_path=args.fallback_state)

    if args.freshness_only:
        ok, detail = check_health(sock_path, timeout=5.0)
        if not ok:
            log(f"unhealthy ({detail})")
            return 1
        freshness()
        return 0

    cleanup_detached_orphans(patterns, orphan_uid=orphan_uid)

    ok, detail = check_health(sock_path, timeout=5.0)
    if ok:
        freshness()
        return 0

    log(f"probe 1 failed ({detail}); retrying in 5s")
    time.sleep(5.0)
    ok, detail = check_health(sock_path, timeout=5.0)
    if ok:
        log("probe 2 recovered without restart")
        freshness()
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
    # The service stays down: 1 message per 24 h (same state store, own key).
    now = time.time()
    state = load_state(args.state, args.fallback_state)
    state["checkedAt"] = now
    periodic_notice(state, "downAlert", f"Sonar: service {service} does not answer after a restart",
                    now, args.notify_config, lambda st: store_state(args.state, args.fallback_state, st))
    return 1


if __name__ == "__main__":
    sys.exit(main())
