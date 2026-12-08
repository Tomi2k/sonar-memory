#!/usr/bin/env python3
"""Persistent, VPN-resilient SSH Unix-socket tunnel supervisor for remote Sonar servers.

Optional add-on for running one shared Sonar instance on a private Linux VPS while
connecting from macOS or Linux workstations without losing MCP sessions across
Wi-Fi, sleep/wake, or VPN transitions.

Configuration is read from ~/.config/sonar/client.json (or $SONAR_CLIENT_CONFIG, mode 0600):
  - socket: local Unix socket path (default: ~/.local/state/sonar/mcp.sock)
  - remoteSocket: remote Unix socket path (default: /run/sonar/mcp.sock)
  - tunnelTargets: optional ordered list of SSH targets, each with:
      { "name": "...", "probeHost": "ip-or-host", "probePort": 22,
        "sshDest": "user@host", "sshArgs": [...] }
    Falls back to `sshHost` when `tunnelTargets` is omitted.
"""
from __future__ import annotations
import http.client
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from pathlib import Path

DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "sonar"
DEFAULT_REMOTE_SOCK = "/run/sonar/mcp.sock"
HEALTH_INTERVAL_S = 15.0
MAX_LOG_BYTES = 512 * 1024
MAX_HEALTH_BYTES = 65536
MAX_STDERR_LINE_CHARS = 512
ROUTE_EVENT_TYPES = (
    "RTM_ADD:",
    "RTM_DELETE:",
    "RTM_CHANGE:",
    "RTM_NEWADDR:",
    "RTM_DELADDR:",
)

SAFE_SSH_DEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,254}$")
SAFE_SSH_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,254}$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
# Unicode categories that never belong in a printed line: control and format characters (C1 controls,
# zero-width and bidirectional marks), lone surrogates (they cannot be encoded as UTF-8), private use,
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
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
ALLOWED_SSH_FLAGS = {"-i", "-p", "-J", "-l", "-4", "-6"}

stop_event = threading.Event()
net_event = threading.Event()
ssh_exit_event = threading.Event()
wake_event = threading.Event()
log_lock = threading.Lock()


def sanitize_log_text(raw: str, limit: int = MAX_STDERR_LINE_CHARS) -> str:
    # Cut first: the cleaning below runs per character and an ssh line has no length limit.
    cleaned = ANSI_ESCAPE_RE.sub("", str(raw or "")[:limit * 16])
    cleaned = CONTROL_CHAR_RE.sub(" ", cleaned)
    cleaned = "".join(" " if _unsafe_char(ch) else ch for ch in cleaned)
    return cleaned.strip()[:limit]


def validate_socket_path(raw: str, label: str) -> str:
    val = str(raw or "").strip()
    if (
        not val
        or not val.startswith("/")
        or CONTROL_CHAR_RE.search(val)
        or ":" in val
        or ".." in Path(val).parts
    ):
        raise ValueError(
            f"Invalid {label}: must be an absolute Unix path without ':', '..', or control characters"
        )
    return val


def validate_ssh_dest(raw: str) -> str:
    val = str(raw or "").strip()
    if not val or val.startswith("-") or not SAFE_SSH_DEST_RE.fullmatch(val):
        raise ValueError(f"Invalid sshDest: {val!r}")
    return val


def validate_probe_host(raw: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if val.startswith("-") or not SAFE_HOST_RE.fullmatch(val):
        raise ValueError(f"Invalid probeHost: {val!r}")
    return val


def validate_port(raw: object, default: int = 22) -> int:
    val = default if raw is None else raw
    if isinstance(val, bool) or not isinstance(val, (int, str)):
        raise ValueError(f"Invalid port: {val!r}")
    port = int(val)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid port: {port}")
    return port


def validate_ssh_args(raw_args: object) -> list[str]:
    """Allow only safe, non-code-executing SSH client flags in tunnelTargets[].sshArgs."""
    if raw_args is None:
        return []
    if not isinstance(raw_args, list):
        raise ValueError("sshArgs must be a list of strings")
    out: list[str] = []
    i = 0
    while i < len(raw_args):
        flag = str(raw_args[i])
        if CONTROL_CHAR_RE.search(flag) or flag not in ALLOWED_SSH_FLAGS:
            raise ValueError(f"Disallowed sshArgs entry: {flag!r} (allowed flags: {sorted(ALLOWED_SSH_FLAGS)})")
        out.append(flag)
        if flag in {"-4", "-6"}:
            i += 1
            continue
        if i + 1 >= len(raw_args):
            raise ValueError(f"Missing value for sshArgs flag {flag!r}")
        val = str(raw_args[i + 1])
        if not val or CONTROL_CHAR_RE.search(val) or val.startswith("-"):
            raise ValueError(f"Invalid value for sshArgs flag {flag!r}")
        if flag == "-i":
            if val.startswith("~/"):
                val = os.path.expanduser(val)
            if ".." in Path(val).parts:
                raise ValueError("Invalid identity file path in -i")
        elif flag == "-p":
            val = str(validate_port(val))
        elif flag == "-J":
            if not SAFE_SSH_DEST_RE.fullmatch(val):
                raise ValueError(f"Invalid value for -J: {val!r}")
        elif flag == "-l":
            if not SAFE_SSH_USER_RE.fullmatch(val):
                raise ValueError(f"Invalid value for -l: {val!r}")
        out.append(val)
        i += 2
    return out


def load_config(path_override: str | None = None) -> dict:
    cfg_path = Path(
        os.path.expanduser(
            path_override or os.environ.get("SONAR_CLIENT_CONFIG") or "~/.config/sonar/client.json"
        )
    )
    if not cfg_path.exists() and not cfg_path.is_symlink():
        return {}
    st = os.lstat(cfg_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular or symlinked config file: {cfg_path}")
    if st.st_uid not in (os.getuid(), 0):
        raise PermissionError(f"Refusing config file not owned by current user or root: {cfg_path}")
    if (st.st_mode & 0o022) != 0:
        raise PermissionError(f"Refusing group/world-writable config file (run chmod 600): {cfg_path}")
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a JSON object: {cfg_path}")
    return data


def resolve_targets(cfg: dict) -> list[dict]:
    raw = cfg.get("tunnelTargets")
    targets = []
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict) and entry.get("sshDest"):
                dest = validate_ssh_dest(str(entry["sshDest"]))
                probe_host = validate_probe_host(str(entry.get("probeHost") or ""))
                probe_port = validate_port(entry.get("probePort"), default=22)
                name = sanitize_log_text(str(entry.get("name") or dest), limit=64)
                if not name:
                    raise ValueError("Invalid target name")
                targets.append(
                    {
                        "name": name,
                        "probeHost": probe_host,
                        "probePort": probe_port,
                        "sshDest": dest,
                        "sshArgs": validate_ssh_args(entry.get("sshArgs")),
                    }
                )
    if targets:
        return targets
    ssh_host = os.environ.get("SONAR_SSH_HOST") or cfg.get("sshHost") or ""
    if not ssh_host:
        raise RuntimeError("No tunnelTargets or sshHost configured in ~/.config/sonar/client.json")
    dest = validate_ssh_dest(str(ssh_host))
    return [
        {
            "name": "default",
            "probeHost": "",
            "probePort": 22,
            "sshDest": dest,
            "sshArgs": [],
        }
    ]


def ensure_safe_state_dir(state_dir: Path) -> None:
    if not state_dir.exists() and not state_dir.is_symlink():
        state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    st = os.lstat(state_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing non-directory or symlinked state_dir: {state_dir}")
    if st.st_uid != os.getuid():
        raise PermissionError(f"Refusing state_dir not owned by current user: {state_dir}")
    if (st.st_mode & 0o002) != 0:
        raise PermissionError(f"Refusing world-writable state_dir: {state_dir}")
    os.chmod(state_dir, 0o700)


class TunnelSupervisor:
    def __init__(self, cfg: dict) -> None:
        sock_raw = os.environ.get("SONAR_SOCKET") or cfg.get("socket") or str(DEFAULT_STATE_DIR / "mcp.sock")
        expanded_sock = os.path.expanduser(str(sock_raw))
        validate_socket_path(expanded_sock, "local socket")
        self.sock_path = Path(expanded_sock)
        self.state_dir = self.sock_path.parent
        self.status_path = self.state_dir / "tunnel-status.json"
        self.log_path = self.state_dir / "tunnel.log"
        remote_raw = str(os.environ.get("SONAR_REMOTE_SOCKET") or cfg.get("remoteSocket") or DEFAULT_REMOTE_SOCK)
        self.remote_sock = validate_socket_path(remote_raw, "remoteSocket")
        self.targets = resolve_targets(cfg)

    def log(self, msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"{ts} [sonar-tunnel] {sanitize_log_text(msg)}\n"
        with log_lock:
            try:
                if self.log_path.is_symlink():
                    return
                if self.log_path.exists() and self.log_path.stat().st_size > MAX_LOG_BYTES:
                    backup = self.state_dir / "tunnel.log.1"
                    if not backup.is_symlink():
                        try:
                            os.replace(self.log_path, backup)
                        except OSError:
                            pass
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(self.log_path, flags, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(line)
            except OSError:
                pass

    def write_status(self, data: dict) -> None:
        payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.state_dir,
                prefix=".tunnel-status.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = fh.name
                os.fchmod(fh.fileno(), 0o600)
                fh.write(payload)
            os.replace(tmp_path, self.status_path)
            tmp_path = None
        except OSError:
            pass
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    @staticmethod
    def tcp_reachable(host: str, port: int = 22, timeout: float = 1.5) -> bool:
        if not host:
            return True
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def probe_health(self, timeout: float = 4.0) -> tuple[bool, int, str]:
        started = time.monotonic()
        try:
            st = os.lstat(self.sock_path)
            if not stat.S_ISSOCK(st.st_mode):
                return False, 0, "path is not a Unix socket"
        except FileNotFoundError:
            return False, 0, "socket missing"
        except OSError as exc:
            return False, 0, str(exc)
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(str(self.sock_path))
            conn = http.client.HTTPConnection("localhost", timeout=timeout)
            conn.sock = sock
            try:
                conn.request("GET", "/health")
                resp = conn.getresponse()
                raw = resp.read(MAX_HEALTH_BYTES + 1)
                ms = int((time.monotonic() - started) * 1000)
                if len(raw) > MAX_HEALTH_BYTES:
                    return False, ms, "oversized /health response"
                if resp.status != 200:
                    return False, ms, f"HTTP {resp.status}"
                body = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(body, dict) and body.get("ok") and isinstance(body.get("status"), dict) and body["status"].get("ready"):
                    return True, ms, "ready"
                return False, ms, "index not ready"
            finally:
                conn.close()
        except Exception as exc:
            ms = int((time.monotonic() - started) * 1000)
            return False, ms, f"{type(exc).__name__}: {exc}"

    @staticmethod
    def get_network_fingerprint() -> str:
        parts = []
        if sys.platform == "darwin":
            try:
                out = subprocess.check_output(
                    ["/usr/sbin/scutil"],
                    input="show State:/Network/Global/IPv4\n",
                    text=True,
                    timeout=2,
                    stderr=subprocess.DEVNULL,
                )
                for line in out.splitlines():
                    s = line.strip()
                    if s.startswith(("PrimaryInterface", "Router")):
                        parts.append(s)
            except Exception:
                pass
            try:
                out = subprocess.check_output(
                    ["/sbin/ifconfig"], text=True, timeout=2, stderr=subprocess.DEVNULL
                )
                iface = ""
                for line in out.splitlines():
                    if not line.startswith(("\t", " ")) and ":" in line:
                        iface = line.split(":", 1)[0]
                    elif "inet " in line and not line.strip().startswith("inet 127."):
                        parts.append(f"{iface}={line.strip().split()[1]}")
            except Exception:
                pass
        return "|".join(sorted(parts))

    def start_route_monitor(self) -> subprocess.Popen | None:
        if sys.platform != "darwin":
            return None
        try:
            proc = subprocess.Popen(
                ["/sbin/route", "-n", "monitor"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            self.log(f"route monitor unavailable ({exc}); relying on periodic health probes")
            return None

        def _reader() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                if stop_event.is_set():
                    break
                if any(tok in line for tok in ROUTE_EVENT_TYPES):
                    net_event.set()
                    wake_event.set()

        threading.Thread(target=_reader, daemon=True).start()
        return proc

    @staticmethod
    def stop_proc(proc: subprocess.Popen | None) -> None:
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass

    def unlink_socket(self) -> None:
        try:
            st = os.lstat(self.sock_path)
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(f"Refusing to unlink non-socket path: {self.sock_path}")
        self.sock_path.unlink()

    def spawn_ssh(self, target: dict) -> tuple[subprocess.Popen, list[str]]:
        self.unlink_socket()
        cmd = [
            "/usr/bin/ssh",
            "-N",
            "-T",
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "StreamLocalBindUnlink=yes",
            "-o", "StreamLocalBindMask=0177",
            "-o", "ForwardAgent=no",
            "-o", "ForwardX11=no",
            "-o", "PermitLocalCommand=no",
            "-o", "ConnectTimeout=8",
            "-o", "ServerAliveInterval=10",
            "-o", "ServerAliveCountMax=3",
            "-o", "TCPKeepAlive=yes",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            *target["sshArgs"],
            "-L", f"{self.sock_path}:{self.remote_sock}",
            "--",
            target["sshDest"],
        ]
        self.log(f"starting SSH tunnel via {target['name']} ({target['sshDest']})")
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",  # a byte that is not valid UTF-8 must not end the reader thread
            bufsize=1,
        )
        last_lines: list[str] = []

        def _drain_stderr() -> None:
            assert proc.stderr is not None
            for raw in proc.stderr:
                msg = sanitize_log_text(raw)
                if msg:
                    last_lines.append(msg)
                    if len(last_lines) > 10:
                        last_lines.pop(0)
                    self.log(f"ssh[{target['name']}] stderr: {msg}")

        def _wait_exit() -> None:
            proc.wait()
            ssh_exit_event.set()
            wake_event.set()

        threading.Thread(target=_drain_stderr, daemon=True).start()
        threading.Thread(target=_wait_exit, daemon=True).start()
        return proc, last_lines

    def connect_best(self, reconnects: int) -> tuple[subprocess.Popen | None, str, int, str]:
        ordered = [t for t in self.targets if self.tcp_reachable(t["probeHost"], t["probePort"], 1.5)]
        if not ordered:
            ordered = list(self.targets)

        last_err = "no reachable target"
        for target in ordered:
            if stop_event.is_set():
                return None, "", 0, "stopping"
            proc, err_lines = self.spawn_ssh(target)
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not stop_event.is_set():
                if proc.poll() is not None:
                    last_err = err_lines[-1] if err_lines else f"ssh exit {proc.returncode}"
                    self.log(f"tunnel via {target['name']} exited during startup: {last_err}")
                    break
                if self.sock_path.exists():
                    ok, ms, detail = self.probe_health(timeout=3.0)
                    if ok:
                        self.log(f"tunnel ready via {target['name']} (pid={proc.pid}, health={ms}ms)")
                        self.write_status(
                            {
                                "ok": True,
                                "target": target["name"],
                                "ssh_pid": proc.pid,
                                "socket": str(self.sock_path),
                                "health_ms": ms,
                                "reconnects": reconnects,
                                "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                "last_event": f"connected via {target['name']}",
                            }
                        )
                        return proc, target["name"], ms, "ready"
                    last_err = detail
                time.sleep(0.25)
            self.stop_proc(proc)
            try:
                self.unlink_socket()
            except RuntimeError:
                pass

        self.write_status(
            {
                "ok": False,
                "target": None,
                "ssh_pid": None,
                "socket": str(self.sock_path),
                "health_ms": None,
                "reconnects": reconnects,
                "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "last_event": sanitize_log_text(f"connect failed: {last_err}", limit=256),
            }
        )
        return None, "", 0, last_err

    def run(self) -> int:
        os.umask(0o077)
        ensure_safe_state_dir(self.state_dir)

        def _on_sig(signum, _frame):
            self.log(f"received signal {signum}; shutting down")
            stop_event.set()
            wake_event.set()

        signal.signal(signal.SIGTERM, _on_sig)
        signal.signal(signal.SIGINT, _on_sig)

        route_proc = self.start_route_monitor()
        ssh_proc: subprocess.Popen | None = None
        target_name = ""
        reconnects = 0
        backoff = 1.0
        fail_streak = 0
        last_wall = time.time()
        last_mono = time.monotonic()
        last_fp = self.get_network_fingerprint()

        try:
            while not stop_event.is_set():
                if ssh_proc is None or ssh_proc.poll() is not None:
                    if ssh_proc is not None:
                        rc = ssh_proc.returncode
                        self.log(f"SSH process exited (rc={rc}); reconnecting")
                        self.stop_proc(ssh_proc)
                        ssh_proc = None
                    ssh_exit_event.clear()
                    ssh_proc, target_name, _ms, err = self.connect_best(reconnects)
                    if ssh_proc is None:
                        self.log(f"connect failed ({err}); retrying in {backoff:.1f}s")
                        net_event.clear()
                        wake_event.clear()
                        if wake_event.wait(timeout=backoff):
                            time.sleep(0.8)
                            net_event.clear()
                            wake_event.clear()
                            backoff = 1.0
                        else:
                            backoff = min(backoff * 1.5, 5.0)
                        continue
                    reconnects += 1
                    backoff = 1.0
                    fail_streak = 0
                    last_wall = time.time()
                    last_mono = time.monotonic()
                    last_fp = self.get_network_fingerprint()
                    ssh_exit_event.clear()
                    wake_event.clear()

                wake_event.wait(timeout=HEALTH_INTERVAL_S)
                wake_event.clear()
                if stop_event.is_set():
                    break

                if ssh_exit_event.is_set() or ssh_proc.poll() is not None:
                    ssh_exit_event.clear()
                    continue

                triggered_by_route = net_event.is_set()
                now_wall = time.time()
                now_mono = time.monotonic()
                slept_jump = (now_wall - last_wall) - (now_mono - last_mono) > 5.0
                last_wall, last_mono = now_wall, now_mono

                real_net_change = False
                if triggered_by_route:
                    time.sleep(0.8)
                    net_event.clear()
                    if ssh_exit_event.is_set() or ssh_proc.poll() is not None:
                        ssh_exit_event.clear()
                        continue
                    cur_fp = self.get_network_fingerprint()
                    if cur_fp != last_fp:
                        real_net_change = True
                        self.log(f"network fingerprint changed: {last_fp} -> {cur_fp}")
                        last_fp = cur_fp
                    elif not slept_jump:
                        continue

                if ssh_proc.poll() is not None:
                    continue

                urgent = real_net_change or slept_jump
                ok, ms, detail = self.probe_health(timeout=3.0 if urgent else 4.0)
                if ok:
                    fail_streak = 0
                    event_note = (
                        f"healthy after network/wake change ({target_name})"
                        if urgent
                        else f"periodic ok ({target_name})"
                    )
                    if urgent:
                        self.log(f"{event_note} ({ms}ms)")
                    self.write_status(
                        {
                            "ok": True,
                            "target": target_name,
                            "ssh_pid": ssh_proc.pid,
                            "socket": str(self.sock_path),
                            "health_ms": ms,
                            "reconnects": reconnects,
                            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "last_event": event_note,
                        }
                    )
                    continue

                fail_streak += 1
                reason = "network change" if real_net_change else ("sleep/wake" if slept_jump else "periodic health")
                self.log(f"health probe failed on {reason} ({detail}, streak={fail_streak})")
                if urgent or fail_streak >= 2:
                    self.log(f"recycling SSH tunnel via {target_name}")
                    self.stop_proc(ssh_proc)
                    ssh_proc = None
                    try:
                        self.unlink_socket()
                    except RuntimeError:
                        pass
        finally:
            self.stop_proc(ssh_proc)
            self.stop_proc(route_proc)
            try:
                self.unlink_socket()
            except RuntimeError:
                pass

        return 0


def main() -> int:
    cfg = load_config()
    return TunnelSupervisor(cfg).run()


if __name__ == "__main__":
    sys.exit(main())
