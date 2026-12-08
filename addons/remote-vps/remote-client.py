#!/usr/bin/env python3
"""VPN-resilient MCP stdio & CLI proxy to a forwarded Sonar Unix socket.

Optional add-on companion to remote-tunnel.py:
- Talks via the local forwarded Unix socket ($SONAR_SOCKET or ~/.config/sonar/client.json),
  never creating a local DB fallback.
- Never exits on transient VPN/network drops: retries automatically while the tunnel
  reconnects, optionally kickstarts a macOS LaunchAgent (`tunnelLabel`), and falls
  back to one-shot SSH (`tunnelTargets` / `sshHost`) if configured.
"""
from __future__ import annotations
import http.client
import json
import os
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

DEFAULT_SOCK = str(Path.home() / ".local" / "state" / "sonar" / "mcp.sock")
RETRY_DELAYS = (0.25, 0.5, 0.8, 1.2, 1.8, 2.5, 3.0)
MAX_RPC_RESPONSE_BYTES = 16 * 1024 * 1024
READ_ONLY_METHODS = {
    "initialize",
    "ping",
    "tools/list",
    "prompts/list",
    "resources/list",
}
READ_ONLY_TOOLS = {
    "memory_search_unified",
    "memory_search",
    "memory_retrieve",
    "memory_list",
    "memory_source",
    "memory_sources",
    "memory_stats",
    "memory_bridge_status",
    "memory_history",
}

SAFE_SSH_DEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,254}$")
SAFE_SSH_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_REMOTE_BIN_RE = re.compile(r"^/[A-Za-z0-9_./-]{1,255}$")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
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
ALLOWED_SSH_FLAGS = {"-i", "-p", "-J", "-l", "-4", "-6"}

_last_kickstart = 0.0


def sanitize_text(raw: str, max_len: int = 200) -> str:
    # Cut first: the cleaning below runs per character and the input can be megabytes.
    cleaned = ANSI_ESCAPE_RE.sub("", str(raw or "")[:max_len * 16])
    cleaned = CONTROL_CHAR_RE.sub(" ", cleaned)
    cleaned = "".join(" " if _unsafe_char(ch) else ch for ch in cleaned)
    return " ".join(cleaned.split())[:max_len]


def validate_socket_path(raw: str) -> str:
    val = str(raw or "").strip()
    if (
        not val
        or not val.startswith("/")
        or CONTROL_CHAR_RE.search(val)
        or ":" in val
        or ".." in Path(val).parts
    ):
        raise ValueError("Invalid socket path: must be an absolute Unix path without ':', '..', or control characters")
    return val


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


def resolve_socket_path(cfg: dict) -> str:
    env_sock = os.environ.get("SONAR_SOCKET")
    if env_sock:
        return validate_socket_path(os.path.expanduser(env_sock))
    cfg_sock = cfg.get("socket")
    if isinstance(cfg_sock, str) and cfg_sock.strip():
        return validate_socket_path(os.path.expanduser(cfg_sock.strip()))
    return validate_socket_path(DEFAULT_SOCK)


def validate_ssh_dest(raw: str) -> str:
    val = str(raw or "").strip()
    if not val or val.startswith("-") or not SAFE_SSH_DEST_RE.fullmatch(val):
        raise ValueError(f"Invalid sshDest: {val!r}")
    return val


def validate_remote_bin(raw: str) -> str:
    val = str(raw or "").strip()
    if not val or ".." in Path(val).parts or not SAFE_REMOTE_BIN_RE.fullmatch(val):
        raise ValueError(f"Invalid remoteBin: {val!r}")
    return val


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
            raise ValueError(f"Disallowed sshArgs entry: {flag!r}")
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
            if isinstance(raw_args[i + 1], bool):
                raise ValueError("Invalid SSH port")
            port = int(val)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid SSH port: {port}")
            val = str(port)
        elif flag == "-J":
            if not SAFE_SSH_DEST_RE.fullmatch(val):
                raise ValueError(f"Invalid value for -J: {val!r}")
        elif flag == "-l":
            if not SAFE_SSH_USER_RE.fullmatch(val):
                raise ValueError(f"Invalid value for -l: {val!r}")
        out.append(val)
        i += 2
    return out


class ConnectStageError(Exception):
    """Socket connection failed before sending the HTTP request."""


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, sock_path: str, connect_timeout: float = 4.0, read_timeout: float = 180.0):
        super().__init__("localhost", timeout=read_timeout)
        self._sock_path = sock_path
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self._connect_timeout)
        try:
            sock.connect(self._sock_path)
        except OSError as exc:
            sock.close()
            raise ConnectStageError(str(exc)) from exc
        sock.settimeout(self._read_timeout)
        self.sock = sock


def is_safe_to_retry_after_send(message: dict) -> bool:
    method = message.get("method")
    if not isinstance(method, str):
        return False
    if method in READ_ONLY_METHODS or method.startswith("notifications/"):
        return True
    if method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict):
            return False
        tool = params.get("name")
        return isinstance(tool, str) and tool in READ_ONLY_TOOLS
    return False


def maybe_kickstart_tunnel(cfg: dict) -> None:
    global _last_kickstart
    if sys.platform != "darwin":
        return
    label = str(cfg.get("tunnelLabel") or "").strip()
    if not label or not SAFE_LABEL_RE.fullmatch(label):
        return
    now = time.monotonic()
    if now - _last_kickstart < 30.0:
        return
    _last_kickstart = now
    uid = os.getuid()
    try:
        subprocess.run(
            ["/bin/launchctl", "kickstart", f"gui/{uid}/{label}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
    except Exception:
        pass


def send_via_socket(sock_path: str, message: dict) -> dict | None:
    conn = UnixHTTP(sock_path, connect_timeout=4.0, read_timeout=180.0)
    try:
        payload = json.dumps(message, ensure_ascii=False).encode("utf-8")
        conn.request("POST", "/rpc", payload, {"Content-Type": "application/json; charset=utf-8"})
        resp = conn.getresponse()
        raw = resp.read(MAX_RPC_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RPC_RESPONSE_BYTES:
            raise RuntimeError("Sonar service response exceeded maximum size limit")
        if resp.status == 204 or not raw:
            return None
        if resp.status != 200:
            snippet = sanitize_text(raw.decode("utf-8", "replace"), 200)
            raise RuntimeError(f"Sonar service returned HTTP {resp.status}: {snippet}")
        return json.loads(raw)
    finally:
        conn.close()


def send_via_oneshot_ssh(cfg: dict, message: dict, safe_post_send: bool = True) -> dict | None:
    """Emergency fallback if the local tunnel is unavailable and SSH targets are configured."""
    remote_bin = validate_remote_bin(
        str(os.environ.get("SONAR_REMOTE_BIN") or cfg.get("remoteBin") or "/usr/local/bin/sonar-mcp")
    )
    quoted_remote_bin = shlex.quote(remote_bin)
    base_ssh = [
        "/usr/bin/ssh", "-T",
        "-o", "BatchMode=yes",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "PermitLocalCommand=no",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
    ]
    candidates: list[list[str]] = []
    if isinstance(cfg.get("tunnelTargets"), list):
        for entry in cfg["tunnelTargets"]:
            if isinstance(entry, dict) and entry.get("sshDest"):
                dest = validate_ssh_dest(str(entry["sshDest"]))
                ssh_args = validate_ssh_args(entry.get("sshArgs"))
                candidates.append(
                    [
                        *base_ssh,
                        "-o", "ConnectTimeout=6",
                        *ssh_args,
                        "--",
                        dest,
                        quoted_remote_bin,
                    ]
                )
    if not candidates:
        ssh_host = os.environ.get("SONAR_SSH_HOST") or cfg.get("sshHost") or ""
        if ssh_host:
            dest = validate_ssh_dest(str(ssh_host))
            candidates.append(
                [
                    *base_ssh,
                    "-o", "ConnectTimeout=8",
                    "--",
                    dest,
                    quoted_remote_bin,
                ]
            )
    if not candidates:
        raise RuntimeError("no SSH fallback configured")

    # Never replay non-idempotent write calls across multiple SSH fallback targets.
    if not safe_post_send:
        candidates = candidates[:1]

    payload = json.dumps(message, ensure_ascii=False) + "\n"
    last_err = "SSH fallback failed"
    for cmd in candidates:
        try:
            res = subprocess.run(
                cmd,
                input=payload,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if res.returncode == 0:
                out = (res.stdout or "").strip()
                if not out:
                    return None
                return json.loads(out.splitlines()[0])
            err_text = (res.stderr or res.stdout or "").strip()
            last_err = sanitize_text(err_text.splitlines()[-1], 200) if err_text else f"ssh exit {res.returncode}"
        except Exception as exc:
            last_err = sanitize_text(f"{type(exc).__name__}: {exc}", 200)
    raise RuntimeError(last_err)


def parse_retry_delays() -> tuple[float, ...]:
    raw = os.environ.get("SONAR_RETRY_DELAYS")
    if not raw:
        return RETRY_DELAYS
    parsed: list[float] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        val = float(item)
        if not (0.0 <= val <= 10.0):
            raise ValueError("SONAR_RETRY_DELAYS values must be between 0 and 10 seconds")
        parsed.append(val)
    return tuple(parsed[:10]) if parsed else RETRY_DELAYS


def request(message: dict) -> dict | None:
    cfg = load_config()
    sock_path = resolve_socket_path(cfg)
    last_exc: Exception | None = None
    safe_post_send = is_safe_to_retry_after_send(message)
    retry_delays = parse_retry_delays()

    for attempt, delay in enumerate((0.0, *retry_delays)):
        if delay > 0:
            time.sleep(delay)
        try:
            return send_via_socket(sock_path, message)
        except ConnectStageError as exc:
            last_exc = exc
            if attempt == 2:
                maybe_kickstart_tunnel(cfg)
            continue
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            last_exc = exc
            if not safe_post_send:
                raise
            if attempt == 2:
                maybe_kickstart_tunnel(cfg)
            continue

    if os.environ.get("SONAR_DISABLE_SSH_FALLBACK") == "1":
        raise RuntimeError(f"tunnel unavailable ({last_exc})")

    try:
        return send_via_oneshot_ssh(cfg, message, safe_post_send=safe_post_send)
    except Exception as ssh_exc:
        raise RuntimeError(f"tunnel ({last_exc}); ssh fallback ({ssh_exc})") from ssh_exc


def main() -> int:
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)

    if len(sys.argv) > 1:
        args = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
        try:
            r = request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": sys.argv[1], "arguments": args},
                }
            )
            print(json.dumps(r, ensure_ascii=False))
            return 1 if (not isinstance(r, dict) or r.get("result", {}).get("isError") or r.get("error")) else 0
        except Exception as exc:
            print(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {"code": -32000, "message": f"Sonar memory unavailable: {sanitize_text(str(exc), 400)}"},
                    },
                    ensure_ascii=False,
                )
            )
            return 1

    for line in sys.stdin:
        if not line.strip():
            continue
        message = None
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                continue
            r = request(message)
            if r is not None:
                sys.stdout.write(json.dumps(r, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except BrokenPipeError:
            return 0
        except Exception as exc:
            if isinstance(message, dict) and "id" in message:
                err_reply = {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "error": {"code": -32000, "message": f"Sonar memory unavailable: {sanitize_text(str(exc), 400)}"},
                }
                try:
                    sys.stdout.write(json.dumps(err_reply, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
                except BrokenPipeError:
                    return 0
            else:
                print(f"Sonar memory unavailable: {sanitize_text(str(exc), 240)}", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
