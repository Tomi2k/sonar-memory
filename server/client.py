#!/usr/bin/env python3
"""Standard MCP stdio proxy to the single local Sonar Unix-socket authority; never creates a DB."""
import http.client
import json
import os
import re
import socket
import stat
import sys
import unicodedata

MAX_RPC_RESPONSE_BYTES = 16 * 1024 * 1024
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


def _sanitize_text(raw, max_len=240):
    # Cut first: the cleaning below runs per character and the input can be megabytes.
    cleaned = ANSI_ESCAPE_RE.sub("", str(raw or "")[:max_len * 16])
    cleaned = CONTROL_CHAR_RE.sub(" ", cleaned)
    cleaned = "".join(" " if _unsafe_char(ch) else ch for ch in cleaned)
    return " ".join(cleaned.split())[:max_len]


def _read_trusted_config(cfg_path):
    st = os.lstat(cfg_path)
    if not stat.S_ISREG(st.st_mode):
        return None
    if (st.st_mode & 0o022) != 0:
        return None
    if st.st_uid not in (0, os.getuid()):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(cfg_path, flags)
    try:
        fst = os.fstat(fd)
        if fst.st_ino != st.st_ino or fst.st_dev != st.st_dev or (fst.st_mode & 0o022) != 0 or fst.st_uid not in (0, os.getuid()):
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            data = json.load(f)
            return data if isinstance(data, dict) else None
    finally:
        if fd >= 0:
            os.close(fd)


def resolve_socket_path():
    if os.environ.get('SONAR_SOCKET'):
        return os.path.expanduser(os.environ['SONAR_SOCKET'])
    candidates = [
        os.environ.get('SONAR_CLIENT_CONFIG'),
        '~/.config/sonar/client.json',
        '~/.config/sonar/config.json',
        '/etc/sonar/config.json',
    ]
    for raw in candidates:
        if not raw:
            continue
        cfg_path = os.path.expanduser(raw)
        try:
            data = _read_trusted_config(cfg_path)
            cfg_sock = data.get('socket') if data else None
            if isinstance(cfg_sock, str) and cfg_sock.strip():
                return os.path.expanduser(cfg_sock.strip())
        except (OSError, ValueError):
            pass
    default_env = os.environ.get('SONAR_DEFAULT_SOCKET')
    if default_env:
        env_sock = os.path.expanduser(default_env)
        if os.path.exists(env_sock) or not os.path.exists('/run/sonar/mcp.sock'):
            return env_sock
        return '/run/sonar/mcp.sock'
    user_sock = os.path.expanduser('~/.local/share/sonar/sonar.sock')
    if os.path.exists(user_sock) or not os.path.exists('/run/sonar/mcp.sock'):
        return user_sock
    return '/run/sonar/mcp.sock'


class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(resolve_socket_path())


def request(message):
    c = UnixHTTP('localhost', timeout=180)
    try:
        payload = json.dumps(message, ensure_ascii=False).encode('utf-8')
        c.request('POST', '/rpc', payload, {'Content-Type': 'application/json; charset=utf-8'})
        r = c.getresponse()
        raw = r.read(MAX_RPC_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RPC_RESPONSE_BYTES:
            raise RuntimeError('Sonar service response exceeded maximum size limit')
        if r.status not in (200, 204):
            raise RuntimeError(f'Sonar service returned {r.status}')
        return json.loads(raw) if raw else None
    finally:
        c.close()


if __name__ == '__main__':
    if len(sys.argv) > 1:
        try:
            args = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
            r = request({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': sys.argv[1], 'arguments': args}})
        except Exception as e:
            print(f'Sonar memory service unavailable: {_sanitize_text(e)}', file=sys.stderr)
            sys.exit(1)
        print(json.dumps(r, ensure_ascii=False))
        sys.exit(1 if not isinstance(r, dict) or r.get('result', {}).get('isError') or r.get('error') else 0)

    for line in sys.stdin:
        if not line.strip():
            continue
        message = None
        try:
            message = json.loads(line)
            r = request(message)
            if r is not None:
                print(json.dumps(r, ensure_ascii=False), flush=True)
        except Exception as e:
            safe_err = _sanitize_text(e)
            if isinstance(message, dict) and 'id' in message:
                print(json.dumps({'jsonrpc': '2.0', 'id': message['id'], 'error': {'code': -32000, 'message': f'Sonar memory service unavailable: {safe_err}'}}), flush=True)
            else:
                print(f'Sonar memory service unavailable: {safe_err}', file=sys.stderr, flush=True)
