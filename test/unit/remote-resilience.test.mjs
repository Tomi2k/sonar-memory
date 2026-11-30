import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const REMOTE_CLIENT = path.join(ROOT, 'addons/remote-vps/remote-client.py');
const REMOTE_TUNNEL = path.join(ROOT, 'addons/remote-vps/remote-tunnel.py');
const WATCHDOG = path.join(ROOT, 'addons/remote-vps/sonar-watchdog.py');

function runAsync(cmd, args, env = process.env) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.once('close', (status) => resolve({ status, stdout, stderr }));
  });
}

function startMockSocketServer(sockPath, { ready = true } = {}) {
  if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);
  const srv = http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(ready ? 200 : 503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: ready, status: { ready } }));
      return;
    }
    if (req.method === 'POST' && req.url === '/rpc') {
      let body = '';
      for await (const c of req) body += c;
      const msg = JSON.parse(body);
      if (!('id' in msg)) {
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { ok: true, echoMethod: msg.method, echoParams: msg.params || null }
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(sockPath, () => resolve(srv));
  });
}

test('remote-client.py survives socket outage, preserves UTF-8, and recovers mid-session', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sonar remote space '));
  const sockPath = path.join(dir, 'mcp.sock');
  let srv = await startMockSocketServer(sockPath);

  const proc = spawn('python3', ['-I', '-B', REMOTE_CLIENT], {
    env: {
      ...process.env,
      SONAR_SOCKET: sockPath,
      SONAR_RETRY_DELAYS: '0.1,0.15,0.2,0.3,0.4',
      SONAR_DISABLE_SSH_FALLBACK: '1',
      SONAR_CLIENT_CONFIG: path.join(dir, 'missing.json')
    },
    stdio: ['pipe', 'pipe', 'pipe']
  });

  const pendingLines = [];
  let waitResolve = null;
  let buf = '';
  proc.stdout.setEncoding('utf8');
  proc.stdout.on('data', (chunk) => {
    buf += chunk;
    while (buf.includes('\n')) {
      const idx = buf.indexOf('\n');
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      if (waitResolve) {
        const fn = waitResolve;
        waitResolve = null;
        fn(line);
      } else {
        pendingLines.push(line);
      }
    }
  });
  const nextLine = () => new Promise((resolve, reject) => {
    if (pendingLines.length) return resolve(pendingLines.shift());
    const t = setTimeout(() => reject(new Error('timeout waiting for stdout line')), 5000);
    waitResolve = (line) => { clearTimeout(t); resolve(line); };
  });

  try {
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
    const r1 = JSON.parse(await nextLine());
    assert.equal(r1.id, 1);
    assert.equal(r1.result.ok, true);

    // UTF-8 regression check (German umlauts + typographic quotes must not fail with latin-1 encoding error)
    const utf8Text = '„Prüfung“ — Übertragung mit ß und €';
    proc.stdin.write(JSON.stringify({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'memory_search_unified', arguments: { query: utf8Text } }
    }) + '\n');
    const rUtf8 = JSON.parse(await nextLine());
    assert.equal(rUtf8.id, 10);
    assert.equal(rUtf8.result.echoParams.arguments.query, utf8Text);

    // Simulate tunnel teardown (unlink socket + close server), then restore after 250 ms
    await new Promise((resolve) => srv.close(() => resolve()));
    if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);

    setTimeout(async () => {
      srv = await startMockSocketServer(sockPath);
    }, 250);

    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'memory_stats', arguments: {} } }) + '\n');
    const r2 = JSON.parse(await nextLine());
    assert.equal(r2.id, 2);
    assert.equal(r2.result.ok, true);
    assert.equal(proc.exitCode, null, 'stdio proxy must stay alive across outage');

    // Outage beyond retry window returns JSON-RPC error without exiting process
    await new Promise((resolve) => srv.close(() => resolve()));
    if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }) + '\n');
    const r3 = JSON.parse(await nextLine());
    assert.equal(r3.id, 3);
    assert.ok(r3.error && r3.error.code === -32000);
    assert.equal(proc.exitCode, null, 'stdio proxy must stay alive even when offline');

    // Clean exit when stdin closes
    proc.stdin.end();
    const exitCode = await new Promise((resolve) => proc.once('exit', resolve));
    assert.equal(exitCode, 0);
  } finally {
    try { proc.kill(); } catch { /* ignore */ }
    try { await new Promise((resolve) => srv.close(() => resolve())); } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('sonar-watchdog.py --check-only reports healthy, unhealthy, missing, and rejects hostile flags', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sonar-watchdog-'));
  const sockPath = path.join(dir, 'mcp.sock');
  const regFile = path.join(dir, 'not-a-socket');
  fs.writeFileSync(regFile, 'hello');
  let srv = await startMockSocketServer(sockPath, { ready: true });
  try {
    const okRes = await runAsync('python3', ['-I', '-B', WATCHDOG, '--socket', sockPath, '--check-only']);
    assert.equal(okRes.status, 0, okRes.stderr || okRes.stdout);

    // Reject non-socket regular file
    const nonSock = await runAsync('python3', ['-I', '-B', WATCHDOG, '--socket', regFile, '--check-only']);
    assert.equal(nonSock.status, 1);

    // Reject hostile service names and orphan patterns
    for (const badSvc of ['--help', 'sonar;id', '../evil']) {
      const r = await runAsync('python3', ['-I', '-B', WATCHDOG, '--socket', sockPath, '--service', badSvc, '--check-only']);
      assert.equal(r.status, 2, `should reject service ${badSvc}`);
    }
    for (const badPat of ['', '/', 'python3 /a/../b', 'sonar-mcp']) {
      const r = await runAsync('python3', ['-I', '-B', WATCHDOG, '--socket', sockPath, '--orphan-pattern', badPat, '--check-only']);
      assert.equal(r.status, 2, `should reject orphan pattern ${badPat}`);
    }
    // Reject root as --orphan-user and group/world-writable SONAR_CONFIG
    const rootRes = await runAsync('python3', ['-I', '-B', WATCHDOG, '--socket', sockPath, '--orphan-user', 'root', '--check-only']);
    assert.equal(rootRes.status, 2, 'must refuse --orphan-user root');

    const badCfg = path.join(dir, 'world-cfg.json');
    fs.writeFileSync(badCfg, JSON.stringify({ socket: sockPath }));
    fs.chmodSync(badCfg, 0o666);
    const badCfgRes = await runAsync('python3', ['-I', '-B', WATCHDOG, '--check-only'], {
      ...process.env,
      SONAR_SOCKET: '',
      SONAR_CONFIG: badCfg
    });
    assert.equal(badCfgRes.status, 2, 'must refuse world-writable SONAR_CONFIG');

    const symCfg = path.join(dir, 'sym-cfg.json');
    fs.symlinkSync(badCfg, symCfg);
    const symCfgRes = await runAsync('python3', ['-I', '-B', WATCHDOG, '--check-only'], {
      ...process.env,
      SONAR_SOCKET: '',
      SONAR_CONFIG: symCfg
    });
    assert.equal(symCfgRes.status, 2, 'must refuse symlinked SONAR_CONFIG');

    const goodCfg = path.join(dir, 'good-cfg.json');
    fs.writeFileSync(goodCfg, JSON.stringify({ socket: sockPath }));
    fs.chmodSync(goodCfg, 0o640);
    const goodCfgRes = await runAsync('python3', ['-I', '-B', WATCHDOG, '--check-only'], {
      ...process.env,
      SONAR_SOCKET: '',
      SONAR_CONFIG: goodCfg
    });
    assert.equal(goodCfgRes.status, 0, goodCfgRes.stderr || goodCfgRes.stdout);

    await new Promise((resolve) => srv.close(() => resolve()));
    srv = await startMockSocketServer(sockPath, { ready: false });
    const badRes = await runAsync('python3', ['-I', '-B', WATCHDOG, '--socket', sockPath, '--check-only']);
    assert.equal(badRes.status, 1);

    await new Promise((resolve) => srv.close(() => resolve()));
    if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);
    const missingRes = await runAsync('python3', ['-I', '-B', WATCHDOG, '--socket', sockPath, '--check-only']);
    assert.equal(missingRes.status, 1);
  } finally {
    try { await new Promise((resolve) => srv.close(() => resolve())); } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('remote-tunnel.py and remote-client.py enforce hardened validation and safe file operations', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sonar-sec-'));
  try {
    const pyCheck = `
import importlib.util, os, pathlib, sys
def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

tun = load(sys.argv[1], "remote_tunnel")
cli = load(sys.argv[2], "remote_client")
wd = load(sys.argv[3], "sonar_watchdog")
tmp = pathlib.Path(sys.argv[4])

# SSH allowlist: -F and ProxyCommand rejected; -l rejects @ and :
for bad_args in [
    ["-F", "/tmp/evil"],
    ["-o", "ProxyCommand=id"],
    ["-L", "1234:localhost:22"],
    ["-p", "99999"],
    ["-p", "0"],
    ["-l", "user@host"],
    ["-i", "/tmp/../etc/passwd"],
    ["-i"],
]:
    for fn in (tun.validate_ssh_args, cli.validate_ssh_args):
        try:
            fn(bad_args)
            raise AssertionError(f"accepted bad sshArgs: {bad_args}")
        except ValueError:
            pass

# Socket path safety: numeric/relative/traversal socket paths rejected; non-socket unlink refused
for bad_sock in ["8080", "mcp.sock", "/tmp/a:b.sock", "/tmp/../etc/passwd", "-bad", "/tmp/a\\nb.sock"]:
    try:
        tun.validate_socket_path(bad_sock, "socket")
        raise AssertionError(f"tunnel accepted bad socket: {bad_sock}")
    except ValueError:
        pass
    try:
        cli.validate_socket_path(bad_sock)
        raise AssertionError(f"client accepted bad socket: {bad_sock}")
    except ValueError:
        pass

reg = tmp / "precious.txt"
reg.write_text("keep")
sup = tun.TunnelSupervisor({"socket": str(reg), "sshHost": "sonar-client@10.0.0.1"})
try:
    sup.unlink_socket()
    raise AssertionError("unlink_socket unlinked a regular file!")
except RuntimeError:
    assert reg.exists(), "regular file must remain intact"

# Config permission checks: group/world-writable or symlinked config rejected
bad_cfg = tmp / "client-world.json"
bad_cfg.write_text('{"sshHost": "sonar-client@10.0.0.1"}')
os.chmod(bad_cfg, 0o666)
for fn in (tun.load_config, cli.load_config):
    try:
        fn(str(bad_cfg))
        raise AssertionError("accepted world-writable client.json")
    except PermissionError:
        pass

sym_cfg = tmp / "client-sym.json"
os.symlink(bad_cfg, sym_cfg)
for fn in (tun.load_config, cli.load_config):
    try:
        fn(str(sym_cfg))
        raise AssertionError("accepted symlinked client.json")
    except PermissionError:
        pass

good_cfg = tmp / "client-good.json"
good_cfg.write_text('{"sshHost": "sonar-client@10.0.0.1"}')
os.chmod(good_cfg, 0o600)
assert tun.load_config(str(good_cfg))["sshHost"] == "sonar-client@10.0.0.1"
assert cli.load_config(str(good_cfg))["sshHost"] == "sonar-client@10.0.0.1"

# Malformed JSON-RPC handling: malformed JSON-RPC types handled without AttributeError
assert cli.is_safe_to_retry_after_send({"method": 123, "params": "bad"}) is False
assert cli.is_safe_to_retry_after_send({"method": "tools/call", "params": ["bad"]}) is False
assert cli.is_safe_to_retry_after_send({"method": "tools/call", "params": {"name": "memory_store"}}) is False
assert cli.is_safe_to_retry_after_send({"method": "tools/call", "params": {"name": "memory_stats"}}) is True

# Orphan matching & UID guards: orphan boundary matching, install.sh client.py target, UID-0 refusal, ANSI stripping
assert wd.matches_orphan_pattern("python3 /usr/local/bin/sonar-mcp", wd.DEFAULT_ORPHAN_PATTERNS) is True
assert wd.matches_orphan_pattern("python3 /opt/sonar/server/client.py", wd.DEFAULT_ORPHAN_PATTERNS) is True
assert wd.matches_orphan_pattern("python3 /usr/local/bin/sonar-mcp --flag", wd.DEFAULT_ORPHAN_PATTERNS) is True
assert wd.matches_orphan_pattern("python3 /usr/local/bin/sonar-mcp-other", wd.DEFAULT_ORPHAN_PATTERNS) is False
assert wd.is_allowed_orphan_uid(0) is False
assert wd.is_allowed_orphan_uid(0, 0) is False
assert wd.is_allowed_orphan_uid(1000) is True
assert wd.is_allowed_orphan_uid(1000, 1001) is False
assert wd.is_allowed_orphan_uid(1001, 1001) is True
assert "\\x1b" not in wd.sanitize_text("err \\x1b[31mred\\x1b[0m\\nline")
assert "\\x1b" not in cli.sanitize_text("err \\x1b[31mred\\x1b[0m\\nline")

# Port validation: port rejects boolean and explicit 0
for bad_port in (True, False, 0, 70000):
    try:
        tun.validate_port(bad_port)
        raise AssertionError(f"accepted bad port: {bad_port!r}")
    except ValueError:
        pass

print("ALL_HARDENING_CHECKS_OK")
`;
    const res = await runAsync('python3', ['-I', '-B', '-c', pyCheck, REMOTE_TUNNEL, REMOTE_CLIENT, WATCHDOG, dir]);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    assert.match(res.stdout, /ALL_HARDENING_CHECKS_OK/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
