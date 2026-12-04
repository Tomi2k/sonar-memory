// Alert drill for the freshness watchdog (addons/remote-vps/sonar-watchdog.py --freshness-only):
// stale in 2 runs -> exactly 1 alert; still stale -> no further alert; current again -> exactly
// 1 all-clear. /health answers HTTP 200 the whole time.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const WATCHDOG = path.join(ROOT, 'addons/remote-vps/sonar-watchdog.py');

function run(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn('python3', ['-I', '-B', WATCHDOG, ...args], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    child.once('close', (status) => resolve({ status, out }));
  });
}

function healthServer(sock, freshness) {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, status: { ready: true, freshness: typeof freshness === 'function' ? freshness() : freshness } }));
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}

// The watchdog runs a notify command only from a symlink-free path whose directories all have a trusted
// owner and are not group/world-writable. A shared temp directory (/tmp, mode 1777) does not qualify,
// so the notify script of these tests lives in the first candidate directory that does.
function trustedChain(dir) {
  const uid = process.getuid();
  let cur = dir;
  for (;;) {
    let st;
    try { st = fs.lstatSync(cur); } catch { return false; }
    if (!st.isDirectory() || (st.uid !== 0 && st.uid !== uid) || (st.mode & 0o022) !== 0) return false;
    const up = path.dirname(cur);
    if (up === cur) return true;
    cur = up;
  }
}

function trustedBase() {
  for (const cand of [os.tmpdir(), path.join(ROOT, 'test'), os.homedir()]) {
    try {
      const real = fs.realpathSync(cand);
      if (trustedChain(real)) return real;
    } catch { /* next candidate */ }
  }
  return null;
}

const TRUSTED_BASE = trustedBase();
const SKIP = TRUSTED_BASE ? false : 'no directory with a trusted owner chain available for the notify script';

// Short paths: Unix socket paths are limited to about 104 characters on macOS
function fixture({ failing = false, noisy = false } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'swd-'));
  const bin = fs.mkdtempSync(path.join(TRUSTED_BASE, '.sonar-wd-test-'));
  const outbox = path.join(tmp, 'outbox.txt');
  const notifier = path.join(bin, 'notify.sh');
  // "noisy" prints bytes that are not valid UTF-8; the watchdog must not try to decode them
  fs.writeFileSync(notifier, `#!/bin/sh\ncat "$2" >> "${outbox}"\nprintf '\\n---\\n' >> "${outbox}"\n${noisy ? "printf '\\377\\376 broken output'\n" : ''}${failing ? 'exit 1\n' : ''}`, { mode: 0o755 });
  const cfg = path.join(tmp, 'watchdog.json');
  fs.writeFileSync(cfg, JSON.stringify({ notify_cmd: [notifier, 'RECIPIENT', '{file}'] }), { mode: 0o600 });
  const sock = path.join(tmp, 's.sock');
  const state = path.join(tmp, 'state', 'state.json');
  const fallback = path.join(tmp, 'run', 'state.json');
  const messages = () => (fs.existsSync(outbox) ? fs.readFileSync(outbox, 'utf8').split('\n---\n').map((m) => m.trim()).filter(Boolean) : []);
  const args = ['--freshness-only', '--socket', sock, '--state', state, '--fallback-state', fallback, '--notify-config', cfg];
  return { tmp, bin, sock, state, fallback, cfg, notifier, messages, args };
}

async function close(srv, f) {
  await new Promise((r) => srv.close(r));
  fs.rmSync(f.tmp, { recursive: true, force: true });
  fs.rmSync(f.bin, { recursive: true, force: true });
}

const STALE = { stale: true, reasons: [{ code: 'build-failing' }], summary: 'Search index is stale (built 2026-01-01): The index build has failed 5 times in a row.' };
const FRESH = { stale: false, reasons: [], summary: null };

test('Freshness watchdog: 1 alert on the change, 1 all-clear, silence otherwise', { skip: SKIP }, async () => {
  const f = fixture();
  let freshness = FRESH;
  const srv = await healthServer(f.sock, () => freshness);
  try {
    for (let i = 0; i < 3; i++) assert.equal((await run(f.args)).status, 0);
    assert.equal(f.messages().length, 0, 'good state: no message');

    freshness = STALE;
    await run(f.args);
    assert.equal(f.messages().length, 0, '1 stale run is not confirmed yet');
    const second = await run(f.args);
    assert.match(second.out, /search index is stale/, 'the reason is written to the journal');
    for (let i = 0; i < 5; i++) await run(f.args);
    let msgs = f.messages();
    assert.equal(msgs.length, 1, 'exactly 1 alert');
    assert.match(msgs[0], /Sonar: search index is stale/);
    assert.match(msgs[0], /failed 5 times in a row/);
    assert.equal(JSON.parse(fs.readFileSync(f.state, 'utf8')).freshness, 'stale');
    assert.equal(fs.statSync(f.state).mode & 0o777, 0o600);

    freshness = FRESH;
    await run(f.args);
    assert.equal(f.messages().length, 1, '1 good run is not confirmed yet');
    for (let i = 0; i < 4; i++) await run(f.args);
    msgs = f.messages();
    assert.equal(msgs.length, 2, 'exactly 1 all-clear');
    assert.match(msgs[1], /current again/);

    // Unknown state (older server without the field, or freshness.error): no change, no message
    freshness = undefined;
    for (let i = 0; i < 3; i++) await run(f.args);
    freshness = { stale: false, reasons: [], error: 'boom' };
    for (let i = 0; i < 3; i++) await run(f.args);
    assert.equal(f.messages().length, 2);
  } finally {
    await close(srv, f);
  }
});

test('Freshness watchdog: a failing notify command causes no notification loop', { skip: SKIP }, async () => {
  const f = fixture({ failing: true });
  const srv = await healthServer(f.sock, STALE);
  try {
    // 10 runs with the default retry gap of 30 minutes: exactly 1 attempt
    for (let i = 0; i < 10; i++) await run(f.args);
    assert.equal(f.messages().length, 1, 'no second attempt before the retry gap has passed');
    assert.equal(JSON.parse(fs.readFileSync(f.state, 'utf8')).freshness, 'ok', 'no state change without a confirmed message');

    // Retry gap passed (0 s here): attempts 2 and 3; after 3 failed attempts the change counts as reported
    const fast = { SONAR_WATCHDOG_RETRY_SECONDS: '0' };
    await run(f.args, fast);
    await run(f.args, fast);
    assert.equal(f.messages().length, 3);
    assert.equal(JSON.parse(fs.readFileSync(f.state, 'utf8')).freshness, 'stale');
    for (let i = 0; i < 5; i++) await run(f.args, fast);
    assert.equal(f.messages().length, 3, 'no further messages after the change (reminder after 24 h)');
  } finally {
    await close(srv, f);
  }
});

test('Freshness watchdog: unwritable state file -> fallback location, the alert still arrives', { skip: SKIP }, async () => {
  const f = fixture();
  // "full" is a file: no state file can be created below it (like a full or read-only disk)
  fs.writeFileSync(path.join(f.tmp, 'full'), 'x');
  const state = path.join(f.tmp, 'full', 'state.json');
  const args = ['--freshness-only', '--socket', f.sock, '--state', state, '--fallback-state', f.fallback, '--notify-config', f.cfg];
  const srv = await healthServer(f.sock, STALE);
  try {
    // First place for the message file is unusable too; the second one works
    const dirs = { SONAR_WATCHDOG_MSG_DIRS: `${path.join(f.tmp, 'full', 'msg')}:${path.join(f.tmp, 'run')}` };
    for (let i = 0; i < 8; i++) {
      const res = await run(args, dirs);
      assert.equal(res.status, 0, res.out);
      assert.doesNotMatch(res.out, /Traceback/);
    }
    const msgs = f.messages();
    assert.equal(msgs.filter((m) => m.includes('search index is stale')).length, 1, 'exactly 1 alert despite the broken state file');
    assert.equal(msgs.filter((m) => m.includes('state file not writable')).length, 1, 'exactly 1 notice about the state file');
    assert.equal(JSON.parse(fs.readFileSync(f.fallback, 'utf8')).freshness, 'stale');

    // Primary writable again: the state moves back, the fallback disappears, no new message
    fs.rmSync(path.join(f.tmp, 'full'));
    await run(args);
    assert.equal(JSON.parse(fs.readFileSync(state, 'utf8')).freshness, 'stale');
    assert.equal(fs.existsSync(f.fallback), false);
    assert.equal(f.messages().length, 2);
  } finally {
    await close(srv, f);
  }
});

test('Freshness watchdog: without any writable state it notifies only inside the time window', { skip: SKIP }, async () => {
  const f = fixture();
  fs.writeFileSync(path.join(f.tmp, 'full'), 'x');
  const args = ['--freshness-only', '--socket', f.sock, '--state', path.join(f.tmp, 'full', 'a', 'state.json'),
    '--fallback-state', path.join(f.tmp, 'full', 'b', 'state.json'), '--notify-config', f.cfg];
  const srv = await healthServer(f.sock, STALE);
  try {
    for (let i = 0; i < 5; i++) {
      const res = await run(args, { SONAR_WATCHDOG_STATELESS_WINDOW: '0' });
      assert.equal(res.status, 0, res.out);
      assert.doesNotMatch(res.out, /Traceback/);
    }
    assert.equal(f.messages().length, 0, 'outside the window: no message');
    await run(args, { SONAR_WATCHDOG_STATELESS_SLOT: '100', SONAR_WATCHDOG_STATELESS_WINDOW: '100' });
    const msgs = f.messages();
    assert.equal(msgs.length, 1);
    assert.match(msgs[0], /state file not writable/);
    assert.match(msgs[0], /Search index is stale/);
  } finally {
    await close(srv, f);
  }
});

test('Freshness watchdog: warning without "stale" is sent once per 24 h and ends after 3 failed attempts', { skip: SKIP }, async () => {
  const f = fixture();
  let warnings = [];
  const srv = await healthServer(f.sock, () => ({ stale: false, reasons: [], warnings, summary: null }));
  try {
    for (let i = 0; i < 3; i++) await run(f.args);
    assert.equal(f.messages().length, 0);
    warnings = [{ code: 'prune-failing', text: 'Pruning the embedding cache has failed 10 times in a row (SQLITE_BUSY).' }];
    for (let i = 0; i < 6; i++) await run(f.args);
    assert.equal(f.messages().length, 1, 'exactly 1 warning');
    assert.match(f.messages()[0], /maintenance is failing/);
    assert.equal(JSON.parse(fs.readFileSync(f.state, 'utf8')).freshness, 'ok', 'a warning does not change the freshness state');
    // 24 h later (timestamp moved back): 1 reminder
    const st = JSON.parse(fs.readFileSync(f.state, 'utf8'));
    st.warnAlertAt -= 25 * 3600;
    fs.writeFileSync(f.state, JSON.stringify(st), { mode: 0o600 });
    for (let i = 0; i < 3; i++) await run(f.args);
    assert.equal(f.messages().length, 2);
  } finally {
    await close(srv, f);
  }

  const g = fixture({ failing: true });
  const srv2 = await healthServer(g.sock, { stale: false, reasons: [], warnings: [{ code: 'prune-failing', text: 'x' }], summary: null });
  try {
    for (let i = 0; i < 6; i++) await run(g.args);
    assert.equal(g.messages().length, 1, 'no second attempt before the retry gap has passed');
    for (let i = 0; i < 8; i++) await run(g.args, { SONAR_WATCHDOG_RETRY_SECONDS: '0' });
    assert.equal(g.messages().length, 3, 'after 3 attempts the notice counts as sent for 24 h');
  } finally {
    await close(srv2, g);
  }
});

test('Freshness watchdog: untrusted notify config or executable is rejected; broken state does not crash', { skip: SKIP }, async () => {
  const f = fixture();
  fs.mkdirSync(path.dirname(f.state), { recursive: true });
  fs.writeFileSync(f.state, JSON.stringify({ freshness: 'stale', lastAlertAt: 'not-a-number', staleRuns: 'x', lastAttemptAt: null }));
  const srv = await healthServer(f.sock, STALE);
  try {
    // Group/world-writable config: the command must not run
    fs.chmodSync(f.cfg, 0o666);
    let res = await run(f.args);
    assert.equal(res.status, 0, res.out);
    assert.doesNotMatch(res.out, /Traceback/);
    assert.match(res.out, /notify config rejected/);
    assert.equal(f.messages().length, 0);

    // World-writable executable
    fs.chmodSync(f.cfg, 0o600);
    fs.chmodSync(f.notifier, 0o777);
    fs.rmSync(f.state);
    for (let i = 0; i < 2; i++) res = await run(f.args, { SONAR_WATCHDOG_RETRY_SECONDS: '0' });
    assert.match(res.out, /notify_cmd executable rejected/);
    assert.equal(f.messages().length, 0);
    fs.chmodSync(f.notifier, 0o755);

    // Symlink to a valid script, and a script below a group/world-writable directory
    const link = path.join(f.bin, 'link.sh');
    fs.symlinkSync(f.notifier, link);
    const openDir = path.join(f.bin, 'open');
    fs.mkdirSync(openDir);
    fs.chmodSync(openDir, 0o777);
    fs.copyFileSync(f.notifier, path.join(openDir, 'notify.sh'));
    fs.chmodSync(path.join(openDir, 'notify.sh'), 0o755);
    for (const [exe, why] of [[link, /symlink/], [path.join(openDir, 'notify.sh'), /parent directory/]]) {
      fs.writeFileSync(f.cfg, JSON.stringify({ notify_cmd: [exe, 'RECIPIENT', '{file}'] }), { mode: 0o600 });
      fs.rmSync(f.state, { force: true });
      for (let i = 0; i < 2; i++) res = await run(f.args, { SONAR_WATCHDOG_RETRY_SECONDS: '0' });
      assert.match(res.out, why);
      assert.equal(f.messages().length, 0);
    }

    // Broken numbers and timestamps in the future in the state file neither crash nor mute the watchdog
    fs.writeFileSync(f.cfg, JSON.stringify({ notify_cmd: [f.notifier, 'RECIPIENT', '{file}'] }), { mode: 0o600 });
    fs.writeFileSync(f.state, '{"freshness":"ok","staleRuns":1e999,"okRuns":NaN,"lastAttemptAt":99999999999,"lastAlertAt":1e999}');
    for (let i = 0; i < 2; i++) res = await run(f.args);
    assert.equal(res.status, 0, res.out);
    assert.doesNotMatch(res.out, /Traceback/);
    assert.equal(f.messages().length, 1, 'the alert is sent despite the tampered state');

    // Relative command and command with a control character
    const before = f.messages().length;
    for (const bad of [['notify.sh', '{file}'], [f.notifier, 'a\nb', '{file}'], 'not-a-list', []]) {
      fs.writeFileSync(f.cfg, JSON.stringify({ notify_cmd: bad }), { mode: 0o600 });
      fs.rmSync(f.state, { force: true });
      for (let i = 0; i < 2; i++) res = await run(f.args, { SONAR_WATCHDOG_RETRY_SECONDS: '0' });
      assert.equal(res.status, 0, res.out);
      assert.doesNotMatch(res.out, /Traceback/);
      assert.equal(f.messages().length, before, `rejected: ${JSON.stringify(bad)}`);
    }

    // No config at all: the alert goes to the journal only
    fs.rmSync(f.cfg);
    fs.rmSync(f.state, { force: true });
    for (let i = 0; i < 2; i++) res = await run(f.args, { SONAR_WATCHDOG_RETRY_SECONDS: '0' });
    assert.match(res.out, /search index is stale/);
    assert.equal(f.messages().length, before);
  } finally {
    await close(srv, f);
  }
});

test('Freshness watchdog: undecodable command output does not crash it; a flapping state is capped per day', { skip: SKIP }, async () => {
  const f = fixture({ noisy: true });
  let freshness = STALE;
  const srv = await healthServer(f.sock, () => freshness);
  try {
    for (let i = 0; i < 4; i++) {
      const res = await run(f.args);
      assert.equal(res.status, 0, res.out);
      assert.doesNotMatch(res.out, /Traceback/);
    }
    assert.equal(f.messages().length, 1, 'delivered once, no retry loop after the undecodable output');
    assert.equal(JSON.parse(fs.readFileSync(f.state, 'utf8')).freshness, 'stale');

    // 20 state flips: at most 6 change messages reach the channel within 24 h
    for (let i = 0; i < 20; i++) {
      freshness = i % 2 === 0 ? FRESH : STALE;
      await run(f.args);
      await run(f.args);
    }
    assert.equal(f.messages().length, 6);
  } finally {
    await close(srv, f);
  }
});
