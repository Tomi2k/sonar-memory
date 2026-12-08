// Text that reaches a terminal, a hook line, a log or an agent must not carry characters that hide,
// reorder or break it: control and format characters, lone surrogates, private use, line separators.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { computeFreshness } from '../../core/build-status.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const UNSAFE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/u;
const ch = (code) => String.fromCharCode(code);

// One character of every unsafe kind, built from code points so that this file stays plain ASCII
const HOSTILE = {
  c1Csi: ch(0x9b) + '31m',          // 8-bit CSI: starts a terminal sequence without ESC
  zeroWidth: ch(0x200b),
  softHyphen: ch(0xad),
  byteOrderMark: ch(0xfeff),
  bidiOverride: ch(0x202e),
  bidiIsolate: ch(0x2066),
  lineSeparator: ch(0x2028),
  privateUse: ch(0xe000),
  variationSelector: ch(0xfe0f),
  hangulFiller: ch(0x3164),
  nonCharacter: ch(0xfffe) + ch(0xfdd0) + String.fromCodePoint(0x1fffe),
  reservedIgnorable: ch(0x2065),
  tagBlock: String.fromCodePoint(0xe0041) + String.fromCodePoint(0xe0100),
  // low before high: in this order the two never form a valid pair
  loneLow: ch(0xdc80),
  loneHigh: ch(0xd83d)
};
const ALL = Object.values(HOSTILE).join('');
const REPLACEMENT = ch(0xfffd);

function run(cmd, args, env = {}, stdin = null) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, ...env } });
    const timer = setTimeout(() => child.kill('SIGKILL'), 30000);
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.once('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr, out: stdout + stderr }); });
    child.stdin.on('error', () => {});
    child.stdin.end(stdin === null ? '' : stdin);
  });
}

function noUnsafeLine(text, label) {
  for (const l of text.split('\n')) assert.doesNotMatch(l, UNSAFE, label);
  assert.ok(!text.includes(REPLACEMENT), `${label}: no half pair or undecodable byte`);
}

test('sonar-check prints a stale summary and an engine name without unsafe characters', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sck-'));
  const sock = path.join(tmp, 's.sock');
  const cfgFile = path.join(tmp, 'client.json');
  fs.writeFileSync(cfgFile, JSON.stringify({ socket: sock }), { mode: 0o600 });
  let status = {};
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, status }));
  });
  await new Promise((r) => srv.listen(sock, r));
  const env = { SONAR_SOCKET: sock, SONAR_CLIENT_CONFIG: cfgFile, HOME: tmp, SONAR_SSH_HOST: '' };
  const check = path.join(ROOT, 'cli/sonar-check.mjs');
  try {
    status = {
      ready: true, engine: 'sonar-v1', sources: 1, vectors: 1, vectorRamMB: 1,
      freshness: { stale: true, reasons: [{ code: 'build-failing' }], summary: `Search index${ALL} is stale${HOSTILE.loneLow}: the index build${HOSTILE.c1Csi} has failed 3 times.` }
    };
    let res = await run(process.execPath, [check, '--hook', '--no-cache'], env);
    assert.equal(res.status, 0, res.out);
    const line = res.out.split('\n').find((l) => l.startsWith('[SONAR-STALE]'));
    assert.ok(line, res.out);
    assert.doesNotMatch(line, UNSAFE);
    assert.ok(!line.includes(REPLACEMENT), 'no lone surrogate reached the output');
    assert.match(line, /^\[SONAR-STALE\] Search index 31m is stale : the index build 31m has failed 3 times\. Recent sources/);

    // The length cut must not leave half of a character pair behind
    const pair = String.fromCodePoint(0x1f600);
    status.freshness.summary = 'a'.repeat(399) + pair + ' tail';
    res = await run(process.execPath, [check, '--hook', '--no-cache'], env);
    assert.equal(res.status, 0, res.out);
    assert.ok(!res.out.includes(REPLACEMENT), 'no half pair in the output');
    assert.match(res.out, /^\[SONAR-STALE\] a{399} Recent sources/m);

    // A good state names the engine: the name is cleaned as well
    status = { ready: true, engine: `sonar${ALL}-v1`, sources: 1, vectors: 1, vectorRamMB: 1, freshness: { stale: false, reasons: [], summary: null } };
    res = await run(process.execPath, [check, '--no-cache'], env);
    assert.equal(res.status, 0, res.out);
    noUnsafeLine(res.out, 'good state');
    assert.match(res.out, /\[SONAR-OK\] sonar 31m -v1 /);

    // --json keeps the value but prints unsafe characters as escape sequences: valid JSON, clean terminal
    res = await run(process.execPath, [check, '--json', '--no-cache'], env);
    assert.equal(res.status, 0, res.out);
    noUnsafeLine(res.stdout, '--json');
    assert.equal(JSON.parse(res.stdout).status.engine, status.engine, 'the parsed value is unchanged');

    // A value that is not text is not printed and does not end the hook with an error
    status = { ready: true, engine: { toString: 'x' }, sources: 1, vectors: 1, vectorRamMB: 1, freshness: { stale: true, reasons: [], summary: { toString: 'x' } } };
    res = await run(process.execPath, [check, '--hook', '--no-cache'], env);
    assert.equal(res.status, 0, res.out);
    assert.match(res.out, /^\[SONAR-STALE\] Search index is stale\. Recent sources/m);
    assert.doesNotMatch(res.out, /TypeError/);
    status = { ready: true, engine: { toString: 'x' }, sources: { toString: 1 }, vectors: [7], vectorRamMB: true, freshness: { stale: false } };
    res = await run(process.execPath, [check, '--no-cache'], env);
    assert.equal(res.status, 0, res.out);
    assert.doesNotMatch(res.out, /TypeError/);
    assert.match(res.out, /\[SONAR-OK\] sonar .*\(\? /, 'a count that is no number is shown as "?"');

    // An oversized /health body is not parsed
    status = { ready: true, engine: 'x'.repeat(200 * 1024) };
    res = await run(process.execPath, [check, '--hook', '--no-cache'], env);
    assert.match(res.out, /health response exceeds 64 KiB/);
  } finally {
    await new Promise((r) => srv.close(r));
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('The Python clients clean text by Unicode category and the result can always be encoded', () => {
  // Loads each file as a module (no main run) and calls its sanitizer with one character of every kind.
  const snippet = [
    'import importlib.util, json, sys, unicodedata',
    'spec = importlib.util.spec_from_file_location("target", sys.argv[1])',
    'mod = importlib.util.module_from_spec(spec)',
    'spec.loader.exec_module(mod)',
    'codes = [0x9b, 0x200b, 0xad, 0xfeff, 0x202e, 0x2066, 0x2028, 0xe000, 0xd83d, 0xdc80, 0xfe0f, 0x3164, 0xfffe, 0x034f, 0xe0041, 0xe0100, 0x2065, 0xfdd0, 0x1fffe, 0x10ffff]',
    'hostile = "".join(chr(c) for c in codes)',
    'raw = "ssh: connect" + hostile + " to host" + chr(0xdc80) + " failed" + chr(0x1b) + "[2K" + chr(7)',
    'out = getattr(mod, sys.argv[2])(raw)',
    'out.encode("utf-8")',
    'bad = sorted({unicodedata.category(c) for c in out} & {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}) + sorted(hex(ord(c)) for c in out if ord(c) in codes)',
    'long = getattr(mod, sys.argv[2])("x" * 5000)',
    'print(json.dumps({"out": out, "bad": bad, "long": len(long)}))'
  ].join('\n');
  const targets = [
    ['server/client.py', '_sanitize_text', 240],
    ['addons/remote-vps/remote-client.py', 'sanitize_text', 200],
    ['addons/remote-vps/remote-tunnel.py', 'sanitize_log_text', null],
    ['addons/remote-vps/sonar-watchdog.py', 'sanitize_text', 160]
  ];
  for (const [file, fn, maxLen] of targets) {
    const res = spawnSync('python3', ['-I', '-B', '-c', snippet, path.join(ROOT, file), fn], { encoding: 'utf8', timeout: 30000 });
    assert.equal(res.status, 0, `${file}: ${res.stderr}`);
    const got = JSON.parse(res.stdout);
    assert.deepEqual(got.bad, [], `${file}: unsafe categories left in the text`);
    assert.equal(got.out.replace(/\s+/g, ' '), 'ssh: connect to host failed', file);
    if (maxLen) assert.equal(got.long, maxLen, `${file}: length limit`);
    else assert.ok(got.long <= 5000, `${file}: length limit`);
  }
});

test('Text from the build status reaches the freshness summary without unsafe characters', () => {
  const now = Date.parse('2026-01-15T12:00:00Z');
  const pair = String.fromCodePoint(0x1f600);
  const buildStatus = {
    version: 1,
    lastStartAt: new Date(now - 30 * 60 * 1000).toISOString(),
    lastRunAt: new Date(now - 20 * 60 * 1000).toISOString(),
    lastStatus: `failed${ALL}`,
    consecutiveFailures: 4,
    firstFailureAt: `2026-01-15${ALL}T10:00:00Z`,
    // 79 characters plus a pair: the cut at 80 would split the pair
    lastError: { code: 'E'.repeat(79) + pair, message: `disk${ALL} ${ch(0x1b)}[31mfull` },
    prune: { status: 'error', pruned: 0, error: `locked${ALL}` },
    consecutivePruneFailures: 12
  };
  const f = computeFreshness({ buildStatus, builtAt: `2026-01-14${ALL}`, loadedGeneration: 'gen-a', now });
  assert.equal(f.stale, true);
  const texts = [f.summary, ...f.reasons.map((r) => r.text), ...f.warnings.map((w) => w.text),
    f.build.lastStatus, f.build.lastError.code, f.build.lastError.message, f.build.prune.error];
  for (const text of texts) {
    assert.equal(typeof text, 'string');
    assert.doesNotMatch(text, UNSAFE);
  }
  assert.equal(f.build.lastError.code, 'E'.repeat(79), 'the cut drops the half pair');
  // The 8-bit CSI from HOSTILE loses its introducer and leaves "31m"; the ESC [ sequence goes as a unit
  assert.match(f.build.lastError.message, /^disk 31m\s+full$/);
  // Fields that are no free text keep only their normal form
  assert.equal(f.build.firstFailureAt, null, 'not a timestamp: not shown');
  assert.equal(f.indexBuiltAt, null);
  assert.equal(f.build.lastStartAt, buildStatus.lastStartAt);
  const odd = computeFreshness({
    buildStatus: { ...buildStatus, lastBuildMs: `12${ALL}`, phaseMs: { embed: 5, [`x${ALL}`]: 1, chunk: `7${ALL}`, vectors: Infinity }, lastError: { code: { toString: 'x' }, message: ['x'] } },
    builtAt: '2026-01-14T09:00:00Z', loadedGeneration: 'gen-a', now
  });
  assert.equal(odd.build.lastBuildMs, null);
  assert.deepEqual(odd.build.phaseMs, { embed: 5 });
  assert.deepEqual(odd.build.lastError, { code: null, message: null });
  assert.equal(odd.indexBuiltAt, '2026-01-14T09:00:00.000Z');
  assert.doesNotMatch(JSON.stringify(odd), UNSAFE);
  // Counters of another type do not throw and count as 0
  const typed = computeFreshness({
    buildStatus: { ...buildStatus, consecutiveFailures: { toString: 1 }, consecutivePruneFailures: [12], lastBuildMs: { valueOf: 1 }, prune: { status: 'ok', pruned: { toString: 1 } } },
    builtAt: '2026-01-14T09:00:00Z', loadedGeneration: 'gen-a', now
  });
  assert.equal(typed.build.consecutiveFailures, 0);
  assert.equal(typed.build.consecutivePruneFailures, 0);
  assert.equal(typed.build.prune.pruned, 0);
  assert.match(f.summary, /has failed 4 times in a row/);
});

test('The clients clean the text of a broken service answer before it reaches the terminal or the agent', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'scl-'));
  const sock = path.join(tmp, 's.sock');
  // A service that answers with a status line that is no HTTP: the client quotes the line in its error
  const srv = net.createServer((conn) => {
    conn.on('error', () => {});
    conn.once('data', () => conn.end(`BROKEN${ALL} answer${HOSTILE.c1Csi}\r\n\r\n`));
  });
  await new Promise((r) => srv.listen(sock, r));
  const env = { SONAR_SOCKET: sock, SONAR_RETRY_DELAYS: '0.05', SONAR_DISABLE_SSH_FALLBACK: '1', SONAR_CLIENT_CONFIG: path.join(tmp, 'missing.json'), HOME: tmp };
  const rpc = JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/list' }) + '\n';
  try {
    for (const file of ['addons/remote-vps/remote-client.py', 'server/client.py']) {
      const client = path.join(ROOT, file);
      // MCP mode: the error goes back to the agent as a JSON-RPC answer
      let res = await run('python3', ['-I', '-B', client], env, rpc);
      assert.equal(res.status, 0, `${file}: ${res.out}`);
      const reply = JSON.parse(res.stdout.trim().split('\n')[0]);
      assert.equal(reply.id, 7, file);
      assert.match(reply.error.message, /Sonar memory (service )?unavailable/, file);
      assert.doesNotMatch(reply.error.message, UNSAFE, file);
      noUnsafeLine(res.out, `${file} mcp`);

      // CLI mode: one tool call, the error goes to the terminal
      res = await run('python3', ['-I', '-B', client, 'memory_stats'], env);
      assert.equal(res.status, 1, `${file}: ${res.out}`);
      assert.doesNotMatch(res.out, /Traceback/, file);
      assert.match(res.out, /Sonar memory (service )?unavailable/, file);
      noUnsafeLine(res.out, `${file} cli`);
    }
  } finally {
    await new Promise((r) => srv.close(r));
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
