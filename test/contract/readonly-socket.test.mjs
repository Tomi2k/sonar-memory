// Contract of the optional read-only socket. The tool names below are written by hand: they are the oracle.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { SonarServer } from '../../server/mcp-server.mjs';

const READ = ['memory_bridge_status', 'memory_history', 'memory_import_claude', 'memory_list', 'memory_retrieve',
  'memory_search', 'memory_search_unified', 'memory_source', 'memory_sources', 'memory_stats'];
const WRITE = ['memory_delete', 'memory_flag_conflict', 'memory_purge', 'memory_resolve', 'memory_store', 'memory_supersede'];
const refusal = (name) => JSON.stringify({ error: `Not available on the read-only socket: ${name}` });
const rpc = (method, more = {}) => ({ jsonrpc: '2.0', id: 1, method, ...more });
const call = (name, args = {}) => rpc('tools/call', { params: { name, arguments: args } });
const search = call('memory_search', { query: 'x' });
const http11 = (body) => `POST /rpc HTTP/1.1\r\nHost: x\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`;
const HALF = 'POST /rpc HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n{';

/** 1 request on its own connection: status and JSON, or status 0 when the server closes the connection. */
function ask(socketPath, body, { method = 'POST', url = '/rpc' } = {}) {
  return new Promise((resolve) => {
    const req = http.request({ socketPath, path: url, method, agent: false }, async (res) => {
      const text = Buffer.concat(await res.toArray()).toString('utf8');
      const json = text ? JSON.parse(text) : null;
      resolve({ status: res.statusCode, json, text: json?.result?.content?.[0]?.text, isError: json?.result?.isError });
    });
    req.on('error', (err) => resolve({ status: 0, code: err.code }));
    req.end(typeof body === 'string' ? body : JSON.stringify(body));
  });
}

/** A raw connection. `ended` becomes true when it is closed. */
function raw(socketPath, text = '') {
  const sock = net.connect(socketPath, () => { if (text) sock.write(text); });
  return sock.on('error', () => {}).on('close', () => { sock.ended = true; });
}

async function until(check, what, ms = 5000) {
  for (const end = performance.now() + ms; !(await check()); await sleep(5)) assert.ok(performance.now() < end, `timeout: ${what}`);
}

/** A real server with real sockets and a real database. Only the worker is a stub, because CI has no models. */
async function start(t, change = () => {}, listen = true) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sonar-ro-'));
  for (const name of ['main', 'ro']) fs.mkdirSync(path.join(dir, name), { mode: 0o700 });
  const cfg = {
    database: path.join(dir, 'data', 'memory.db'), index: path.join(dir, 'index'), screenOptions: { requireGitleaks: false },
    socket: path.join(dir, 'main', 'mcp.sock'), readOnlySocket: path.join(dir, 'ro', 'mcp.sock')
  };
  await change(cfg, dir);
  const srv = new SonarServer(cfg);
  const state = { searching: 0, most: 0, hold: null, big: '', log: [] };
  t.mock.method(console, 'error', (line) => { if (/^Sonar (?!.* ready at )/.test(line)) state.log.push(line); });
  srv.startWorker = async () => {};
  srv.callWorker = async (action) => {
    if (action !== 'search') return { embedding: null, model: null, conflicts: [], big: state.big };
    state.most = Math.max(state.most, ++state.searching);
    await state.hold?.promise;
    state.searching -= 1;
    return { count: 0, results: [] };
  };
  t.after(() => srv.close().catch(() => {}).then(() => fs.rmSync(dir, { recursive: true, force: true })));
  const writes = async () => (await ask(cfg.socket, call('memory_store', { key: 'k', value: crypto.randomUUID() }))).isError === false;
  if (listen) await srv.listen();
  return { srv, cfg, dir, state, writes };
}

function digest({ canonical: { db } }) {
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all().map((r) => r.name);
  assert.ok(tables.includes('memory_entries') && tables.includes('memory_relations'));
  return crypto.createHash('sha256').update(JSON.stringify(tables.map((n) => db.prepare(`SELECT * FROM "${n}"`).all()))).digest('hex');
}

/** Entries and an open conflict, so that every tool gets arguments that take effect. */
function seed({ canonical }) {
  const at = (key) => ({ namespace: 'patterns', key });
  const [a, b, c] = ['a', 'b', 'c'].map((key) => canonical.store({ ...at(key), value: `Gateway ${key}` }).ref);
  canonical.flagConflict({ ref_a: a, ref_b: b, reason: 'seed' });
  const { id } = canonical.db.prepare("SELECT id FROM memory_relations WHERE state = 'open'").get();
  return {
    memory_search_unified: { query: 'x' }, memory_search: { query: 'x' }, memory_sources: {}, memory_stats: {}, memory_list: {},
    memory_bridge_status: {}, memory_import_claude: {}, memory_source: { id: a }, memory_history: { ref: a }, memory_retrieve: at('a'),
    memory_store: { ...at('new'), value: 'x' }, memory_delete: at('c'), memory_purge: { ...at('c'), confirm: true },
    memory_supersede: { old_ref: c, new_ref: a }, memory_flag_conflict: { ref_a: a, ref_b: c }, memory_resolve: { relation_id: id, winner_ref: a }
  };
}

/** Leaves a socket file that nobody answers, as after a crash. */
function crash(file) {
  spawnSync(process.execPath, ['-e', 'require("net").createServer().listen(process.argv[1], () => process.kill(process.pid, "SIGKILL"))', file]);
  assert.ok(fs.lstatSync(file).isSocket());
}

test('The second socket lists and serves the 10 reading tools and never changes a row', async (t) => {
  const { srv, cfg } = await start(t);
  const args = seed(srv);
  const before = digest(srv);
  const list = async (sock) => (await ask(sock, rpc('tools/list'))).json.result.tools.map((x) => x.name).sort();
  assert.deepEqual(await list(cfg.readOnlySocket), READ);
  assert.deepEqual(await list(cfg.socket), [...READ, ...WRITE].sort());
  for (const name of [...READ, ...WRITE]) {
    const { isError, text } = await ask(cfg.readOnlySocket, call(name, args[name]));
    assert.equal(digest(srv), before, `${name} changed the store`);
    assert.equal(isError, WRITE.includes(name), name);
    if (isError) assert.equal(text, refusal(name));
  }
});

test('The first socket still writes with all 6 writing tools', async (t) => {
  for (const name of WRITE) {
    const { srv, cfg } = await start(t);
    const [args, before] = [seed(srv), digest(srv)];
    const { isError, text } = await ask(cfg.socket, call(name, args[name]));
    assert.equal(isError, false, text);
    assert.notEqual(digest(srv), before, name);
  }
});

test('The refusal comes before the arguments are checked and returns no foreign text', async (t) => {
  const { srv, cfg } = await start(t);
  const [args, before] = [seed(srv).memory_store, digest(srv)];
  const probe = call('memory_delete', { key: '' });
  assert.equal((await ask(cfg.readOnlySocket, probe)).text, refusal('memory_delete'));
  assert.match((await ask(cfg.socket, probe)).text, /Invalid arguments for memory_delete/);
  const names = ['MEMORY_STORE', 'memory_store ', ' memory_store', 'memory_store\u0000', '<b>', ['memory_store'], ['memory_list'],
    { a: 1 }, null, 7, true, 'constructor', '__proto__', undefined];
  const odd = [...names.map((name) => call(name, args)), ...[{}, { params: null }, { params: 'memory_store' }].map((more) => rpc('tools/call', more))];
  for (const body of odd) assert.equal((await ask(cfg.readOnlySocket, body)).text, refusal('unknown tool'), JSON.stringify(body));
  const twice = JSON.stringify(call('memory_list', args)).replace('"arguments"', '"name":"memory_store","arguments"');
  assert.equal((await ask(cfg.readOnlySocket, twice)).text, refusal('memory_store'));
  assert.equal(digest(srv), before);
  assert.deepEqual((await ask(cfg.readOnlySocket, rpc('ping'))).json.result, {});
});

test('A batch or a message without an id runs nothing, and only 4 methods are open, also later', async (t) => {
  const { srv, cfg } = await start(t);
  const known = srv._runMethod;
  srv._runMethod = async function added(message, readOnly) {
    return message.method === 'memory/wipe' ? { jsonrpc: '2.0', id: message.id, result: 'wiped' } : known.call(this, message, readOnly);
  };
  const [store, before] = [call('memory_store', seed(srv).memory_store), digest(srv)];
  for (const body of [[store], [rpc('x/y')], { ...store, id: undefined }, { method: 'notifications/initialized' }, { method: 'x/y' }]) {
    assert.equal((await ask(cfg.readOnlySocket, body)).status, 204, JSON.stringify(body));
  }
  assert.equal(digest(srv), before);
  assert.equal((await ask(cfg.socket, rpc('memory/wipe'))).json.result, 'wiped');
  for (const method of ['memory/wipe', 'resources/list', ['tools/list'], null, 'constructor']) {
    assert.equal((await ask(cfg.readOnlySocket, rpc(method))).json.error?.code, -32601, String(method));
  }
  assert.equal((await ask(cfg.readOnlySocket, rpc('initialize'))).json.result.serverInfo.name, 'sonar');
});

test('The limit belongs to the socket, also when requests overlap', async (t) => {
  const { srv, cfg, state, writes } = await start(t);
  const late = raw(cfg.readOnlySocket, http11(JSON.stringify(call('memory_store', { key: 'k2', value: 'v' }))).slice(0, -1));
  await until(() => srv.readOnlyRequests === 1, 'the last byte is missing');
  assert.equal(await writes(), true);
  late.write('}');
  assert.match(await new Promise((r) => { late.once('data', (x) => r(`${x}`)); }), /Not available on the read-only socket: memory_store/);
  await until(() => late.ended, 'the connection ends after 1 answer', 2000);
  for (const slow of [cfg.readOnlySocket, cfg.socket]) {
    state.hold = Promise.withResolvers();
    const waiting = ask(slow, search);
    await until(() => state.searching === 1, 'the search waits');
    assert.equal(await writes(), true);
    assert.equal((await ask(cfg.readOnlySocket, call('memory_store', { key: 'k2', value: 'v' }))).text, refusal('memory_store'));
    state.hold.resolve();
    assert.equal((await waiting).isError, false);
  }
});

test('Only POST /rpc and GET /health answer on the second socket', async (t) => {
  process.env.SONAR_FILTERED_RECALL = '1';
  t.after(() => { delete process.env.SONAR_FILTERED_RECALL; });
  const { cfg, state } = await start(t);
  assert.equal((await ask(cfg.socket, '"x"', { url: '/recall' })).status, 200);
  for (const [method, url, want] of [['GET', '/health', 200], ['POST', '/recall', 404], ['GET', '/recall', 404], ['GET', '/rpc', 404],
    ['PUT', '/rpc', 404], ['POST', '/health', 404], ['POST', '/', 404]]) {
    assert.equal((await ask(cfg.readOnlySocket, method === 'GET' ? '' : '"x"', { method, url })).status, want, `${method} ${url}`);
  }
  assert.equal((await ask(cfg.readOnlySocket, rpc('ping'))).status, 200);
  state.big = 1n; // JSON.stringify() throws after the status line: only this connection ends
  assert.equal((await ask(cfg.readOnlySocket, '', { method: 'GET', url: '/health' })).status, 0);
});

test('Without the key there is 1 socket, and its mode key is ignored', async (t) => {
  const { srv, dir, state, writes } = await start(t, (cfg) => { delete cfg.readOnlySocket; cfg.readOnlySocketMode = 'rw'; });
  assert.equal(await writes(), true);
  assert.deepEqual([fs.readdirSync(path.join(dir, 'main')), fs.readdirSync(path.join(dir, 'ro')), state.log], [['mcp.sock'], [], []]);
});

test('A wrong value stops the start before any socket opens', async (t) => {
  const cases = {
    'the same file': (d) => path.join(d, 'main', 'mcp.sock'),
    'the same file over ..': (d) => `${d}/ro/../main/mcp.sock`,
    'the same file over a folder link, before the folder exists': (d) => {
      fs.rmdirSync(path.join(d, 'main'));
      fs.symlinkSync(d, path.join(d, 'link'));
      return path.join(d, 'link', 'main', 'mcp.sock');
    },
    'the same file over a bind mount': (d, t, cfg, real = fs.statSync) => {
      t.mock.method(fs, 'statSync', (p) => real(p === path.join(d, 'ro') ? path.join(d, 'main') : p));
      return path.join(d, 'ro', 'mcp.sock');
    },
    'the default file of the first socket': (d, t, cfg) => {
      t.mock.method(os, 'homedir', () => d);
      delete cfg.socket;
      return '~/.local/share/sonar/sonar.sock';
    },
    'a relative path': () => 'ro.sock', 'an empty path': () => '', 'a number as path': () => 8080, 'null as path': () => null
  };
  for (const mode of ['0660', 660, 'rw', null, -1, 512, 432.5]) {
    cases[`mode ${JSON.stringify(mode)}`] = (d, t, cfg) => { cfg.readOnlySocketMode = mode; return cfg.readOnlySocket; };
  }
  for (const [name, value] of Object.entries(cases)) {
    await t.test(name, async (t) => {
      const { srv, dir } = await start(t, (cfg, d) => { cfg.readOnlySocket = value(d, t, cfg); }, false);
      const want = /^mode/.test(name) ? /^Error: Invalid readOnlySocketMode / : /file/.test(name) ? /must not be the file of the first socket/ : /^Error: Invalid readOnlySocket /;
      await assert.rejects(srv.listen(), want);
      const files = ['main', 'ro', 'index', '.local/share/sonar'].map((f) => path.join(dir, f)).filter(fs.existsSync).flatMap((f) => fs.readdirSync(f));
      assert.deepEqual(files, [], 'no socket and no lock');
    });
  }
});

test('A second socket that cannot open costs 1 log line, never the first socket or a foreign file', async (t) => {
  const file = (d) => path.join(d, 'ro', 'mcp.sock');
  const cases = {
    'a folder that everybody can write, with an old socket': (d) => { crash(file(d)); fs.chmodSync(path.join(d, 'ro'), 0o777); },
    'a missing folder': (d) => fs.rmdirSync(path.join(d, 'ro')),
    'a file at the path': (d) => fs.writeFileSync(file(d), 'keep'),
    'a link at the path': (d) => fs.symlinkSync(path.join(d, 'main', 'mcp.sock'), file(d)),
    'a dangling link at the path': (d) => fs.symlinkSync(path.join(d, 'nowhere'), file(d)),
    'a socket that still answers': (d, t) => new Promise((resolve) => {
      const other = net.createServer((c) => { c.on('error', () => {}).end('other'); }).listen(file(d), resolve);
      t.after(() => other.close());
    }),
    'a mode that cannot be set': (d, t, cfg, real = fs.chmodSync) => {
      t.mock.method(fs, 'chmodSync', (p, mode) => { if (p === file(d)) throw new Error('chmod'); real(p, mode); });
    },
    'the file of the first socket, if the check of the config missed it': (d, t, cfg) => {
      t.mock.method(SonarServer.prototype, '_checkReadOnlyConfig', () => {});
      cfg.readOnlySocket = cfg.socket;
    }
  };
  for (const [name, prepare] of Object.entries(cases)) {
    await t.test(name, async (t) => {
      const look = (d) => JSON.stringify([fs.existsSync(path.join(d, 'ro')), fs.lstatSync(file(d), { throwIfNoEntry: false })?.ino]);
      let before;
      const { srv, dir, state, writes } = await start(t, async (cfg, d) => { await prepare(d, t, cfg); before = look(d); });
      assert.equal(await writes(), true);
      assert.equal(state.log.length, 1, JSON.stringify(state.log));
      if (name.startsWith('a socket')) assert.equal(await new Promise((r) => { net.connect(file(dir)).once('data', (x) => r(`${x}`)); }), 'other');
      await srv.close();
      assert.equal(look(dir), before, 'the path is as before, also after a stop');
    });
  }
});

test('An old socket that nobody answers is replaced', async (t) => {
  const { cfg, state } = await start(t, ({ readOnlySocket }) => crash(readOnlySocket));
  assert.equal((await ask(cfg.readOnlySocket, rpc('ping'))).status, 200);
  assert.deepEqual(state.log, []);
});

test('Later errors close only the second socket and cost 1 log line', async (t) => {
  const { srv, cfg, state, writes } = await start(t);
  const reader = raw(cfg.readOnlySocket, HALF).resume();
  await until(() => reader.bytesWritten > 0, 'connected');
  const server = srv.readOnlyServer;
  for (let i = 0; i < 5; i++) server.emit('error', new Error(`accept ${i}`));
  await until(() => reader.ended && !fs.existsSync(cfg.readOnlySocket), 'the second socket is closed');
  assert.equal(await writes(), true);
  assert.equal(state.log.length, 1, JSON.stringify(state.log));
});

test('Each socket has its own mode, closed by default and until it is set', async (t) => {
  const mode = (file) => fs.statSync(file).mode & 0o7777;
  const real = fs.chmodSync;
  t.mock.method(fs, 'chmodSync', (file, want) => { if (/sock$/.test(file)) assert.equal(mode(file) & 0o077, 0); real(file, want); });
  for (const [modes, want] of [[{}, [0o600, 0o600]], [{ socketMode: 432 }, [0o660, 0o600]], [{ readOnlySocketMode: 432 }, [0o600, 0o660]]]) {
    const { srv, cfg } = await start(t, (c) => Object.assign(c, modes));
    assert.deepEqual([mode(cfg.socket), mode(cfg.readOnlySocket)], want);
  }
});

test('A stop does not wait for readers and removes both sockets', async (t) => {
  const { srv, cfg, state } = await start(t);
  state.hold = Promise.withResolvers();
  const readers = [HALF, http11(JSON.stringify(search))].map((text) => raw(cfg.readOnlySocket, text));
  await until(() => state.searching === 1 && readers[0].bytesWritten > 0, 'both readers wait');
  const done = await Promise.race([srv.close().then(() => 'stopped'), sleep(2000, 'waited')]);
  for (const reader of readers) reader.destroy();
  assert.equal(done, 'stopped');
  assert.deepEqual([fs.existsSync(cfg.socket), fs.existsSync(cfg.readOnlySocket)], [false, false]);
});

test('Limits: 32 connections, 64 KiB per body, 8 requests at a time', async (t) => {
  const { srv, cfg, state, writes } = await start(t);
  const open = Array.from({ length: 40 }, () => raw(cfg.readOnlySocket).resume());
  await until(() => open.filter((s) => s.ended).length === 8, '8 of 40 connections are closed');
  await sleep(50);
  assert.equal(open.filter((s) => s.ended).length, 8);
  assert.equal(await writes(), true);
  for (const s of open) s.destroy();
  await until(async () => (await ask(cfg.readOnlySocket, rpc('ping'))).status === 200, 'free again');
  const sized = async (sock, kib) => (await ask(sock, call('memory_list', { pad: 'x'.repeat(kib * 1024) }))).status;
  assert.equal(await sized(cfg.readOnlySocket, 60), 200);
  assert.ok([400, 0].includes(await sized(cfg.readOnlySocket, 70)));
  assert.equal(await sized(cfg.socket, 70), 200);
  state.hold = Promise.withResolvers();
  const done = [];
  const twelve = Array.from({ length: 12 }, async () => done.push((await ask(cfg.readOnlySocket, search)).status));
  await until(() => state.searching === 8 && done.length === 4, '8 searches run and 4 are refused');
  state.hold.resolve();
  await Promise.all(twelve);
  assert.deepEqual(done, [...Array(4).fill(503), ...Array(8).fill(200)]);
});

test('A half request ends after 10 seconds', async (t) => {
  const { srv, cfg } = await start(t);
  const began = performance.now();
  const half = ['', 'POST /rpc HTTP/1.1\r\n', HALF].map((text) => raw(cfg.readOnlySocket, text).resume());
  await until(() => half.some((s) => s.ended), 'the first one ends', 14_000);
  assert.ok(performance.now() - began > 9500, 'too early');
  await until(() => half.every((s) => s.ended), 'all end', 2000);
});

test('Readers that hang up keep their place until the work is done, then all places are free', async (t) => {
  const { srv, cfg, state } = await start(t);
  for (const pipelined of [1, 3]) {
    state.hold = Promise.withResolvers();
    for (let i = 0; i < 100; i++) {
      const taken = state.searching;
      const reader = raw(cfg.readOnlySocket, http11(JSON.stringify(search)).repeat(pipelined)).resume();
      await until(() => (taken < 8 ? state.searching === Math.min(8, taken + pipelined) : reader.ended), 'the request runs or is refused');
      reader.destroy();
    }
    assert.equal((await ask(cfg.readOnlySocket, search)).status, 503);
    state.hold.resolve();
    await until(() => srv.readOnlyRequests === 0, 'all places are free');
    assert.equal((await ask(cfg.readOnlySocket, search)).status, 200);
  }
  assert.equal(state.most, 8);
});

test('Answers that nobody reads end after 60 seconds, also when a few bytes move', async (t) => {
  const { srv, cfg, state, writes } = await start(t);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  state.big = 'x'.repeat(8_000_000);
  const body = http11(JSON.stringify(call('memory_sources')));
  const readers = Array.from({ length: 12 }, () => raw(cfg.readOnlySocket, body).pause());
  const status = async () => (await ask(cfg.readOnlySocket, rpc('ping'))).status;
  await until(() => srv.readOnlyRequests === 8, 'all places are taken');
  for (let second = 1; second < 60; second++) {
    t.mock.timers.tick(1000);
    for (const reader of readers) reader.read(1);
    await sleep(1);
  }
  assert.equal(await status(), 503, 'the places are still taken after 59 seconds');
  assert.equal(await writes(), true);
  t.mock.timers.tick(1000);
  await until(async () => (await status()) === 200, 'free after 60 seconds');
  for (const reader of readers) reader.destroy();
});
