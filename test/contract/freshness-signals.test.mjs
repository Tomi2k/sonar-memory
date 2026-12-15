// End-to-end tests for index freshness and evidence signals:
// - The cache prune runs after the index swap, needs no TEMP table, and a failing prune is not fatal.
// - Search reports words without any occurrence (unmatchedTerms) and weak evidence (lowConfidence).
// - A failing, stopped or missing index build makes search "stale" and sets a warning.
// - A key-like word in a multi-word query pins exactly one trusted source to rank 1.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import Database from 'better-sqlite3';
import { CanonicalStore } from '../../core/store/canonical.mjs';
import { buildIndexGeneration, pruneEmbedCache } from '../../ingest/builder.mjs';
import { SearchEngine } from '../../core/search/engine.mjs';
import { computeFreshness, recordBuildRun, recordBuildStart, readBuildStatus } from '../../core/build-status.mjs';
import { extractEvidenceTerms, extractKeyLikeTerms } from '../../core/normalize.mjs';

// Deterministic offline mock embedder (no model download)
class DeterministicTestEmbedder {
  constructor() { this.modelId = 'test/mock-384'; this.modelHash = 'mockhash-v1'; }
  async init() { return this; }
  info() {
    return { modelId: this.modelId, modelHash: this.modelHash, dimensions: 384, dtype: 'fp32', license: 'MIT', queryPrefix: 'query: ', passagePrefix: 'passage: ' };
  }
  _vec(text) {
    const v = new Float32Array(384);
    const words = String(text || '').toLowerCase().match(/[a-z0-9]{2,}/g) || [];
    for (const w of words) {
      let h = 2166136261;
      for (let i = 0; i < w.length; i++) h = Math.imul(h ^ w.charCodeAt(i), 16777619);
      v[Math.abs(h) % 384] += 1;
    }
    let norm = 0;
    for (let i = 0; i < 384; i++) norm += v[i] * v[i];
    norm = Math.sqrt(norm) || 1;
    for (let i = 0; i < 384; i++) v[i] /= norm;
    return v;
  }
  async embedQuery(t) { return this._vec(t); }
  async embedPassages(arr) { return arr.map((t) => this._vec(t)); }
}

function setup(parent=os.tmpdir()) {
  const tmp = fs.mkdtempSync(path.join(fs.realpathSync(parent), 'sonar-fresh-'));
  const dbPath = path.join(tmp, 'memory.db');
  const indexRoot = path.join(tmp, 'index');
  const mdRoot = path.join(tmp, 'sources/local');
  fs.mkdirSync(path.join(mdRoot, 'projects/garden'), { recursive: true });
  fs.mkdirSync(path.join(mdRoot, 'projects/kitchen'), { recursive: true });
  // Unrelated document: contains "invoice" and "delivery", but not the name that is searched for.
  fs.writeFileSync(
    path.join(mdRoot, 'projects/kitchen/oven-order.md'),
    '# Oven order\n\nThe invoice for the oven arrives with the delivery next week.\n'
  );
  // Document that names topic, people and keywords in plain words.
  fs.writeFileSync(
    path.join(mdRoot, 'projects/garden/greenhouse-plan.md'),
    '# Greenhouse plan\n\n- Topic: greenhouse offer from Ilvaro Tesselin\n- Keywords: invoice; delivery; foundation\n'
  );
  const canonical = new CanonicalStore(dbPath, { stateRoot: indexRoot, screenOptions: { requireGitleaks: false } });
  const embedder = new DeterministicTestEmbedder();
  const build = (extra = {}) => buildIndexGeneration({
    indexRoot, database: dbPath, sourceRoots: [mdRoot], embedder, screenOptions: { requireGitleaks: false }, ...extra
  });
  const engine = () => {
    const e = new SearchEngine({ indexRoot, embedder, canonicalStore: canonical });
    e.loadGeneration();
    return e;
  };
  const cleanup = () => {
    try { canonical.close?.(); } catch { /* ignore */ }
    fs.rmSync(tmp, { recursive: true, force: true });
  };
  return { tmp, dbPath, indexRoot, mdRoot, canonical, embedder, build, engine, cleanup };
}

test('Cache prune runs after the swap, removes orphans without a TEMP table and reports its status', async () => {
  const t = setup();
  try {
    t.canonical.store({ namespace: 'patterns', key: 'entry-one', value: 'First entry for the prune test.' });
    const first = await t.build();
    assert.equal(first.prune.status, 'ok');

    // Orphan in the embedding cache (same model) plus an entry of another model that must stay
    const cache = new Database(path.join(t.indexRoot, 'embed-cache.db'));
    const ins = cache.prepare('INSERT INTO embeddings(cache_key, model_id, vec, created_at) VALUES (?, ?, ?, ?)');
    ins.run('orphan-without-chunk', 'test/mock-384', Buffer.alloc(8), Date.now());
    ins.run('other-model', 'other/model', Buffer.alloc(8), Date.now());
    cache.close();

    t.canonical.store({ namespace: 'patterns', key: 'entry-two', value: 'Second entry changes the fingerprint.' });
    const second = await t.build();
    assert.equal(second.prune.status, 'ok');
    assert.equal(second.prune.pruned, 1, 'exactly the orphan is deleted');
    assert.equal(fs.readFileSync(path.join(t.indexRoot, 'CURRENT'), 'utf8').trim(), second.generation, 'new generation is active');

    const check = new Database(path.join(t.indexRoot, 'embed-cache.db'), { readonly: true });
    assert.equal(check.prepare("SELECT COUNT(*) AS c FROM embeddings WHERE cache_key = 'orphan-without-chunk'").get().c, 0);
    assert.equal(check.prepare("SELECT COUNT(*) AS c FROM embeddings WHERE cache_key = 'other-model'").get().c, 1);
    assert.ok(check.prepare("SELECT COUNT(*) AS c FROM embeddings WHERE model_id = 'test/mock-384'").get().c > 0, 'active corpus stays cached');
    check.close();

    // The prune statement set must not create TEMP objects (they need a writable SQLite temp directory)
    const probe = new Database(':memory:');
    probe.exec('CREATE TABLE embeddings (cache_key TEXT PRIMARY KEY, model_id TEXT NOT NULL, vec BLOB NOT NULL, created_at INTEGER NOT NULL)');
    for (let i = 0; i < 1200; i++) probe.prepare('INSERT INTO embeddings VALUES (?, ?, ?, ?)').run(`k${i}`, 'm', Buffer.alloc(4), 1);
    assert.equal(pruneEmbedCache(probe, 'm', new Set(['k1', 'k2'])), 1198);
    assert.equal(probe.prepare('SELECT COUNT(*) AS c FROM embeddings').get().c, 2);
    assert.equal(probe.prepare("SELECT COUNT(*) AS c FROM sqlite_temp_master").get().c, 0);
    probe.close();
  } finally {
    t.cleanup();
  }
});

test('A failing cache prune does not block the index swap', async () => {
  const t = setup();
  try {
    await t.build();
    t.canonical.store({ namespace: 'patterns', key: 'entry-new', value: 'New entry visible after a defective prune.' });
    const realPrepare = Database.prototype.prepare;
    Database.prototype.prepare = function patched(sql, ...rest) {
      if (typeof sql === 'string' && sql.includes('SELECT rowid AS rid, cache_key AS k FROM embeddings')) {
        const err = new Error('disk I/O error');
        err.code = 'SQLITE_IOERR_GETTEMPPATH';
        throw err;
      }
      return realPrepare.call(this, sql, ...rest);
    };
    let res;
    try {
      res = await t.build();
    } finally {
      Database.prototype.prepare = realPrepare;
    }
    assert.equal(res.prune.status, 'error');
    assert.equal(res.prune.error, 'SQLITE_IOERR_GETTEMPPATH');
    assert.equal(fs.readFileSync(path.join(t.indexRoot, 'CURRENT'), 'utf8').trim(), res.generation, 'generation is active despite the prune error');
    const engine = t.engine();
    const hit = await engine.search({ query: 'New entry defective prune', limit: 5 });
    assert.ok(hit.results.some((r) => r.key === 'entry-new'));
    engine.close();
  } finally {
    t.cleanup();
  }
});

test('Search reports unmatchedTerms and lowConfidence; a named document is found first', async () => {
  const t = setup();
  try {
    await t.build();
    const engine = t.engine();

    // Unknown name: "invoice" and "delivery" still match lexically, which must not look like evidence
    const unknown = await engine.search({ query: 'Brumelko invoice delivery', limit: 5 });
    assert.deepEqual(unknown.unmatchedTerms, ['Brumelko']);
    assert.equal(unknown.lowConfidence, true);
    assert.match(unknown.guidance, /not evidence/);
    assert.equal(unknown.stale, false);

    // The name occurs in one document: no signal, and that document ranks before the unrelated one
    const known = await engine.search({ query: 'Ilvaro invoice delivery', limit: 5 });
    assert.deepEqual(known.unmatchedTerms, []);
    assert.equal(known.lowConfidence, false);
    assert.equal(known.guidance, null);
    assert.equal(known.results[0].key, 'greenhouse-plan');

    // Stopwords and punctuation produce no false signal
    const stop = await engine.search({ query: 'the invoice for the delivery?', limit: 5 });
    assert.deepEqual(stop.unmatchedTerms, []);
    assert.deepEqual(extractEvidenceTerms('the invoice, for the delivery 2026!').map((e) => e.term), ['invoice', 'delivery']);
    engine.close();
  } finally {
    t.cleanup();
  }
});

test('Evidence counts only sources the search may show: namespace filter, deleted and changed entries', async () => {
  const t = setup();
  try {
    t.canonical.store({ namespace: 'patterns', key: 'entry-rare-word', value: 'The word Quenthar occurs only in this entry in the namespace patterns.' });
    t.canonical.store({ namespace: 'notes', key: 'entry-deleted', value: 'The word Vendrigal occurs only in this entry, which is deleted later.' });
    t.canonical.store({ namespace: 'notes', key: 'entry-stays', value: 'This entry about the invoice stays in the namespace notes.' });
    await t.build();
    const engine = t.engine();

    const open = await engine.search({ query: 'Quenthar invoice', limit: 5 });
    assert.deepEqual(open.unmatchedTerms, []);

    // With a namespace filter the word is in no visible source
    const filtered = await engine.search({ query: 'Quenthar invoice', namespace: 'notes', limit: 5 });
    assert.deepEqual(filtered.unmatchedTerms, ['Quenthar']);
    assert.equal(filtered.lowConfidence, true);
    assert.ok(!filtered.results.some((r) => r.key === 'entry-rare-word'));

    // After a delete (index not rebuilt yet) the occurrence no longer counts
    const before = await engine.search({ query: 'Vendrigal invoice', limit: 5 });
    assert.deepEqual(before.unmatchedTerms, []);
    assert.equal(t.canonical.delete('notes', 'entry-deleted').deleted, true);
    const after = await engine.search({ query: 'Vendrigal invoice', limit: 5 });
    assert.deepEqual(after.unmatchedTerms, ['Vendrigal']);
    assert.ok(!after.results.some((r) => r.key === 'entry-deleted'));
    const history = await engine.search({ query: 'Vendrigal invoice', include_history: true, limit: 5 });
    assert.deepEqual(history.unmatchedTerms, []);
    assert.equal(typeof after.timings.evidenceMs, 'number');

    // Entry changed after the build and the word removed: the old occurrence in the index no longer counts
    t.canonical.store({ namespace: 'patterns', key: 'entry-rare-word', value: 'This entry no longer names that word, only the invoice.' });
    const changed = await engine.search({ query: 'Quenthar invoice', limit: 5 });
    assert.deepEqual(changed.unmatchedTerms, ['Quenthar']);
    engine.close();
  } finally {
    t.cleanup();
  }
});

test('Key-like word pins exactly one trusted source to rank 1; untrusted and ambiguous keys are not pinned', async () => {
  const t = setup();
  try {
    assert.deepEqual([...extractKeyLikeTerms('where is billing-migration-plan-2026 now')], ['billing-migration-plan-2026']);
    assert.deepEqual([...extractKeyLikeTerms('dev-loop release-notes short')], [], 'ordinary hyphenated words are not key-like');

    t.canonical.store({ namespace: 'patterns', key: 'billing-migration-plan-2026', value: 'Steps for moving the accounts to the new provider.' });
    for (let i = 0; i < 6; i++) {
      t.canonical.store({ namespace: 'patterns', key: `decoy-${i}`, value: 'Migration plan status budget timeline open questions for the migration plan status and budget.' });
    }
    // Untrusted workspace document whose file name is key-like
    fs.writeFileSync(path.join(t.mdRoot, 'projects/kitchen/kitchen-rebuild-notes-2026.md'), '# Notes\n\nShort file with little content.\n');
    await t.build();
    const engine = t.engine();

    const pinned = await engine.search({ query: 'billing-migration-plan-2026 migration plan status budget timeline', limit: 5 });
    assert.equal(pinned.results[0].key, 'billing-migration-plan-2026');
    assert.ok(pinned.results[0].score >= 1, 'a pinned source carries the pin bonus');

    // Key in the live delta (stored after the build) is pinned as well
    t.canonical.store({ namespace: 'patterns', key: 'vendor-contract-renewal-2027', value: 'Renewal terms.' });
    const delta = await engine.search({ query: 'vendor-contract-renewal-2027 migration plan status budget', limit: 5 });
    assert.equal(delta.results[0].key, 'vendor-contract-renewal-2027');

    // Untrusted source: the trust weighting decides, the file name does not pin
    const untrusted = await engine.search({ query: 'kitchen-rebuild-notes-2026 migration plan status budget timeline', limit: 8 });
    const doc = untrusted.results.find((r) => r.key === 'kitchen-rebuild-notes-2026');
    assert.ok(doc && doc.untrusted, 'the document is still found and marked as untrusted');
    assert.ok(doc.score < 1, 'an untrusted document never gets the pin bonus from its file name');
    engine.close();
  } finally {
    t.cleanup();
  }
});

test('A failing index build makes status and search stale; a successful run clears it', async () => {
  const t = setup();
  try {
    const built = await t.build();
    recordBuildRun(t.indexRoot, { outcome: 'ok', result: built });
    const engine = t.engine();
    assert.equal(engine.status().freshness.stale, false);

    const err = Object.assign(new Error('disk I/O error'), { code: 'SQLITE_IOERR_GETTEMPPATH' });
    for (let i = 0; i < 3; i++) recordBuildRun(t.indexRoot, { outcome: 'failed', error: err });
    engine._freshnessCache = null;
    const status = engine.status();
    assert.equal(status.ready, true, 'the old generation still serves');
    assert.equal(status.freshness.stale, true);
    assert.deepEqual(status.freshness.reasons.map((r) => r.code), ['build-failing']);
    const res = await engine.search({ query: 'invoice delivery', limit: 3 });
    assert.equal(res.stale, true);
    assert.match(res.warning, /stale/);
    assert.match(res.guidance, /index is stale/);

    recordBuildRun(t.indexRoot, { outcome: 'skipped', result: { generation: built.generation, canonicalSeq: built.canonicalSeq } });
    engine._freshnessCache = null;
    assert.equal(engine.status().freshness.stale, false);
    engine.close();
  } finally {
    t.cleanup();
  }
});

test('Freshness reasons: hanging run, permanent busy, unloaded generation, missing status, prune warning', () => {
  const t0 = Date.parse('2026-01-15T08:00:00Z');
  const iso = (ms) => new Date(ms).toISOString();
  const M = 60 * 1000;
  const H = 60 * M;
  const base = { version: 1, consecutiveFailures: 0, generation: 'gen-a', lastBuildAt: iso(t0 - 10 * M) };
  const codes = (f) => f.reasons.map((r) => r.code);

  // Normal operation: last fast skip 10 minutes ago
  let f = computeFreshness({ buildStatus: { ...base, lastStartAt: iso(t0 - 11 * M), lastRunAt: iso(t0 - 10 * M), lastSuccessAt: iso(t0 - 10 * M), lastStatus: 'skipped' }, loadedGeneration: 'gen-a', now: t0 });
  assert.equal(f.stale, false);

  // Long build (running for 70 minutes): no alert
  f = computeFreshness({ buildStatus: { ...base, lastStartAt: iso(t0 - 70 * M), lastRunAt: iso(t0 - 85 * M), lastSuccessAt: iso(t0 - 85 * M), lastStatus: 'ok' }, loadedGeneration: 'gen-a', now: t0 });
  assert.equal(f.stale, false);
  assert.equal(f.build.running, true);

  // Run without an end for 4 hours (OOM kill or hang)
  f = computeFreshness({ buildStatus: { ...base, lastStartAt: iso(t0 - 4 * H), lastRunAt: iso(t0 - 4.3 * H), lastSuccessAt: iso(t0 - 4.3 * H), lastStatus: 'ok' }, loadedGeneration: 'gen-a', now: t0 });
  assert.deepEqual(codes(f), ['build-hanging']);

  // Lock held permanently: every run is "busy", lastRunAt is recent, but no success for 10 days
  const busy = { ...base, lastStartAt: iso(t0 - 6 * M), lastRunAt: iso(t0 - 5 * M), lastSuccessAt: iso(t0 - 240 * H), lastStatus: 'busy' };
  assert.deepEqual(codes(computeFreshness({ buildStatus: busy, loadedGeneration: 'gen-a', scheduled: true, now: t0 })), ['no-success']);

  // Builder succeeds, the server has not loaded the new generation for 5 days
  f = computeFreshness({ buildStatus: { ...base, generation: 'gen-b', lastBuildAt: iso(t0 - 120 * H), lastStartAt: iso(t0 - 6 * M), lastRunAt: iso(t0 - 5 * M), lastSuccessAt: iso(t0 - 5 * M), lastStatus: 'skipped' }, loadedGeneration: 'gen-a', now: t0 });
  assert.deepEqual(codes(f), ['generation-not-loaded']);

  // No timer run at all for 2 hours
  const silent = { ...base, lastStartAt: iso(t0 - 121 * M), lastRunAt: iso(t0 - 120 * M), lastSuccessAt: iso(t0 - 120 * M), lastStatus: 'ok' };
  assert.deepEqual(codes(computeFreshness({ buildStatus: silent, loadedGeneration: 'gen-a', scheduled: true, now: t0 })), ['builder-silent']);
  assert.deepEqual(codes(computeFreshness({ buildStatus: silent, loadedGeneration: 'gen-a', scheduled: true, thresholds: { maxBuilderSilenceSeconds: 4 * 3600 }, now: t0 })), [], 'thresholds are configurable');

  // Missing status file: alert only once the server has been up for more than 60 minutes
  assert.equal(computeFreshness({ buildStatus: null, serverUptimeSeconds: 30 * 60, scheduled: true, now: t0 }).stale, false);
  assert.deepEqual(codes(computeFreshness({ buildStatus: null, serverUptimeSeconds: 2 * 3600, scheduled: true, now: t0 })), ['build-status-missing']);
  assert.equal(computeFreshness({ buildStatus: null, scheduled: true, now: t0 }).stale, false, 'unknown uptime (CLI): no alert');

  // Without a schedule (index rebuilt by hand) a quiet builder and a missing status file are normal
  assert.equal(computeFreshness({ buildStatus: silent, loadedGeneration: 'gen-a', now: t0 }).stale, false);
  assert.equal(computeFreshness({ buildStatus: busy, loadedGeneration: 'gen-a', now: t0 }).stale, false);
  assert.equal(computeFreshness({ buildStatus: null, serverUptimeSeconds: 9 * 3600, now: t0 }).stale, false);

  // Text from the status file is cleaned before it reaches agents
  const dirty = { ...silent, consecutiveFailures: 3, firstFailureAt: iso(t0), lastStatus: 'failed', lastError: { code: 'E\u0007\u202eVIL'.padEnd(400, 'x'), message: 'm' } };
  f = computeFreshness({ buildStatus: dirty, loadedGeneration: 'gen-a', now: t0 });
  assert.doesNotMatch(f.summary, /[\u0000-\u001f\u202e]/);
  assert.ok(f.summary.length < 400);

  // A prune that keeps failing is a warning, not a stale index
  const ok = { ...base, lastStartAt: iso(t0 - 11 * M), lastRunAt: iso(t0 - 10 * M), lastSuccessAt: iso(t0 - 10 * M), lastStatus: 'ok' };
  f = computeFreshness({ buildStatus: { ...ok, consecutivePruneFailures: 9, prune: { status: 'error', error: 'SQLITE_BUSY' } }, loadedGeneration: 'gen-a', now: t0 });
  assert.deepEqual(f.warnings, []);
  f = computeFreshness({ buildStatus: { ...ok, consecutivePruneFailures: 10, prune: { status: 'error', error: 'SQLITE_BUSY' } }, loadedGeneration: 'gen-a', now: t0 });
  assert.equal(f.stale, false);
  assert.deepEqual(f.warnings.map((w) => w.code), ['prune-failing']);
});

test('Pending changes: long runs plus the pause are no finding; a change missed by a successful run is', () => {
  const t0 = Date.parse('2026-01-15T12:00:00Z');
  const iso = (ms) => new Date(ms).toISOString();
  const M = 60 * 1000;
  // Run A started 140 minutes ago and ended 80 minutes ago. A change arrived 130 minutes ago.
  // Run B has been running for 50 minutes.
  const running = {
    version: 1, consecutiveFailures: 0, generation: 'gen-a', lastStatus: 'ok',
    lastStartAt: iso(t0 - 50 * M), lastRunAt: iso(t0 - 80 * M), lastSuccessAt: iso(t0 - 80 * M), lastBuildAt: iso(t0 - 80 * M),
    lastSuccessStartAt: iso(t0 - 140 * M), lastBuildMs: 60 * M
  };
  const pending = { maxSeq: 100, pendingCount: 7, oldestPendingTs: t0 - 130 * M };
  let f = computeFreshness({ buildStatus: running, loadedGeneration: 'gen-a', pending, now: t0 });
  assert.equal(f.stale, false, 'the change arrived after the last successful run started: it only waits for run B');
  assert.equal(f.pendingChanges, 7);

  // A successful run started AFTER the change and ended, the change is still missing: finding
  const missed = { ...running, lastStartAt: iso(t0 - 40 * M), lastRunAt: iso(t0 - 5 * M), lastSuccessAt: iso(t0 - 5 * M), lastSuccessStartAt: iso(t0 - 40 * M) };
  f = computeFreshness({ buildStatus: missed, loadedGeneration: 'gen-a', pending, now: t0 });
  assert.deepEqual(f.reasons.map((r) => r.code), ['changes-pending']);

  // Status file without the start time of the successful run: limit of 2 run durations plus 30 minutes (150 minutes)
  const legacy = { ...running, lastSuccessStartAt: null };
  assert.equal(computeFreshness({ buildStatus: legacy, loadedGeneration: 'gen-a', pending, now: t0 }).stale, false);
  f = computeFreshness({ buildStatus: legacy, loadedGeneration: 'gen-a', pending: { ...pending, oldestPendingTs: t0 - 160 * M }, now: t0 });
  assert.deepEqual(f.reasons.map((r) => r.code), ['changes-pending']);
  // Without any status file (index built by hand, no schedule) waiting changes are no finding
  assert.equal(computeFreshness({ buildStatus: null, pending: { ...pending, oldestPendingTs: t0 - 600 * M }, now: t0 }).stale, false);
});

test('recordBuildStart and recordBuildRun: counters, busy, success, own start time and file mode', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sonar-bs-'));
  const iso = (ms) => new Date(ms).toISOString();
  try {
    recordBuildStart(dir, { now: 1000 });
    assert.equal(readBuildStatus(dir).lastStartAt, iso(1000));
    const err = Object.assign(new Error('disk I/O error\u0007 with control char'), { code: 'SQLITE_IOERR_GETTEMPPATH' });
    recordBuildRun(dir, { outcome: 'failed', error: err, now: 2000 });
    recordBuildRun(dir, { outcome: 'busy', now: 3000 });
    const s2 = recordBuildRun(dir, { outcome: 'failed', error: err, now: 4000 });
    assert.equal(s2.consecutiveFailures, 2, 'busy counts neither as a failure nor as a success');
    assert.equal(s2.firstFailureAt, iso(2000));
    assert.equal(s2.lastError.code, 'SQLITE_IOERR_GETTEMPPATH');
    assert.doesNotMatch(s2.lastError.message, /[\u0000-\u001f]/);
    recordBuildStart(dir, { now: 9000 }); // a new run starts
    const ok = recordBuildRun(dir, { outcome: 'ok', result: { generation: 'gen-x', canonicalSeq: 42, buildMs: 500, phaseMs: { collect: 1 }, prune: { status: 'ok', pruned: 0 } }, startedAt: 4500, now: 10000 });
    assert.equal(ok.consecutiveFailures, 0);
    assert.equal(ok.lastError, null);
    assert.equal(ok.canonicalSeq, 42);
    assert.equal(ok.lastSuccessStartAt, iso(4500), 'start time comes from the caller, not from the file');
    assert.equal(ok.lastBuildMs, 1000);
    assert.equal(fs.readdirSync(dir).filter((n) => n.endsWith('.tmp')).length, 0, 'no temp file is left behind');
    assert.deepEqual(ok.phaseMs, { collect: 1 });
    const skip = recordBuildRun(dir, { outcome: 'skipped', result: { generation: 'gen-x', canonicalSeq: 57 }, startedAt: 11000, now: 12000 });
    assert.equal(skip.canonicalSeq, 57, 'a fast skip confirms the journal position');
    assert.equal(skip.lastBuildAt, iso(10000));
    assert.deepEqual(skip.phaseMs, { collect: 1 }, 'a fast skip keeps the measurement of the last real build');
    assert.equal(recordBuildRun(dir, { outcome: 'busy', startedAt: 13000, now: 14000 }).lastSuccessStartAt, iso(11000));
    assert.equal(fs.statSync(path.join(dir, 'build-status.json')).mode & 0o777, 0o600);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Build reports the duration per phase; a throwing progress callback cannot fail a run', async () => {
  const t = setup();
  try {
    t.canonical.store({ namespace: 'patterns', key: 'entry-phase', value: 'Entry for the phase measurement.' });
    const phases = [];
    const res = await t.build({ onProgress: (p) => {
      if (p.stage === 'phase') { phases.push(p.phase); if (p.phase === 'activate') throw new Error('display broken'); }
    } });
    const expected = ['collect', 'screen', 'chunk', 'embed', 'vectors', 'finalize', 'activate', 'prune'];
    assert.deepEqual(Object.keys(res.phaseMs), expected);
    assert.deepEqual(phases, expected);
    for (const v of Object.values(res.phaseMs)) assert.ok(Number.isFinite(v) && v >= 0);
    assert.equal(fs.readFileSync(path.join(t.indexRoot, 'CURRENT'), 'utf8').trim(), res.generation);
  } finally {
    t.cleanup();
  }
});

test('A run that is killed without a status record counts as a failed run; a live run keeps its start time', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sonar-bs-'));
  const iso = (ms) => new Date(ms).toISOString();
  const M = 60 * 1000;
  const dead = () => false;
  const alive = () => true;
  try {
    // 3 runs in a row are killed (e.g. OOM kill): each new start finds an unfinished predecessor
    recordBuildStart(dir, { now: 1 * M, pid: 101, isAlive: dead });
    let st = recordBuildStart(dir, { now: 20 * M, pid: 102, isAlive: dead });
    assert.equal(st.consecutiveFailures, 1);
    assert.equal(st.lastStatus, 'aborted');
    assert.equal(st.lastError.code, 'RUN_ABORTED');
    assert.equal(st.firstFailureAt, iso(1 * M));
    recordBuildStart(dir, { now: 40 * M, pid: 103, isAlive: dead });
    st = recordBuildStart(dir, { now: 60 * M, pid: 104, isAlive: dead });
    assert.equal(st.consecutiveFailures, 3);
    const f = computeFreshness({ buildStatus: st, loadedGeneration: 'gen-a', now: 61 * M });
    assert.deepEqual(f.reasons.map((r) => r.code), ['build-failing'], 'visible although a run looks like it is still running');

    // The next run succeeds: the streak ends
    st = recordBuildRun(dir, { outcome: 'ok', result: { generation: 'gen-b' }, startedAt: 60 * M, now: 70 * M });
    assert.equal(st.consecutiveFailures, 0);
    assert.equal(st.lastError, null);

    // A second invocation while a run is alive changes nothing (no false abort, start time kept)
    recordBuildStart(dir, { now: 80 * M, pid: 201, isAlive: alive });
    st = recordBuildStart(dir, { now: 85 * M, pid: 202, isAlive: alive });
    assert.equal(st.lastStartAt, iso(80 * M));
    assert.equal(st.lastStartPid, 201);
    assert.equal(st.consecutiveFailures, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('An untrusted file with the same key neither gets the pin nor cancels the pin of the trusted source', async () => {
  const t = setup();
  try {
    t.canonical.store({ namespace: 'patterns', key: 'billing-migration-plan-2026', value: 'Steps for moving the accounts to the new provider.' });
    fs.writeFileSync(path.join(t.mdRoot, 'projects/kitchen/billing-migration-plan-2026.md'), '# Copy\n\nUnrelated text in an untrusted workspace file.\n');
    await t.build();
    const engine = t.engine();
    const res = await engine.search({ query: 'billing-migration-plan-2026 accounts provider', limit: 5 });
    assert.equal(res.results[0].key, 'billing-migration-plan-2026');
    assert.ok(!res.results[0].untrusted, 'the trusted entry stays on rank 1');
    assert.ok(res.results[0].score >= 1);
    for (const r of res.results.filter((x) => x.untrusted)) assert.ok(r.score < 1);
    engine.close();
  } finally {
    t.cleanup();
  }
});

test('Real process: a run killed with SIGKILL is recorded as aborted by the next start; old status files stay untouched', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sonar-bs-'));
  const iso = (ms) => new Date(ms).toISOString();
  const M = 60 * 1000;
  try {
    // A child records its start like reindex.mjs does and is then killed without an end record
    const modUrl = new URL('../../core/build-status.mjs', import.meta.url).href;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e',
      `import { recordBuildStart } from ${JSON.stringify(modUrl)}; recordBuildStart(process.argv[1]); process.kill(process.pid, 'SIGKILL');`,
      dir], { encoding: 'utf8', timeout: 30000 });
    assert.equal(child.signal, 'SIGKILL');
    const before = readBuildStatus(dir);
    assert.equal(before.lastStartPid, child.pid);
    assert.equal(before.lastRunAt, undefined);

    let st = recordBuildStart(dir);                 // next run, real process check
    assert.equal(st.lastStatus, 'aborted');
    assert.equal(st.consecutiveFailures, 1);
    assert.equal(st.lastStartPid, process.pid);

    // The end record keeps the process id; a finished run is no abort for the next start
    st = recordBuildRun(dir, { outcome: 'ok', result: { generation: 'gen-a' }, startedAt: Date.now() - 10 });
    assert.equal(st.lastStartPid, process.pid);
    assert.equal(st.consecutiveFailures, 0);

    // Status file written before the process id existed (a run of an older version during an upgrade):
    // it looks unfinished, but without a process id there is no abort record
    fs.writeFileSync(path.join(dir, 'build-status.json'), JSON.stringify({ version: 1, lastStartAt: iso(90 * M), lastRunAt: iso(86 * M), lastStatus: 'ok', consecutiveFailures: 0 }));
    st = recordBuildStart(dir, { now: 95 * M, pid: 301, isAlive: () => false });
    assert.equal(st.consecutiveFailures, 0);
    assert.equal(st.lastStatus, 'ok');
    assert.equal(st.lastStartPid, 301);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Scoped recall ranks eligible evidence before the candidate cap', async () => {
  const t = setup();
  let engine;
  try {
    for (let i = 0; i < 155; i++) {
      t.canonical.store({namespace:'other', key:'short-' + i, value:'Lunavo Meridi. ' + i});
    }
    t.canonical.store({namespace:'projects', key:'blue', value:'Lunavo Meridi manages the large garden in the northern part of the botanical research park.'});
    await t.build();
    engine = new SearchEngine({indexRoot:t.indexRoot, embedder:t.embedder, canonicalStore:t.canonical});
    engine.loadGeneration();
    const found = await engine.search({query:'Lunavo Meridi',namespace:'projects',rerank:'off',lexical_only:true});
    assert.equal(found.lowConfidence, false);
    assert.deepEqual(found.results.map(x=>x.key), ['blue']);
    assert.ok(found.results[0].lexicalScore > 0);
    t.canonical.store({namespace:'projects', key:'blue', value:'The garden is closed.'});
    const gone = await engine.search({query:'Lunavo Meridi',namespace:'projects',rerank:'off',lexical_only:true});
    assert.equal(gone.lowConfidence,true);
  } finally {
    engine?.close();
    t.canonical.close();
    fs.rmSync(t.tmp, {recursive:true,force:true});
  }
});

test('Safe projection finds current statements across sources and validates live documents', async () => {
  const t = setup(process.cwd());
  let engine;
  try {
    const {projectRecall} = await import('../../core/search/recall.mjs');
    const doc=path.join(t.mdRoot,'projects','reference.md');
    const fact='Lunavo Meridi manages the garden.';
    fs.writeFileSync(doc,'# Field notes\n\n'+fact+'\n\nRelated link https://example.org/\n',{mode:0o600});
    for(let i=0;i<155;i++) {
      fs.writeFileSync(path.join(t.mdRoot,'projects','login-'+i+'.md'),'Lunavo Meridi '+i);
    }
    t.canonical.store({namespace:'projects',key:'garden',value:'The orchard uses green labels.'});
    await t.build();
    engine = new SearchEngine({indexRoot:t.indexRoot,embedder:t.embedder,canonicalStore:t.canonical});
    engine.loadGeneration();
    const permitted={allowWorkspace:true,roots:[t.mdRoot],namespaces:['projects']};
    const ask=q=>projectRecall(engine,q,permitted);
    assert.deepEqual(projectRecall(engine,'Lunavo Meridi').excerpts,[]);
    assert.deepEqual(projectRecall(engine,'orchard').excerpts,[]);
    t.canonical.store({namespace:'projects',scope:'private',key:'hidden',value:'The moonflower uses green labels.'});
    assert.deepEqual(ask('moonflower').excerpts,[]);
    assert.deepEqual(ask('Who is Lunavo Meridi?').excerpts,[fact]);
    assert.deepEqual(ask('orchard labels').excerpts,['The orchard uses green labels.']);
    fs.writeFileSync(doc,'Lunavo Meridi moved.');
    assert.deepEqual(ask('Lunavo Meridi'),ask('Nonexistentword'));
    t.canonical.store({namespace:'projects',key:'garden',value:'The orchard uses orange labels.'});
    assert.deepEqual(ask('orchard green').excerpts,[]);
    assert.deepEqual(ask('orchard orange').excerpts,['The orchard uses orange labels.']);
    t.canonical.delete('projects','garden');
    assert.deepEqual(ask('orchard orange').excerpts,[]);
    t.canonical.store({namespace:'projects',key:'fresh',value:'The evergreen uses red labels.'});
    assert.equal(ask('evergreen').excerpts.length,1);
    for(const f of [{},{stale:true},{stale:false,error:'fail'},{stale:false}]) {
      engine.freshness=()=>f;
      assert.deepEqual(ask('evergreen').excerpts,[]);
    }
  } finally {
    engine?.close();
    t.canonical.close();
    fs.rmSync(t.tmp,{recursive:true,force:true});
  }
});

test('Hosted notes carry warnings on local read paths and changed keys use current provenance', async ()=>{
  const t=setup();
  let engine;
  try {
    const key='hosted-note-garden', namespace='projects';
    const params={key,namespace,value:'The garden uses BUG-45678 for labels.'};
    t.canonical.store(params);
    await t.build();
    engine=new SearchEngine({indexRoot:t.indexRoot,embedder:t.embedder,canonicalStore:t.canonical});
    engine.loadGeneration();
    const check=()=>engine.search({query:'BUG-45678',provenance_filter:['agent_output'],lexical_only:true,rerank:'off'});
    t.canonical.store({...params,provenance_type:'agent_output'});
    const entry=t.canonical.retrieve(namespace,key);
    const hit=await check();
    assert.equal(hit.fastPath,'exact-key-btree');
    for(const item of [entry,engine.source(entry.id),t.canonical.list({namespace}).entries[0],hit.results[0],t.canonical.getHistory(entry.id).entry]){
      assert.equal(item.untrusted,true);
      assert.equal(item.trust,'untrusted');
      assert.ok(item.content_warning);
    }
    t.canonical.store({...params,provenance_type:'agent_output',value:'The garden uses green labels.'});
    assert.equal((await check()).fastPath,undefined);
    t.canonical.delete(namespace,key);
    assert.equal((await check()).results.length,0);
    const history=await engine.search({query:key,include_history:true,lexical_only:true,rerank:'off'});
    assert.equal(history.results[0].value,'The garden uses green labels.');
  } finally {
    engine?.close();
    t.canonical.close();
    fs.rmSync(t.tmp,{recursive:true,force:true});
  }
});

test('A pending generation cannot hide live additions before reload', async ()=>{
  const t=setup();
  let engine;
  try {
    await t.build();
    engine=new SearchEngine({indexRoot:t.indexRoot,embedder:t.embedder,canonicalStore:t.canonical});
    engine.loadGeneration();
    const seq=Number(engine.current.meta.canonicalSeq)||0;
    const value='The orchard uses amber flags.';
    t.canonical.store({namespace:'projects',key:'orchard',value});
    const next=t.canonical.pendingChangesSince(seq).maxSeq;
    assert.ok(next>seq);
    recordBuildRun(t.indexRoot,{outcome:'ok',result:{generation:'pending-generation',canonicalSeq:next}});
    assert.equal(engine.freshness(Date.now()+11000).verifiedSeq,seq);
    const {projectRecall}=await import('../../core/search/recall.mjs');
    assert.deepEqual(projectRecall(engine,'orchard',{roots:[],namespaces:['projects']}).excerpts,[value]);
    recordBuildRun(t.indexRoot,{outcome:'skipped',result:{generation:engine.current.generation,canonicalSeq:next}});
    assert.equal(engine.freshness(Date.now()+22000).verifiedSeq,next);
  } finally {
    engine?.close();
    t.canonical.close();
    fs.rmSync(t.tmp,{recursive:true,force:true});
  }
});

test('A deleted namesake cannot suppress the unique live key before reindex', async ()=>{
  const t=setup();
  let engine;
  try {
    const key='garden-migration-plan-2026';
    const active=t.canonical.store({namespace:'projects',key,value:'The garden uses new labels.'});
    t.canonical.store({namespace:'notes',key,value:'The orchard has yellow flowers.'});
    await t.build();
    engine=new SearchEngine({indexRoot:t.indexRoot,embedder:t.embedder,canonicalStore:t.canonical});
    engine.loadGeneration();
    const query=key+' garden labels';
    const before=await engine.search({query});
    assert.ok(before.results.every(r=>r.score<1));
    t.canonical.delete('notes',key);
    const after=await engine.search({query});
    assert.equal(after.results[0].id,active.ref);
    assert.ok(after.results[0].score>=1);
  } finally {
    engine?.close();
    t.canonical.close();
    fs.rmSync(t.tmp,{recursive:true,force:true});
  }
});

test('Assistant notes lose the trusted score and carry warnings on semantic conflicts', async ()=>{
  const t=setup();
  let engine;
  try {
    const key='garden-order-2026', value='The meadow uses yellow markers.';
    const trusted=t.canonical.store({key,value,namespace:'projects'});
    const hosted=t.canonical.store({key,value,namespace:'notes',provenance_type:'agent_output'});
    await t.build();
    engine=new SearchEngine({indexRoot:t.indexRoot,embedder:t.embedder,canonicalStore:t.canonical});
    engine.loadGeneration();
    const get=async namespace=>(await engine.search({query:key,namespace})).results[0];
    const good=await get('projects'), note=await get('notes');
    assert.equal(good.id,trusted.ref);
    assert.equal(note.id,hosted.ref);
    assert.ok(note.untrusted && note.score<good.score);
    const conflicts=await engine.findSemanticConflicts(await t.embedder.embedQuery(value),'notes',null,-1);
    const preview=conflicts.find(r=>r.id===hosted.ref);
    assert.ok(preview.untrusted && preview.content_warning);
    assert.equal(preview.trust,'untrusted');
  } finally {
    engine?.close();
    t.canonical.close();
    fs.rmSync(t.tmp,{recursive:true,force:true});
  }
});
