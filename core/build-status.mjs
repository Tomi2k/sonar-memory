// Sonar build status + index freshness.
//
// Background: a derived index can stop being rebuilt (failing unit, stopped timer, hanging build)
// while /health keeps reporting "ready", because the previous generation still loads and serves.
// This module makes the state of the builder visible:
// - recordBuildStart() / recordBuildRun(): reindex.mjs writes <indexRoot>/build-status.json for
//   EVERY run (atomically), including failed runs.
// - computeFreshness(): server and CLI derive "stale" plus reasons from it (no linear scans).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const BUILD_STATUS_FILE = 'build-status.json';
export const BUILD_STATUS_VERSION = 1;

// Thresholds (the example timer starts a run 15 minutes after the previous one ended).
// Override them with `freshness.thresholds` in the config file.
export const FRESHNESS_DEFAULTS = Object.freeze({
  maxConsecutiveFailures: 3,             // 3 failed runs in a row: the index counts as stale
  maxBuilderSilenceSeconds: 60 * 60,     // no run (start or end) for 60 minutes: timer or unit stopped
  maxBuildRunSeconds: 3 * 60 * 60,       // one run has been going for more than 3 hours: build hangs
  maxNoSuccessSeconds: 3 * 60 * 60,      // no successful run for 3 hours (e.g. lock held permanently)
  maxPendingAgeSeconds: 2 * 60 * 60,     // a database change has been missing from the index for 2 hours
  maxUnloadedGenerationSeconds: 30 * 60, // a built generation has not been loaded by the server for 30 minutes
  maxMissingStatusSeconds: 60 * 60,      // the server has been up for 60 minutes but build-status.json is missing
  maxPruneFailures: 10                   // 10 failed cache prunes in a row: warning (not stale)
});

export function readBuildStatus(indexRoot) {
  try {
    const raw = fs.readFileSync(path.join(indexRoot, BUILD_STATUS_FILE), 'utf8');
    const data = JSON.parse(raw);
    return data && typeof data === 'object' ? data : null;
  } catch {
    return null;
  }
}

function writeStatus(indexRoot, next) {
  fs.mkdirSync(indexRoot, { recursive: true, mode: 0o700 });
  const file = path.join(indexRoot, BUILD_STATUS_FILE);
  // Unpredictable name + exclusive create: never write through a planted file or symlink.
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
    throw err;
  }
  return next;
}

function pidAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    // EPERM: a live process of another user. Only ESRCH means the process is gone.
    return err?.code !== 'ESRCH';
  }
}

// Characters that never belong in text for agents, terminals or logs: control and format characters
// (C0/C1, zero-width and bidirectional marks), lone surrogates, private use, line and paragraph separators,
// and other invisible characters (variation selectors, fillers, noncharacters).
const CSI_SEQUENCE_RE = /\x1b\[[0-9;?]*[A-Za-z]/g;
const UNSAFE_CHARS_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/gu;

// Text from the status file reaches agents through `summary`, `warning` and `guidance`:
// strip unsafe characters and cap the length when reading it back.
function clean(value, maxLen = 120) {
  // Text only: a value of another type in the status file is not shown.
  const raw = typeof value === 'string' ? value : (typeof value === 'number' ? String(value) : null);
  if (raw === null) return null;
  return raw.slice(0, maxLen * 16).replace(CSI_SEQUENCE_RE, '').replace(UNSAFE_CHARS_RE, ' ').slice(0, maxLen).replace(/\p{Cs}$/u, '');
}

// A number from the status file: other types never reach Number(), which throws for some objects.
function num(value) {
  return typeof value === 'number' ? value : (typeof value === 'string' ? Number(value) : NaN);
}

// A timestamp from the status file is shown only in its normal form.
function isoOrNull(value) {
  const t = typeof value === 'string' ? Date.parse(value) : NaN;
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

// Durations per phase: short alphabetic names with finite numbers only.
function cleanPhaseMs(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const out = {};
  for (const [name, ms] of Object.entries(value).slice(0, 16)) {
    if (/^[A-Za-z]{1,24}$/.test(name) && typeof ms === 'number' && Number.isFinite(ms)) out[name] = ms;
  }
  return Object.keys(out).length ? out : null;
}

/**
 * Records the start of a run. A long build then does not count as "builder stopped".
 *
 * A previous run that started but never wrote an end record was killed (OOM kill, SIGKILL, crash).
 * It counts as a failed run, so a build that is killed every time becomes "build-failing" instead
 * of looking like one endless running build. If the process of the previous start is still alive,
 * another run is in progress: its start time stays untouched.
 */
export function recordBuildStart(indexRoot, { now = Date.now(), pid = process.pid, isAlive = pidAlive } = {}) {
  const prev = readBuildStatus(indexRoot) || { version: BUILD_STATUS_VERSION };
  const startMs = prev.lastStartAt ? Date.parse(prev.lastStartAt) : NaN;
  const endMs = prev.lastRunAt ? Date.parse(prev.lastRunAt) : NaN;
  const unfinished = Number.isFinite(startMs) && (!Number.isFinite(endMs) || startMs > endMs);
  const prevPid = num(prev.lastStartPid);
  if (unfinished && Number.isInteger(prevPid) && prevPid > 0 && prevPid !== pid) {
    if (isAlive(prevPid)) return prev;
    const failures = (num(prev.consecutiveFailures) || 0) + 1;
    return writeStatus(indexRoot, {
      ...prev,
      version: BUILD_STATUS_VERSION,
      lastStatus: 'aborted',
      consecutiveFailures: failures,
      firstFailureAt: prev.firstFailureAt || prev.lastStartAt,
      lastError: { code: 'RUN_ABORTED', message: 'The previous run ended without a status record (killed or crashed).' },
      lastStartAt: new Date(now).toISOString(),
      lastStartPid: pid
    });
  }
  return writeStatus(indexRoot, { ...prev, version: BUILD_STATUS_VERSION, lastStartAt: new Date(now).toISOString(), lastStartPid: pid });
}

function sanitizeError(err) {
  const code = String(err?.code || err?.name || 'Error').slice(0, 80);
  const message = String(err?.message || err || '').slice(0, 4800).replace(CSI_SEQUENCE_RE, '').replace(UNSAFE_CHARS_RE, ' ').slice(0, 300).replace(/\p{Cs}$/u, '');
  return { code, message };
}

/**
 * Writes the status of one builder run. `outcome` is 'ok' (new generation active),
 * 'skipped' (fingerprint unchanged, index is current), 'busy' (another build holds the lock)
 * or 'failed'.
 */
export function recordBuildRun(indexRoot, { outcome, result = null, error = null, startedAt = null, now = Date.now() } = {}) {
  const prev = readBuildStatus(indexRoot) || {};
  const at = new Date(now).toISOString();
  const next = {
    version: BUILD_STATUS_VERSION,
    lastStartAt: prev.lastStartAt || null,
    lastStartPid: prev.lastStartPid ?? null,
    lastRunAt: at,
    lastStatus: outcome,
    lastSuccessAt: prev.lastSuccessAt || null,
    lastSuccessStartAt: prev.lastSuccessStartAt || null,
    lastBuildAt: prev.lastBuildAt || null,
    consecutiveFailures: num(prev.consecutiveFailures) || 0,
    firstFailureAt: prev.firstFailureAt || null,
    lastError: prev.lastError || null,
    generation: prev.generation || null,
    canonicalSeq: prev.canonicalSeq ?? null,
    prune: prev.prune || null,
    consecutivePruneFailures: num(prev.consecutivePruneFailures) || 0,
    lastBuildMs: prev.lastBuildMs ?? null,
    phaseMs: prev.phaseMs || null
  };

  if (outcome === 'ok' || outcome === 'skipped') {
    next.lastSuccessAt = at;
    // Start time of exactly this run (from the caller, not from the file: a second invocation can
    // overwrite lastStartAt). The run has seen every change made before this point in time.
    const ownStart = Number(startedAt);
    next.lastSuccessStartAt = Number.isFinite(ownStart) && ownStart > 0 && ownStart <= now ? new Date(ownStart).toISOString() : null;
    next.consecutiveFailures = 0;
    next.firstFailureAt = null;
    next.lastError = null;
    if (result?.generation) next.generation = result.generation;
    // A fast skip also confirms that the index matches the journal up to this position
    // (status and relation changes do not alter the fingerprint and do not trigger a build).
    if (result?.canonicalSeq !== undefined) next.canonicalSeq = result.canonicalSeq;
    if (outcome === 'ok') {
      next.lastBuildAt = at;
      // Total run duration (start to end, including activation and prune) and duration per phase.
      const startedMs = prev.lastStartAt ? Date.parse(prev.lastStartAt) : NaN;
      // A second invocation ("busy") can reset lastStartAt during a long run: never shorter than buildMs.
      const sinceStart = Number.isFinite(startedMs) && now >= startedMs ? now - startedMs : 0;
      next.lastBuildMs = Math.max(sinceStart, Number(result?.buildMs) || 0) || null;
      next.phaseMs = result?.phaseMs && typeof result.phaseMs === 'object' ? result.phaseMs : null;
      if (result?.prune) {
        next.prune = result.prune;
        next.consecutivePruneFailures = result.prune.status === 'error' ? next.consecutivePruneFailures + 1 : 0;
      }
    }
  } else if (outcome === 'failed') {
    next.consecutiveFailures += 1;
    if (!next.firstFailureAt) next.firstFailureAt = at;
    next.lastError = sanitizeError(error);
  }
  // 'busy' changes neither the success counters nor the failure counters.

  return writeStatus(indexRoot, next);
}

function ageSeconds(iso, nowMs) {
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isFinite(t) ? Math.max(0, Math.round((nowMs - t) / 1000)) : null;
}

function fmtDuration(seconds) {
  if (seconds === null || seconds === undefined) return 'unknown';
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  if (seconds < 48 * 3600) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} days`;
}

/**
 * Derives the freshness state.
 * @param {object} p
 * @param {object|null} p.buildStatus   content of build-status.json (or null if never written)
 * @param {string|null} p.builtAt       builtAt of the active generation
 * @param {number} p.indexedSeq         canonicalSeq of the active generation
 * @param {{maxSeq:number, oldestPendingTs:number|null, pendingCount:number}|null} p.pending  journal backlog
 * @param {string|null} p.loadedGeneration     generation the server has loaded
 * @param {number|null} p.serverUptimeSeconds  uptime of the server process (null when unknown, e.g. CLI)
 * @param {boolean} p.scheduled         true when a timer rebuilds the index periodically (config
 *                                      `freshness.scheduledIndexing`). Without a schedule, a quiet builder
 *                                      and a missing status file are normal and are not reported.
 */
export function computeFreshness({ buildStatus = null, builtAt = null, indexedSeq = 0, pending = null, loadedGeneration = null, serverUptimeSeconds = null, scheduled = false, now = Date.now(), thresholds = {} } = {}) {
  const th = { ...FRESHNESS_DEFAULTS, ...thresholds };
  const reasons = [];
  const warnings = [];
  const indexAgeSeconds = ageSeconds(builtAt, now);
  const sinceEnd = buildStatus ? ageSeconds(buildStatus.lastRunAt, now) : null;
  const sinceStart = buildStatus ? ageSeconds(buildStatus.lastStartAt, now) : null;
  // A run is "running" when its start is more recent than the last run end.
  const running = sinceStart !== null && (sinceEnd === null || sinceStart < sinceEnd);
  const builderSilenceSeconds = [sinceEnd, sinceStart].filter((v) => v !== null).reduce((a, b) => Math.min(a, b), Infinity);
  const sinceSuccess = buildStatus ? ageSeconds(buildStatus.lastSuccessAt, now) : null;
  const consecutiveFailures = num(buildStatus?.consecutiveFailures) || 0;
  const pendingChanges = pending ? Math.max(0, Number(pending.pendingCount) || 0) : 0;
  const oldestPendingAgeSeconds = pending?.oldestPendingTs
    ? Math.max(0, Math.round((now - Number(pending.oldestPendingTs)) / 1000))
    : null;

  // A missing build-status.json means the builder never recorded a run (e.g. the unit fails before
  // Node starts). Without this check nothing would report that case.
  if (scheduled && !buildStatus && serverUptimeSeconds !== null && serverUptimeSeconds > th.maxMissingStatusSeconds) {
    reasons.push({
      code: 'build-status-missing',
      text: `build-status.json is missing or unreadable although the server has been up for ${fmtDuration(serverUptimeSeconds)} (the index unit does not start or does not write a status).`
    });
  }
  const consecutivePruneFailures = num(buildStatus?.consecutivePruneFailures) || 0;
  if (consecutivePruneFailures >= th.maxPruneFailures) {
    warnings.push({
      code: 'prune-failing',
      text: `Pruning the embedding cache has failed ${consecutivePruneFailures} times in a row (${clean(buildStatus.prune?.error, 80) || 'error'}). The index is current, the cache keeps growing.`
    });
  }
  if (consecutiveFailures >= th.maxConsecutiveFailures) {
    reasons.push({
      code: 'build-failing',
      text: `The index build has failed ${consecutiveFailures} times in a row since ${clean(buildStatus.firstFailureAt, 40) || 'unknown'} (${clean(buildStatus.lastError?.code, 80) || 'error'}).`
    });
  }
  if (buildStatus && running && sinceStart > th.maxBuildRunSeconds) {
    reasons.push({
      code: 'build-hanging',
      text: `An index run has been going for ${fmtDuration(sinceStart)} without an end (it hangs or was killed).`
    });
  } else if (scheduled && buildStatus && !running && Number.isFinite(builderSilenceSeconds) && builderSilenceSeconds > th.maxBuilderSilenceSeconds) {
    reasons.push({
      code: 'builder-silent',
      text: `No index run for ${fmtDuration(builderSilenceSeconds)} (timer or unit stopped).`
    });
  }
  // Report only when no more specific reason applies (failure streak, hanging or still running build).
  if (scheduled && buildStatus && reasons.length === 0 && !running && sinceSuccess !== null && sinceSuccess > th.maxNoSuccessSeconds) {
    reasons.push({
      code: 'no-success',
      text: `No successful index run for ${fmtDuration(sinceSuccess)} (last status: ${clean(buildStatus.lastStatus, 20) || 'unknown'}).`
    });
  }
  if (buildStatus?.generation && loadedGeneration && buildStatus.generation !== loadedGeneration
      && buildStatus.lastStatus !== 'failed' && ageSeconds(buildStatus.lastBuildAt, now) > th.maxUnloadedGenerationSeconds) {
    reasons.push({
      code: 'generation-not-loaded',
      text: `The server has not loaded the built generation for ${fmtDuration(ageSeconds(buildStatus.lastBuildAt, now))}.`
    });
  }
  // In normal operation a change waits until the end of the next run that starts after it. With long
  // runs (an hour under disk load) plus the pause between runs that can exceed 2 hours, which is not a
  // finding. The index is stale only when a successful run started AFTER the change and the change is
  // still missing. Stopped, hanging and failing runs are reported by the other reasons.
  const successStartMs = buildStatus?.lastSuccessStartAt ? Date.parse(buildStatus.lastSuccessStartAt) : NaN;
  const lastBuildSeconds = Math.min(Math.max(0, num(buildStatus?.lastBuildMs) || 0) / 1000, th.maxBuildRunSeconds);
  const pendingMissed = Number.isFinite(successStartMs)
    ? Number(pending?.oldestPendingTs) < successStartMs
    // Status file without the start time of the successful run (written by an older version):
    // 2 run durations plus 30 minutes. Without any status file this reason does not apply.
    : Boolean(buildStatus) && oldestPendingAgeSeconds !== null && oldestPendingAgeSeconds > 2 * lastBuildSeconds + 30 * 60;
  if (pendingChanges > 0 && oldestPendingAgeSeconds !== null && oldestPendingAgeSeconds > th.maxPendingAgeSeconds && pendingMissed) {
    reasons.push({
      code: 'changes-pending',
      text: `${pendingChanges} memory changes have been waiting for the index for ${fmtDuration(oldestPendingAgeSeconds)}.`
    });
  }

  const stale = reasons.length > 0;
  return {
    stale,
    reasons,
    warnings,
    summary: stale
      ? `Search index is stale (built ${clean(builtAt, 40) || 'unknown'}): ${reasons.map((r) => r.text).join(' ')}`
      : null,
    indexBuiltAt: isoOrNull(builtAt),
    indexAgeSeconds,
    indexedSeq: Number(indexedSeq) || 0,
    canonicalSeq: pending ? Number(pending.maxSeq) || 0 : null,
    pendingChanges,
    oldestPendingAgeSeconds,
    build: buildStatus
      ? {
          lastStartAt: isoOrNull(buildStatus.lastStartAt),
          running,
          lastRunAt: isoOrNull(buildStatus.lastRunAt),
          lastStatus: clean(buildStatus.lastStatus, 20),
          lastSuccessAt: isoOrNull(buildStatus.lastSuccessAt),
          lastSuccessStartAt: isoOrNull(buildStatus.lastSuccessStartAt),
          lastBuildAt: isoOrNull(buildStatus.lastBuildAt),
          consecutiveFailures,
          firstFailureAt: isoOrNull(buildStatus.firstFailureAt),
          lastError: buildStatus.lastError
            ? { code: clean(buildStatus.lastError.code, 80), message: clean(buildStatus.lastError.message, 300) }
            : null,
          prune: buildStatus.prune
            ? { status: clean(buildStatus.prune.status, 20), pruned: num(buildStatus.prune.pruned) || 0, ...(buildStatus.prune.error ? { error: clean(buildStatus.prune.error, 200) } : {}) }
            : null,
          consecutivePruneFailures,
          lastBuildMs: typeof buildStatus.lastBuildMs === 'number' && Number.isFinite(buildStatus.lastBuildMs) ? buildStatus.lastBuildMs : null,
          phaseMs: cleanPhaseMs(buildStatus.phaseMs)
        }
      : null
  };
}
