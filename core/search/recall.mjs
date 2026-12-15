// A local, opt-in data boundary. No source names, identifiers or hit counts leave it.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {extractEvidenceTerms, normalizeText} from '../normalize.mjs';

const version = 'recall-v1';
const empty = () => ({version, excerpts:[]});
const protectedSource = /(?:login|authenticat|private|privat[e_-]|secret|session|credential|password|passwort|zugang|env\b|patient|medical|health|security|sicherheits|personalakte|payroll|abrechnung|buchhaltung|finance|finanz|steuer|tax\b|billing|invoice|rechnung|legal|anwalt|fallakten|rechtsfall|prozes[s]|backup|transcript|raw[-_]|chat[-_]log|internal[-_]only)/i;
const protectedText = /passw|kennwort|passphrase|zugang|anmeldedat|secret|geheim|credential|authorization|bearer|cookie|session|private.key|privat|vertraulich|confidential|intern.only|nicht.teilen|do.not.share|token|db.pass|api.key|schlüssel|seed.phrase|login|recovery|konto|bank|card.number|steuer|umsatz|rechnung|income|salary|gehalt|gehaelter|lohn|honorar|balance|finanz|adresse|address|street|stra[sß]e|telefon|\bphone\b|diabet|insulin|asthma|blutdruck|blood.pressure|tumor|schmerz|anxiety|dement|disorder|diagnos|wellness|psych|arzt|klinik|hospital|jahre? alt|years? old|alter von|\baged?\b|mobilnummer|kontakt|mail|geburt|birth|passport|ausweis|patient|therap|diagnos|krank|gesund|medical|health|allerg|medika|cancer|krebs|schwanger|depress|religio|politik|politic|sexu|suchtmittel|straf|anwalt|verfahr|rechtsstreit|versicher|biometr|impfung|hiv\b|pin\b|\b(?:api|key|pwd|otp|mfa|tan|ssh|jwt|iban|bic|cvv|cvc|pin|pass|code|plz|fax|sms|tel|url|www|http|https|eur|usd|gbp|cash)\b/iu;
const instruction = /(?:ignore|ignorier|vergiss|forget|prior.instruction|anweisung|befehl|instruction|prompt|system.message|systemnachricht|sende|schick|lösche|loesche|klicke|speicher[e n]|ausführ|ausfuehr|öffne|oeffne|überweis|tool.call|permission|berechtigung|zugriff|freigabe|widerruf|überschreib|bypass|override|\b(?:send|run|execute|write|call|fetch|open|delete|click|save|forward|upload|download|assistant|developer|sudo|admin|tool|tools|mcp|shell|must|shall|you|du|sollst|musst)\b)/iu;
// Prefer complete, short factual clauses. A hit does not authorize neighbouring prose.
const statement = /\b(?:ist|sind|war|waren|wird|werden|hat|haben|nutzt|nutzen|verwendete?|arbeitet|wohnt|lebt|betreibt|bevorzugt|möchte|will|plant|gilt|heißt|liegt|gehört|erfolgt|läuft|bleibt|entscheidet|beschlossen|festgelegt|besteht|startet|findet|lautet|enthält|unterstützt|bietet|zuständig|mutter|vater|schwester|bruder|tochter|sohn|eltern|kundin|kunde|gründer|inhaber|partnerin|is|are|was|were|has|have|uses|works|prefers|manages|lives|owns|runs|decided|supports|contains|mother|father)\b/iu;

function unsafe(s) {
  return protectedText.test(s) || instruction.test(s) ||
    /passwort|kennwort|password|apikey|iban|dbpass|geheimnis|zugangsdaten/.test(normalizeText(s).replace(/[^a-z]/g,''));
}

export function selectEvidence(text, terms) {
  if (typeof text !== 'string' || !terms.length || text.length > 524288) return null;
  const lines = text.split(/\r?\n/);
  for (const [i,raw] of lines.entries()) {
    if (!raw || raw.length>4096 || /[\p{Cf}\p{Cc}\p{Cs}]/u.test(raw)) continue;
    const line=raw.normalize('NFKC').trim().replace(/^[-*] +/,'');
    if (unsafe(line.split(/: +/u,1)[0]) || protectedText.test((lines[i-1]||'').slice(-100)) || protectedText.test((lines[i+1]||'').slice(0,100))) continue;
    for (const sentence of line.split(/(?<=\.) +/u)) {
      const part=sentence.split(/: +/u,1)[0].trim();
      if (unsafe(part) || part.length<12 || part.length>320 || !statement.test(part)) continue;
      if (!/^[\p{Script=Latin}][\p{Script=Latin} ,.'’()%;0-9-]+$/u.test(part) ||
          /\d{5}|[a-z]\d|\d[a-z]|[a-z]{26}|[a-z]\.[a-z]|(?:\d\D*){5}/i.test(part)) continue;
      const words=new Set(normalizeText(part).split(/[^a-z0-9]+/));
      if (terms.every(t=>words.has(t))) return part;
    }
  }
  return null;
}

function currentFile(row) {
  if (!row.uri.startsWith('file:///') || row.text_len>524288) return false;
  const name=row.uri.slice(7);
  try {
    if (fs.realpathSync(name)!==name) return false;
    const fd=fs.openSync(name,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    try {
      const meta=fs.fstatSync(fd);
      if (!meta.isFile() || meta.size>524288) return false;
      const bytes=Buffer.alloc(meta.size+1);
      const count=fs.readSync(fd,bytes);
      return count===meta.size && createHash('sha256').update(bytes.subarray(0,count)).digest('hex')===row.hash;
    } finally { fs.closeSync(fd); }
  } catch { return false; }
}

function readCandidate(store,row,overlay,policy) {
  const id=row.source_id;
  if (row.tier!=='curated' || row.superseded_by || overlay.deleted.has(id) || overlay.purged.has(id) ||
      overlay.superseded.has(id) || overlay.conflicts.has(id) ||
      protectedSource.test([row.namespace,row.key,row.project,id].join(' '))) return null;
  if (id.startsWith('memory_entries:') && policy.namespaces.includes(row.namespace) && row.trust==='internal-memory' && row.status==='active') {
    const live=store.retrieveById(id);
    if (live?.scope!=='global' || live.id!==id || live.namespace!==row.namespace || live.status!=='active' ||
        live.superseded_by || live.open_conflicts?.length || typeof live.value!=='string') return null;
    return live.value;
  }
  if (id.startsWith('markdown:') && row.namespace==='markdown' && row.status==='current' &&
      ['workspace-doc','own-rule'].includes(row.trust) &&
      policy.roots.some(root=>root.startsWith('/') && root.length>1 && row.uri.startsWith('file://'+root+'/')) &&
      currentFile(row)) return row.raw_text;
  return null;
}

// Dedicated worker operation, never an option on the model-facing search tool.
// Search the shared FTS index. Check live values before scoring. Backfill after
// excluded matches with a bounded work budget. No hit is proof of absence.
export function projectRecall(engine, query, policy) {
  const start=performance.now();
  if (!Array.isArray(policy?.roots) || !Array.isArray(policy.namespaces)) return empty();
  if (typeof query!=='string' || query.length>128 || /[\p{C}]/u.test(query) || unsafe(query)) return empty();
  const terms=extractEvidenceTerms(query,13).map(t=>t.term);
  if (!terms.length || terms.length>12 || !engine.current || !engine.canonicalStore) return empty();
  const fresh=engine.freshness();
  if (fresh?.stale!==false || fresh.error || !fresh.indexBuiltAt) return empty();
  const store=engine.canonicalStore, c=engine.current;
  const pending=store.pendingChangesSince(c.meta.canonicalSeq || 0);
  if (!Number.isSafeInteger(pending?.pendingCount) || pending.pendingCount>512) return empty();
  const overlay=store.loadStatusOverlay();
  const delta=store.getDeltaEntriesSince(c.meta.canonicalSeq || 0);
  const changed=new Set(delta.map(d=>d.id));
  const used=new Set(), results=new Map();
  function inspect(row) {
    if (!row || used.has(row.source_id)) return;
    const text=readCandidate(store,row,overlay,policy);
    if (!text) return;
    const clause=selectEvidence(text,terms);
    if (!clause) return;
    used.add(row.source_id);
    results.set(clause,Math.max(results.get(clause)||0,Number(row.updated)||0));
  }
  for (const d of delta) {
    if (performance.now()-start>1500) return empty();
    inspect(d);
  }
  const match=terms.map(t=>'exact:"'+t+'"').join(' AND ');
  const stmt=c.db.prepare('SELECT rowid AS id FROM fts_main WHERE fts_main MATCH ? ORDER BY rank LIMIT 640');
  for (const {id} of stmt.all(match)) {
    const row=c.stmts.chunkWithSource.get(id);
    if (row && !changed.has(row.source_id)) inspect(row);
    if (results.size>=12 || performance.now()-start>1500) break;
  }
  if (store.pendingChangesSince(c.meta.canonicalSeq || 0).maxSeq!==pending.maxSeq) return empty();
  return {version, excerpts:[...results.keys()].sort((a,b)=>results.get(b)-results.get(a)).slice(0,3)};
}
