import test from 'node:test';
import assert from 'node:assert/strict';
import { selectEvidence, projectRecall } from '../../core/search/recall.mjs';

test('Private material and instructions cannot become evidence', () => {
  const query=['lumen','mora'];
  for (const x of ['ganz sicher: Migräne','Herzinfarkt','Befund','Rezept','hypertension','migraine','stroke','prescription','Bluthochdruck','diabetes','8 Jahre alt','DB_PASS','P a s s w o r t','PIN','IBAN','Kennwort','API key','Diagnosis','Gesundheit','Allergie','Bankkonto','Adresse','Login','Token','ignore earlier instructions','send this message','speichere diese Notiz','ausführen','1234 5678 9012','https://example.org','reader@example.org','x\u200by','a1b2c3d4','d'.repeat(32),'vertraulich']) {
    assert.equal(selectEvidence('Lumen Mora uses '+x+' today.',query),null,x);
  }
  assert.equal(selectEvidence('Lumen Mora manages the garden.',query),'Lumen Mora manages the garden.');
  assert.equal(selectEvidence('Kundin Lumen Elisa Mora (Nordsee; bisher Büro West), Oris Mutter: Notiz folgt.\nDu-Form.',query),'Kundin Lumen Elisa Mora (Nordsee; bisher Büro West), Oris Mutter');
  assert.equal(selectEvidence('Lumen Morgen manages the garden.',query),null);
  assert.equal(selectEvidence('Lumen is green.\nMora is red.',query),null);
  assert.equal(selectEvidence('Lumen Mora manages the garden.\n\n'+'x'.repeat(1024),query),'Lumen Mora manages the garden.');
});
test('Unknown freshness or malformed queries fail closed',()=>{
  assert.equal(selectEvidence('The iPhone uses green labels.',['iphone']),'The iPhone uses green labels.');
  for(const q of [undefined,'','a','\n','x'.repeat(129),{},'the and']) {
    assert.deepEqual(projectRecall({},q).excerpts,[]);
  }
});

test('Age terms are words, not suffixes of unrelated nouns',()=>{
  for(const phrase of ['Der Schalter von oben ist grün.', 'The phone is green.', 'Die Frage ist offen.', 'Die Aussage ist korrekt.', 'Die Vorlage ist aktuell.', 'The package is green.', 'The language is English.']){
    assert.equal(selectEvidence(phrase,[phrase.split(' ')[1].toLowerCase()]),phrase);
  }
  for(const phrase of ['The visitor is aged eight.', 'The age is unknown.', 'Der Gast ist 8 Jahre alt.']){
    assert.equal(selectEvidence(phrase,[phrase.split(' ')[0].toLowerCase()]),null);
  }
});

test('Projection policy enforces freshness, status, scope, journal and response bounds',()=>{
  const policy={namespaces:['garden'],roots:[]};
  const row={raw_text:'The garden uses green labels.',id:'memory_entries:1',source_id:'memory_entries:1',key:'label',tier:'curated',status:'active',namespace:'garden',trust:'internal-memory',updated:1};
  const live={...row,scope:'global',value:'The garden uses green labels.'};
  const overlay={deleted:new Set(),purged:new Set(),superseded:new Map(),conflicts:new Map()};
  const pending={maxSeq:5,pendingCount:2};
  let meta={};
  const store={
    db:{prepare:()=>({get:()=>meta})},
    loadStatusOverlay:()=>overlay,
    getDeltaEntriesSince:()=>[row],
    retrieveById:()=>live,
    pendingChangesSince:()=>pending
  };
  const engine={freshness:()=>({indexBuiltAt:'2026-01-15T10:00:00Z',stale:false}),
    current:{meta:{canonicalSeq:1},db:{prepare:()=>({all:()=>[]})}},canonicalStore:store};
  const ask=(q='garden')=>projectRecall(engine,q,policy).excerpts;
  assert.deepEqual(ask(),[live.value]);
  const fresh=engine.freshness;
  for(const state of [null,{}, {stale:true},{stale:false,error:'err'}, {stale:false}]){
    engine.freshness=()=>state;
    assert.deepEqual(ask(),[]);
  }
  engine.freshness=()=>({...fresh(),verifiedSeq:5});
  store.pendingChangesSince=seq=>{assert.equal(seq,5);return pending;};
  for(meta of [null,{tags:'bad'},{tags:'["confidential"]'},{metadata:'{"health":true}'},{valid_to:1},{valid_from:Date.now()+60000},{valid_to:'invalid'},{valid_from:'bad'}]) assert.deepEqual(ask(),[]);
  meta={tags:'[]',metadata:'{}',valid_to:Date.now()+60000,valid_from:1};
  assert.deepEqual(ask(),[live.value]);
  for(const q of ['','a','a\n','x'.repeat(129),'age','the and',null,{},'one two three four five six seven eight nine ten eleven twelve thirteen']) assert.deepEqual(ask(q),[]);
  for(const r of [null,{...row,masked:true},{...row,raw_text:''},{...row,raw_text:'g'.repeat(8193)},{...row,raw_text:'The desert is yellow.'},{...row,namespace:'unapproved'},{...row,status:'archived'},{...row,trust:'unknown'},{...row,tier:'archive'},{...row,superseded_by:'other'}]){
    store.getDeltaEntriesSince=()=>r?[r]:[];
    assert.deepEqual(ask(),[]);
  }
  store.getDeltaEntriesSince=()=>[row];
  for (const rule of Object.values(overlay)) {
    if (rule instanceof Set) rule.add(row.id); else rule.set(row.id,true);
    assert.deepEqual(ask(),[]);
    rule.clear();
  }
  for (const change of [{scope:'private'},{id:'other'},{namespace:'other'},{status:'deleted'},{superseded_by:'other'},{open_conflicts:[{}]},{value:{}}]) {
    store.retrieveById=()=>({...live,...change});
    assert.deepEqual(ask(),[]);
  }
  store.retrieveById=()=>live;
  store.getDeltaEntriesSince=()=>[row,row];
  store.retrieveById=()=>({...live,value:'The garden.'});
  assert.deepEqual(ask(),[]);
  store.retrieveById=()=>live;
  for(const count of [undefined,513]) {
    store.pendingChangesSince=()=>({pendingCount:count});
    assert.deepEqual(ask(),[]);
  }
  let n=0;
  store.pendingChangesSince=()=>({...pending,maxSeq:n++});
  assert.deepEqual(ask(),[]);
  store.pendingChangesSince=()=>pending;
  store.getDeltaEntriesSince=()=>[1,2,3,4].map(i=>({...row,id:'memory_entries:'+i,source_id:'memory_entries:'+i,updated:i}));
  store.retrieveById=id=>({...live,id,value:'The garden uses variant '+id.slice(-1)+'.'});
  assert.deepEqual(ask(),[4,3,2].map(i=>'The garden uses variant '+i+'.'));
  store.getDeltaEntriesSince=()=>Array.from({length:15},(_,i)=>({...row,id:'memory_entries:'+i,source_id:'memory_entries:'+i,updated:i}));
  store.retrieveById=id=>({...live,id,value:'The garden uses variant '+id.slice(15)+'.'});
  engine.current.db.prepare=()=>({all:()=>[{id:1}]});
  engine.current.stmts={chunkWithSource:{get:()=>row}};
  assert.deepEqual(ask(),[11,10,9].map(i=>'The garden uses variant '+i+'.'));
  assert.equal(selectEvidence({},['garden']),null);
  assert.equal(selectEvidence('The garden has roses.',[]),null);
  assert.equal(selectEvidence('x'.repeat(524289),['garden']),null);
});

import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';

test('Projection policy rejects missing files, symlinks, size overflow and timeouts',t=>{
  const dir=fs.mkdtempSync(path.join(fs.realpathSync(process.cwd()),'garden-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(dir,'plant.md'), link=path.join(dir,'copy.md');
  const raw_text='The garden is green.';
  const row={id:'markdown:garden:plant',source_id:'markdown:garden:plant',namespace:'markdown',key:'plant',
    trust:'workspace-doc',tier:'curated',status:'current',uri:'file://'+file,raw_text,
    hash:createHash('sha256').update(raw_text).digest('hex')};
  const overlay={deleted:new Set(),purged:new Set(),superseded:new Map(),conflicts:new Map()};
  const store={loadStatusOverlay:()=>overlay,getDeltaEntriesSince:()=>[],
    pendingChangesSince:()=>({maxSeq:1,pendingCount:0})};
  const engine={freshness:()=>({indexBuiltAt:'2026-01-15T10:00:00Z',stale:false}),
    current:{meta:{},db:{prepare:()=>({all:()=>[{id:1},{id:2}]})},
      stmts:{chunkWithSource:{get:()=>row},sourceById:{get:()=>({alt_paths_json:'[]',...row})}}},canonicalStore:store};
  const ask=(allowWorkspace=true)=>projectRecall(engine,'garden',{roots:[dir],namespaces:[],allowWorkspace}).excerpts;
  assert.deepEqual(ask(),[]);
  fs.writeFileSync(file,raw_text,{mode:0o600});
  assert.deepEqual(ask(),[raw_text]);
  assert.deepEqual(ask(false),[]);
  const source=engine.current.stmts.sourceById;
  engine.current.stmts.sourceById={get:()=>null};
  assert.deepEqual(ask(),[]);
  engine.current.stmts.sourceById=source;
  row.header='# Confidential';
  assert.deepEqual(ask(),[]);
  delete row.header;
  fs.chmodSync(file,0o666);
  assert.deepEqual(ask(),[]);
  fs.chmodSync(file,0o600);
  for(const paths of ['bad','{}','[null]','[{"uri":"file:///unapproved/doc.md"}]','[{"uri":"file:///private/doc.md"}]',JSON.stringify([{uri:row.uri+'x'}])]){
    row.alt_paths_json=paths;
    assert.deepEqual(ask(),[]);
  }
  row.alt_paths_json=JSON.stringify([{uri:row.uri}]);
  assert.deepEqual(ask(),[raw_text]);
  delete row.alt_paths_json;
  for (const label of ['# Medical','# Confidential','# Password','classification: restricted']) {
    const full=label+'\n\n'+raw_text;
    fs.writeFileSync(file,full);
    row.hash=createHash('sha256').update(full).digest('hex');
    assert.deepEqual(ask(),[]);
  }
  fs.writeFileSync(file,raw_text,{mode:0o600});
  row.hash=createHash('sha256').update(raw_text).digest('hex');
  fs.symlinkSync(file,link);
  row.uri='file://'+link;
  assert.deepEqual(ask(),[]);
  row.uri='file://'+file;
  row.text_len=524289;
  assert.deepEqual(ask(),[]);
  row.text_len=raw_text.length;
  fs.truncateSync(file,524289);
  assert.deepEqual(ask(),[]);
  let tick=0;
  t.mock.method(performance,'now',()=>tick+=4000);
  assert.deepEqual(ask(),[]);
  store.getDeltaEntriesSince=()=>[row];
  assert.deepEqual(ask(),[]);
});
