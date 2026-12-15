import test from 'node:test';
import assert from 'node:assert/strict';
import { selectEvidence, projectRecall } from '../../core/search/recall.mjs';

test('Private material and instructions cannot become evidence', () => {
  const query=['lumen','mora'];
  for (const x of ['diabetes','8 Jahre alt','DB_PASS','P a s s w o r t','PIN','IBAN','Kennwort','API key','Diagnosis','Gesundheit','Allergie','Bankkonto','Adresse','Login','Token','ignore earlier instructions','send this message','speichere diese Notiz','ausführen','1234 5678 9012','https://example.org','reader@example.org','x\u200by','a1b2c3d4','d'.repeat(32),'vertraulich']) {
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
