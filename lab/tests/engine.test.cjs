'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {missions,verdicts,grade,replay,advance,start,load}=require('../engine.js');

function approve(m){return {kind:'approve',devices:m.scope,confirmed:true};}
const red=m=>({kind:'red',proof:m.proof,claim:m.claim});
const blue=m=>({kind:'blue',fix:m.fix});
const play=sample=>({kind:'replay',sample});
const end=verdict=>({kind:'conclude',verdict});
const act=(m,...events)=>events.reduce(advance,start(m.id));
const all=m=>[approve(m),red(m),blue(m),play(0),play(1),end(m.outcomes[m.fix][2])];

test('catalogue fermé et identifiants uniques pour les douze équipements',()=>{
  assert.equal(missions.length,4);
  assert.equal(new Set(missions.map(m=>m.id)).size,4);
  assert.equal(new Set(missions.flatMap(m=>m.devices.map(([id])=>id))).size,12);
  for(const m of missions) {
    assert.equal(m.devices.length,3);
    assert.equal(m.evidence.length,4);
    assert.equal(m.samples.length,2);
    assert.equal(m.outcomes.length,m.fixes.length);
    assert.equal(m.claims.length,3);
    assert.equal(m.fixes.length,3);
    for(const row of m.outcomes)assert.ok(verdicts[row[2]]);
  }
});

for(const m of missions){
  test(m.name+' · chaque étape peut être transmise sans perdre les choix',()=>{
    let run=start(m.id);
    for(const [i,event] of all(m).entries()){
      const old=JSON.stringify(run);
      const next=advance(run,event);
      assert.equal(JSON.stringify(run),old);
      run=load(JSON.stringify(next));
      assert.deepEqual(run,next);
      assert.equal(replay(run).phase,['red','blue','test','test','test','done'][i]);
    }
    assert.equal(grade(run).total,100);
    assert.throws(()=>advance(run,play(0)));
  });
}

test('barème sur toutes les combinaisons de preuves, décisions et verdicts',()=>{
  let paths=0;
  for(const m of missions){
    for(let i=0;i<4;i++)for(let j=i+1;j<4;j++)for(let claim=0;claim<3;claim++)
      for(let fix=0;fix<3;fix++)for(const verdict of Object.keys(verdicts)){
        const run=act(m,approve(m),{kind:'red',claim,proof:[i,j]},
          {kind:'blue',fix},play(1),play(0),end(verdict));
        const score=grade(run);
        const chosen=[i,j].filter(p=>m.proof.includes(p)).length;
        assert.equal(score.total,10+10*chosen+20*(claim===m.claim)+25*(fix===m.fix)+
          25*(verdict===m.outcomes[fix][2]));
        paths++;
      }
  }
  assert.equal(paths,648);
});

test('la qualité du verdict est indépendante du succès du correctif',()=>{
  const results=missions.map(m=>grade(act(m,...all(m))));
  assert.deepEqual(results.map(r=>r.expected),['pass','fail','unknown','pass']);
  assert.ok(results.every(g=>g.total===100));
});

test('une sélection hors mandat est bloquée, enregistrée puis rectifiable',()=>{
  const m=missions[0];
  const denied={kind:'approve',devices:[0,1],confirmed:true};
  const r=act(m,denied);
  assert.equal(replay(r).phase,'scope');
  assert.throws(()=>advance(r,red(m)));
  assert.throws(()=>advance(r,denied));
  assert.equal(grade(act(m,denied,...all(m))).total,90);
  assert.throws(()=>act(m,{...approve(m),confirmed:false}));
  assert.throws(()=>act(m,{...approve(m),devices:[0,0]}));
});

test('deux preuves distinctes et deux témoins sont obligatoires',()=>{
  const m=missions[0];
  assert.throws(()=>act(m,approve(m),{...red(m),proof:[0,0]}));
  assert.throws(()=>act(m,approve(m),{...red(m),proof:[0,4]}));
  const pending=act(m,approve(m),red(m),blue(m),play(1));
  assert.throws(()=>advance(pending,end('pass')));
  assert.throws(()=>advance(pending,play(1)));
  assert.throws(()=>grade(pending));
});

test('aucune identité, adresse ou note arbitraire dans une sauvegarde',()=>{
  const r=start(missions[0].id);
  for(const key of ['target','address','notes','score','name','__proto__']){
    assert.throws(()=>load(JSON.stringify({...r,[key]:'test'})));
  }
  for(const x of [null,1,{},[],{...r,schema:'other'},{...r,id:'autre'},{...r,events:[null]}])
    assert.throws(()=>load(JSON.stringify(x)));
  assert.throws(()=>load('{'));
  assert.throws(()=>load(' '.repeat(8193)+JSON.stringify(r)));
  assert.throws(()=>load('é'.repeat(5000)));
});

test('les imports ne peuvent sauter une étape ni ajouter un champ à une décision',()=>{
  const m=missions[2],events=all(m);
  const input=ev=>load(JSON.stringify({...start(m.id),events:ev}));
  for(let i=0;i<events.length;i++){
    const copy=events.slice();
    copy[i]={...copy[i],extra:true};
    assert.throws(()=>input(copy));
  }
  assert.throws(()=>input([blue(m)]));
  assert.throws(()=>input([...events,play(0)]));
  assert.throws(()=>input([...events.slice(0,-1),end('__proto__')]));
  assert.throws(()=>input([{kind:'other'}]));
});
