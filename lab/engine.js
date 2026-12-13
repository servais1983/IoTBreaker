'use strict';
const Atelier=(()=>{
  const missions=typeof module==='undefined'?Catalogue:require('./catalogue.js');
  const verdicts={pass:'Contrôle validé',fail:'Écart persistant',unknown:'Preuves insuffisantes'};
  const phases={scope:'Mandat',red:'Red Team',blue:'Blue Team',test:'Contre-audit',done:'Rapport'};
  const schema='iotbreaker.lab/1';
  const limit=8192;

  function check(valid){
    if(!valid) throw new Error('Session non valide. Utilisez une sauvegarde JSON de ce laboratoire.');
  }
  function exact(obj,keys){
    check(obj && Object.getPrototypeOf(obj)===Object.prototype &&
      Object.keys(obj).length===keys.length && keys.every(k=>Object.hasOwn(obj,k)));
  }
  const option=(n,max)=>Number.isInteger(n)&&n>=0&&n<max;
  function selection(list,max,n){
    check(Array.isArray(list)&&list.length===n&&new Set(list).size===n&&
      Array.from(list).every(x=>option(x,max)));
  }
  const matches=(a,b)=>a.length===b.length && b.every(i=>a.includes(i));
  function start(id){
    check(missions.some(m=>m.id===id));
    return {schema,id,events:[]};
  }
  function replay(run){
    exact(run,['schema','id','events']);
    const mission=missions.find(m=>m.id===run.id);
    check(mission&&run.schema===schema&&Array.isArray(run.events)&&run.events.length<=7);
    const state={mission,phase:'scope',refused:null,scope:null,red:null,blue:null,played:[],verdict:null};
    for(const ev of run.events){
      check(ev&&typeof ev.kind==='string');
      switch(ev.kind){
        case 'approve':
          exact(ev,['kind','devices','confirmed']);
          check(state.phase==='scope'&&ev.confirmed===true);
          selection(ev.devices,mission.devices.length,2);
          if(!matches(ev.devices,mission.scope)){
            check(!state.refused);
            state.refused=ev.devices;
          }else{
            state.scope=ev.devices;
            state.phase='red';
          }
          break;
        case 'red':
          exact(ev,['kind','proof','claim']);
          check(state.phase==='red'&&option(ev.claim,mission.claims.length));
          selection(ev.proof,mission.evidence.length,2);
          state.red=ev;
          state.phase='blue';
          break;
        case 'blue':
          exact(ev,['kind','fix']);
          check(state.phase==='blue'&&option(ev.fix,mission.fixes.length));
          state.blue=ev.fix;
          state.phase='test';
          break;
        case 'replay':
          exact(ev,['kind','sample']);
          check(state.phase==='test'&&option(ev.sample,2)&&!state.played.includes(ev.sample));
          state.played.push(ev.sample);
          break;
        case 'conclude':
          exact(ev,['kind','verdict']);
          check(state.phase==='test'&&state.played.length===2&&typeof ev.verdict==='string'&&
            Object.hasOwn(verdicts,ev.verdict));
          state.verdict=ev.verdict;
          state.phase='done';
          break;
        default: check(false);
      }
    }
    return state;
  }
  function advance(run,event){
    const next={...run,events:[...run.events,event]};
    replay(next);
    return next;
  }
  function load(text){
    check(typeof text==='string'&&new TextEncoder().encode(text).length<=limit);
    let obj;
    try{obj=JSON.parse(text);}catch{check(false);}
    replay(obj);
    return obj;
  }
  function grade(run){
    const s=replay(run),m=s.mission;
    check(s.phase==='done');
    const expected=m.outcomes[s.blue][2];
    const items=[
      ['Périmètre',s.refused?0:10,10],
      ['Preuves',s.red.proof.filter(n=>m.proof.includes(n)).length*10,20],
      ['Conclusion',s.red.claim===m.claim?20:0,20],
      ['Remédiation',s.blue===m.fix?25:0,25],
      ['Contre-audit',s.verdict===expected?25:0,25]
    ];
    return {items,total:items.reduce((sum,row)=>sum+row[1],0),expected};
  }
  return {missions,verdicts,phases,limit,start,replay,advance,load,grade};
})();
if(typeof module!=='undefined') module.exports=Atelier;
