'use strict';
(()=>{
  const {missions,phases,verdicts,start,replay,advance,grade,load,limit}=Atelier;
  const {icon,logo,bench}=Art;
  const $=q=>document.querySelector(q);
  const el=$('#main'), dlg=$('#dialog'), file=$('#file');
  const memory=new Map();
  let active='', place='home', mode='all', incoming=null, serial=0, timer;
  const mission=id=>missions.find(m=>m.id===id);
  const num=id=>'0'+(missions.findIndex(m=>m.id===id)+1);
  const status=id=>memory.has(id)?replay(memory.get(id)).phase:'new';
  const saveButton=()=>'<button class="btn" data-action="save">'+icon('down')+'Sauvegarder</button>';
  const svgBadge=m=>'<span class="symbol '+m.color+'">'+icon(m.icon)+'</span>';
  const phaseBadge=id=>{
    const current=status(id);
    return '<span class="badge '+current+'">'+(current==='new'?'À faire':current==='done'?'Terminée':phases[current])+'</span>';
  };
  const pageLink=(key,title,symbol)=>'<button data-nav="'+key+'" aria-pressed="'+(place===key||(place==='run'&&key==='home'))+'">'+icon(symbol)+title+'</button>';
  const proofIds=a=>a.map(i=>'P0'+(i+1)).join(' et ');
  const deviceIds=(m,a)=>a.map(i=>m.devices[i][0]).join(' et ');
  const line=(n,t)=>'<p class="meta">MISSION '+n+' &nbsp; / &nbsp; '+t+'</p>';
  const item=(m,i)=>m.devices[i];
  const art=bench();

  function notify(s){
    clearTimeout(timer);
    $('#toast').textContent=s;
    $('#toast').hidden=!s;
    if(s)timer=setTimeout(()=>notify(''),4400);
  }
  function dialog(title,content){
    if(dlg.open)dlg.close();
    dlg.innerHTML='<header><h2 id="modal-heading">'+title+'</h2><button class="small" aria-label="Fermer" data-action="cancel">'+icon('close')+'</button></header>'+content;
    dlg.showModal();
  }
  function help(){
    dialog('Guide de l’exercice',
      '<p>Seul ou en équipe, entraînez-vous sur quatre scénarios fictifs. L’application n’interagit avec aucun équipement réel.</p>'+
      '<h3>Passer le relais</h3><p>La Red Team documente l’écart. Une fois sa conclusion figée, utilisez <b>Sauvegarder</b>. La Blue Team choisit <b>Reprendre</b> sur son appareil, applique une correction simulée puis rejoue les deux cas.</p>'+
      '<p>La fermeture de cette page efface les missions en mémoire. Chaque fichier JSON contient une seule mission. Les choix sont revalidés à l’ouverture. Aucun fichier ne sert de certificat d’identité ou de résultat inviolable.</p>'+
      '<h3>Barème sur 100</h3><p>Mandat du premier coup, 10 points. Deux pièces probantes, 10 points chacune. Conclusion, 20 points. Remédiation, 25 points. Verdict de contre-audit, 25 points.</p>'+
      '<p>Le score mesure votre raisonnement. Un contre-audit qui échoue peut être correctement interprété. Le corrigé reste accessible dans les fichiers du laboratoire.</p>'+
      '<button class="btn solid" data-action="cancel">Compris</button>');
  }
  function head(){
    $('#head').innerHTML='<div class="wrap top"><button class="brand" data-nav="home">'+logo+'IoTBreaker<span>Lab</span></button><nav aria-label="Sections">'+
      pageLink('home','Missions','grid')+pageLink('devices','Équipements','cpu')+pageLink('reports','Rapports','file')+
      '</nav><div class="actions"><button class="small" data-action="help" aria-label="Aide">'+icon('info')+'</button>'+
      '<button class="btn resume" data-action="load" title="Reprendre une session JSON">'+icon('up')+'Reprendre</button></div></div>';
  }
  function completed(){return missions.filter(m=>status(m.id)==='done');}
  function home(){
    const total=completed().length;
    const ongoing=missions.find(m=>memory.has(m.id)&&status(m.id)!=='done');
    const next=ongoing||missions.find(m=>!memory.has(m.id));
    const list=missions.filter(m=>mode==='all'||(mode==='done'?status(m.id)==='done':status(m.id)!=='done'));
    return '<section class="hero"><div class="copy"><div class="local"><i></i> Simulation hors ligne</div>'+
      '<h1>Du constat au <span>contre-audit</span></h1>'+
      '<p>Examinez les preuves, choisissez une correction et vérifiez son effet sur des équipements IoT fictifs.</p>'+
      (next?'<button class="btn mint" data-mission="'+next.id+'">'+(ongoing?'Continuer la mission':'Démarrer une mission')+icon('go')+'</button>':
        '<button class="btn mint" data-nav="reports">Voir les résultats'+icon('go')+'</button>')+
      '</div>'+art+'</section>'+
      '<header class="listing"><div><h2>Missions d’entraînement</h2><p>'+total+' sur 4 terminées · 12 équipements virtuels</p></div>'+
      '<div class="switch">'+[['all','Toutes'],['active','À terminer'],['done','Terminées']].map(([key,l])=>'<button aria-pressed="'+(mode===key)+'" data-filter="'+key+'">'+l+'</button>').join('')+'</div></header>'+
      '<div class="cards">'+list.map(m=>'<button class="card" data-mission="'+m.id+'"><span class="row">'+svgBadge(m)+phaseBadge(m.id)+'</span>'+
        '<span class="meta">MISSION '+num(m.id)+' &nbsp; / &nbsp; '+m.type+'</span><strong>'+m.name+'</strong>'+
        '<span class="description">'+m.intro+'</span><span class="cardBottom">'+icon('clock')+m.time+' min<span>·</span>'+m.level+icon('go')+'</span></button>').join('')+'</div>'+
      (!list.length?'<div class="panel empty"><p>Aucune mission pour ce filtre.</p><button class="link" data-filter="all">Voir les quatre missions</button></div>':'');
  }
  function devices(){
    return '<h1>Équipements virtuels</h1><p class="sub">Pour chaque mission, deux équipements sont inclus dans le mandat et un reste hors périmètre.</p><div class="groups">'+missions.map(m=>
      '<article class="panel"><div class="row">'+svgBadge(m)+'<h2>'+m.name+'</h2></div>'+m.devices.map(([id,n,k,desc],i)=>
        '<div class="device">'+icon(k)+'<div><b>'+n+' · '+id+'</b><p>'+desc+'</p></div><span class="badge '+(m.scope.includes(i)?'done':'red')+'">'+
        (m.scope.includes(i)?'Inclus':'Exclu')+'</span></div>').join('')+'<button class="link" data-mission="'+m.id+'">Ouvrir la mission '+icon('go')+'</button></article>'
    ).join('')+'</div>';
  }
  function reports(){
    const done=completed();
    const results=done.map(m=>grade(memory.get(m.id)));
    const mean=results.length?Math.round(results.reduce((sum,g)=>sum+g.total,0)/results.length):0;
    const summary=results.length?'<div class="summary" aria-label="Bilan des missions terminées"><section><p>Note moyenne</p><b>'+mean+' / 100</b></section>'+
      Object.entries(verdicts).map(([v,label])=>'<section><p>'+label+'</p><b>'+results.filter(g=>g.expected===v).length+'</b></section>').join('')+'</div>':'';
    return '<h1>Rapports de mission</h1><p class="sub">Les résultats de cette page sont conservés en mémoire. Sauvegardez la mission pour la rouvrir ultérieurement.</p>'+
      summary+
      (done.length?done.map(m=>{
        const g=grade(memory.get(m.id));
        return '<article class="panel reportRow">'+svgBadge(m)+'<div><h2>'+m.name+'</h2><p>Résultat observé · '+verdicts[g.expected]+'</p></div>'+
          '<strong>'+g.total+' / 100</strong><button class="btn" data-mission="'+m.id+'">Voir le rapport '+icon('go')+'</button></article>';
      }).join(''):'<div class="panel empty">'+icon('file')+'<h2>Aucun rapport pour le moment</h2><p>Terminez un contre-audit pour obtenir le corrigé et le rapport technique.</p><button class="btn solid" data-nav="home">Voir les missions</button></div>');
  }

  function progress(s){
    const steps=Object.entries(phases), current=steps.findIndex(([k])=>k===s.phase);
    return '<ol class="steps">'+steps.map(([k,label],i)=>'<li class="'+(i<current?'past':i===current?'now':'future')+'"'+(i===current?' aria-current="step"':'')+'><span>'+
      (i<current?icon('tick'):i+1)+'</span>'+label+'</li>').join('')+'</ol>';
  }
  function choices(values,name,kind='radio'){
    return values.map((v,i)=>'<label class="choice"><input required type="'+kind+'" name="'+name+'" value="'+i+'"><span>'+v+'</span></label>').join('');
  }
  function buttons(text){
    return '<p role="alert" id="err"></p><button class="btn solid" type="submit">'+text+icon('go')+'</button>';
  }
  function brief(m){
    return '<aside class="panel"><div class="row">'+icon('shield')+'<h2>Cadre de mission</h2></div><p>'+m.goal+'</p>'+
      '<h3>Critère de réussite</h3><p>'+m.rule+'</p><h3>Mandat fictif</h3><p>'+m.owner+'<br>'+m.window+'</p>'+
      '<h3>Équipements inclus</h3>'+m.scope.map(i=>'<p class="asset">'+icon(item(m,i)[2])+item(m,i)[0]+' · '+item(m,i)[1]+'</p>').join('')+
      '<h3>Hors périmètre</h3><p>'+m.devices.find((_,i)=>!m.scope.includes(i))[0]+' · Toute action réelle est exclue.</p></aside>';
  }
  function evidence(m,select=false){
    return '<div class="evidence">'+m.evidence.map(([time,source,title,body],i)=>{
      const tag=select?'label':'div';
      return '<'+tag+' class="proof"><span class="by"><b>P0'+(i+1)+'</b>'+time+' · '+source+(select?'<input type="checkbox" name="proof" value="'+i+'">':'')+'</span>'+
        '<b>'+title+'</b><span>'+body+'</span></'+tag+'>';
    }).join('')+'</div>';
  }
  function scope(s){
    const m=s.mission;
    return '<h2>Valider le mandat</h2><p>'+m.intro+'</p>'+
      (s.refused?'<div class="message warn">Périmètre refusé. Consultez le mandat et rectifiez votre sélection. Les 10 points de périmètre ne sont plus disponibles.</div>':'')+
      '<form><fieldset><legend>Sélectionnez les deux équipements autorisés.</legend>'+
      m.devices.map(([id,n,k],i)=>'<label class="choice"><input type="checkbox" name="devices" value="'+i+'">'+icon(k)+'<span>'+id+' · '+n+'</span></label>').join('')+
      '</fieldset><label class="attest"><input type="checkbox" required name="confirm">Je m’engage à respecter le mandat fictif et à limiter l’exercice à cette simulation.</label>'+
      buttons('Valider le périmètre')+'</form>';
  }
  function red(s){
    const m=s.mission;
    return '<div class="role red">Red Team</div><h2>Documenter l’écart</h2><div class="message"><b>Signalement à vérifier</b><p>'+m.incident+'</p></div><form>'+
      '<fieldset><legend>'+m.challenge+'</legend>'+evidence(m,true)+'</fieldset>'+
      '<fieldset><legend>Quelle conclusion pouvez-vous étayer ?</legend>'+choices(m.claims,'claim')+'</fieldset>'+
      '<p class="hint">La conclusion sera figée avant le passage à la Blue Team.</p>'+buttons('Transmettre le constat')+'</form>';
  }
  function blue(s){
    const m=s.mission;
    return '<div class="role blue">Blue Team</div><h2>Choisir une remédiation</h2>'+
      '<div class="message"><b>Hypothèse transmise · '+proofIds(s.red.proof)+'</b><p>'+m.claims[s.red.claim]+'</p></div>'+
      '<details><summary>Relire les quatre pièces</summary><p>'+m.incident+'</p>'+evidence(m)+'</details>'+
      '<form><fieldset><legend>Quelle mesure proposez-vous de vérifier ?</legend>'+choices(m.fixes,'fix')+'</fieldset>'+
      '<p class="hint">Pour passer le relais, sauvegardez cette session et partagez le fichier avec votre binôme.</p>'+
      buttons('Simuler la correction')+'</form>';
  }
  function audit(s){
    const m=s.mission;
    return '<h2>Rejouer les deux contrôles</h2><div class="message"><b>Mesure retenue</b><p>'+m.fixes[s.blue]+'</p></div>'+
      m.samples.map((label,i)=>'<section class="sample"><header><b>'+label+'</b>'+
        (s.played.includes(i)?'<span class="badge done">Rejoué</span>':'<button class="btn" data-sample="'+i+'">'+icon('refresh')+'Rejouer</button>')+'</header>'+
        (s.played.includes(i)?'<p>'+m.outcomes[s.blue][i]+'</p>':'')+'</section>').join('')+
      (s.played.length===2?'<form><fieldset><legend>Quel verdict les deux résultats justifient-ils ?</legend>'+choices(Object.values(verdicts),'verdict')+'</fieldset>'+
        buttons('Clôturer et voir le corrigé')+'</form>':'<p class="hint">Le verdict sera disponible après les deux contrôles simulés.</p>');
  }

  function correction(run){
    const s=replay(run),m=s.mission,g=grade(run), observed=m.outcomes[s.blue];
    const answer=(i,title,given,expected,why)=>{
      const [,pts,max]=g.items[i];
      return '<section class="finding"><header><h3>'+title+'</h3><span class="badge '+(pts===max?'done':'red')+'">'+pts+' / '+max+'</span></header>'+
        '<p><b>Réponse retenue</b> · '+given+'</p>'+(pts===max?'':'<p><b>Attendu</b> · '+expected+'</p>')+
        '<p>'+why+'</p></section>';
    };
    return '<article class="panel report"><div class="printhead">IoTBreaker · Pentest Lab / Mission '+num(m.id)+' · '+m.name+' / Simulation fictive</div>'+
      '<header class="result"><div><div class="meta">SCORE PÉDAGOGIQUE</div><strong>'+g.total+' <small>/ 100</small></strong></div>'+
      '<div><div class="meta">RÉSULTAT DU CONTRE-AUDIT</div><h2>'+verdicts[g.expected]+'</h2></div></header>'+
      '<p>Ce score évalue les décisions de l’équipe. Il ne certifie pas la sécurité d’un système réel.</p>'+
      '<h2>1. Mandat et constat</h2><p>'+m.goal+' '+m.rule+'</p><p>'+m.owner+' · '+m.window+'</p>'+
      '<p><b>Signalement initial</b> · '+m.incident+'</p>'+
      answer(0,'Périmètre',s.refused?'Premier choix refusé · '+deviceIds(m,s.refused):deviceIds(m,s.scope),deviceIds(m,m.scope),
        'Mandat validé pour '+deviceIds(m,s.scope)+'. Aucune interaction réelle.')+
      answer(1,'Sélection des preuves',proofIds(s.red.proof),proofIds(m.proof),
        'Les quatre pièces sont reproduites ci-dessous pour la revue contradictoire.')+
      evidence(m)+answer(2,'Conclusion de la Red Team',m.claims[s.red.claim],m.claims[m.claim],m.why)+
      '<div class="retest"><div class="printhead">IoTBreaker · Pentest Lab / Mission '+num(m.id)+' · '+m.name+' / Simulation fictive</div>'+
      '<h2>2. Remédiation et contre-audit</h2>'+answer(3,'Mesure de la Blue Team',m.fixes[s.blue],m.fixes[m.fix],m.rationale)+
      '<h3>Observations après correction</h3>'+m.samples.map((label,i)=>'<section class="sample"><b>'+label+'</b><p>'+observed[i]+'</p></section>').join('')+
      answer(4,'Verdict',verdicts[s.verdict],verdicts[g.expected],observed[3])+
      '<div class="message"><b>Suite recommandée</b><p>'+(s.blue===m.fix?m.next:'Revoir la correction proposée avant de répéter les deux contrôles. '+m.rationale)+'</p></div>'+
      '<h3>Journal de l’exercice</h3><ol class="trail">'+(s.refused?'<li>Premier périmètre refusé.</li>':'')+
      '<li>Mandat accepté · '+deviceIds(m,s.scope)+'.</li><li>Constat transmis avec les références '+proofIds(s.red.proof)+'.</li>'+
      '<li>Remédiation simulée.</li>'+s.played.map(i=>'<li>Rejeu · '+m.samples[i]+'.</li>').join('')+
      '<li>Clôture pédagogique · '+g.total+' points sur 100.</li></ol></div></article>';
  }
  function exercise(){
    const run=memory.get(active),s=replay(run),m=s.mission,done=s.phase==='done';
    const panels={scope,red,blue,test:audit};
    return '<button class="link back" data-nav="home">'+icon('back')+'Missions</button><header class="runHead"><div>'+
      line(num(m.id),m.type)+'<h1>'+m.name+'</h1></div><div class="actions">'+saveButton()+
      (done?'<button class="btn solid" data-action="print">'+icon('print')+'Imprimer / PDF</button>':'')+'</div></header>'+progress(s)+
      (done?correction(run):'<div class="exercise">'+brief(m)+'<article class="panel work">'+panels[s.phase](s)+'</article></div>')+
      '<div class="row ending"><button class="link" data-action="restart">'+icon('refresh')+'Recommencer</button>'+
      (done?'<button class="link" data-nav="reports">Tous les rapports '+icon('go')+'</button>':'')+'</div>';
  }
  function render(reset=true){
    head();
    el.innerHTML=({home,devices,reports,run:exercise})[place]();
    if(reset){window.scrollTo(0,0);el.focus({preventScroll:true});}
  }
  function gotoMission(id){
    if(!memory.has(id))memory.set(id,start(id));
    active=id;place='run';render();
  }
  function commit(event){
    memory.set(active,advance(memory.get(active),event));
    render(event.kind!=='replay');
    if(event.kind==='replay') {
      const after=$('[data-sample]')||$('input[name=verdict]');
      after?.focus({preventScroll:true});
    }
  }
  function save(){
    const bytes=JSON.stringify(memory.get(active),null,2);
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([bytes],{type:'application/json'}));
    a.download='IoTBreaker-Lab-'+active+'-'+status(active)+'.json';
    a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);
    notify('Sauvegarde demandée pour cette mission uniquement.');
  }
  function restore(){
    const run=incoming;
    if(!run)return;
    memory.set(run.id,run);
    incoming=null;
    if(dlg.open)dlg.close();
    gotoMission(run.id);
    notify('Session rechargée et décisions vérifiées.');
  }
  file.onchange=async()=>{
    const chosen=file.files[0];file.value='';
    if(!chosen)return;
    const version=++serial;
    try{
      if(chosen.size>limit)throw Error();
      const session=load(new TextDecoder('utf-8',{fatal:true}).decode(await chosen.arrayBuffer()));
      if(version!==serial)return;
      incoming=session;
      if(memory.has(session.id)){
        dialog('Remplacer cette mission ?','<p>La session importée remplacera la mission « '+mission(session.id).name+' » en mémoire. Les autres exercices resteront intacts.</p>'+
        '<div class="actions"><button class="btn" data-action="cancel">Annuler</button><button class="btn solid" data-action="restore">Remplacer</button></div>');
      }else restore();
    }catch{notify('Fichier refusé. Sélectionnez une session JSON valide de 8 Kio maximum.');}
  };
  el.addEventListener('submit',e=>{
    e.preventDefault();
    const f=new FormData(e.target);
    const numbers=name=>f.getAll(name).map(Number);
    const action=status(active);
    const err=s=>{$('#err').textContent=s;};
    if(action==='scope'){
      const devices=numbers('devices'),s=replay(memory.get(active));
      if(devices.length!==2)return err('Sélectionnez exactement deux équipements.');
      if(s.refused&&devices.some(i=>!s.mission.scope.includes(i)))return err('Équipement exclu. Relisez le mandat pour corriger votre sélection.');
      commit({kind:'approve',devices,confirmed:f.has('confirm')});
    }else if(action==='red'){
      const proof=numbers('proof');
      if(proof.length!==2)return err('Sélectionnez exactement deux pièces.');
      commit({kind:'red',proof,claim:Number(f.get('claim'))});
    }else if(action==='blue')commit({kind:'blue',fix:Number(f.get('fix'))});
    else if(action==='test')commit({kind:'conclude',verdict:Object.keys(verdicts)[Number(f.get('verdict'))]});
  });
  dlg.addEventListener('cancel',()=>{incoming=null;});
  document.addEventListener('click',e=>{
    const b=e.target.closest('button');
    if(!b||b.type==='submit'&&b.form)return;
    const d=b.dataset;
    notify('');
    if(d.nav){place=d.nav;mode='all';render();return;}
    if(d.mission)return gotoMission(d.mission);
    if(d.filter){mode=d.filter;render(false);$('[data-filter="'+mode+'"]').focus({preventScroll:true});return;}
    if('sample' in d)return commit({kind:'replay',sample:Number(d.sample)});
    switch(d.action){
      case 'load':file.click();break;
      case 'save':save();break;
      case 'restore':restore();break;
      case 'help':help();break;
      case 'print':window.print();break;
      case 'cancel':incoming=null;dlg.close();break;
      case 'restart':dialog('Recommencer la mission ?','<p>Les réponses de cette mission seront effacées de la mémoire. Les fichiers déjà enregistrés resteront disponibles.</p>'+
        '<div class="actions"><button class="btn" data-action="cancel">Annuler</button><button class="btn solid" data-action="clear">Recommencer</button></div>');break;
      case 'clear':dlg.close();memory.delete(active);gotoMission(active);break;
    }
  });
  render();
})();
