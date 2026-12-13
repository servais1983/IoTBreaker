'use strict';
const Art=(()=>{
  const paths={
    leaf:'M18 16c5-5 3-13 3-13S12 2 6 8a7 7 0 0 0 10 10ZM3 21 15 9M9 15h5',
    box:'M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5M12 12v10M8 4.5l9 5',
    snow:'M12 2v20M3 7l18 10M3 17 21 7M9 4l3 3 3-3M9 20l3-3 3 3M3 11l4-1-1-4M18 18l-1-4 4-1M3 13l4 1-1 4M18 6l-1 4 4 1',
    lamp:'M9 18h6M10 22h4M9 15c0-3-4-3-4-8a7 7 0 0 1 14 0c0 5-4 5-4 8ZM12 15v-5l2-2M12 10l-2-2',
    grid:'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
    cpu:'M5 5h14v14H5zM9 9h6v6H9zM8 2v3M16 2v3M2 8h3M2 16h3M19 8h3M19 16h3M8 19v3M16 19v3',
    file:'M6 2h8l5 5v15H5V2ZM14 2v6h5M9 12h6M9 16h5',
    lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
    shield:'M12 2 3 6v6q0 7 9 10 9-3 9-10V6zM8 12l3 3 5-6',
    clock:'M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18M12 7v5l3 2',
    plus:'M4 12h16M12 4v16', go:'M4 12h16M14 6l6 6-6 6',back:'M20 12H4M10 6l-6 6 6 6',
    right:'m9 6 6 6-6 6',close:'M5 5l14 14M5 19 19 5',tick:'m4 12 5 5L20 6',
    up:'M12 16V3M7 8l5-5 5 5M4 14v6h16v-6',
    down:'M12 3v13M7 11l5 5 5-5M4 15v6h16v-6',
    sensor:'M12 13a2 2 0 1 0 0-4 2 2 0 1 0 0 4M12 14v8M7 6q-5 5 0 10M17 6q5 5 0 10M4 3q-8 8 0 16M20 3q8 8 0 16',
    screen:'M2 4h20v13H2zM12 17v4M8 21h8M5 11h3l2-3 3 5 2-3h4',
    bell:'M4 17h16q-2-2-2-8a6 6 0 0 0-12 0q0 6-2 8M10 20q2 3 4 0',
    layers:'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
    drop:'M12 2Q5 11 5 15a7 7 0 0 0 14 0Q19 11 12 2M8 15q0 2 2 3',
    refresh:'M3 10a9 9 0 1 1 2 8M3 4v6h6', info:'M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20M12 11v5M12 7v.2',
    print:'M6 9V3h12v6M6 17H2V9h20v8h-4M6 14h12v7H6zM18 11h.2'
  };
  const icon=k=>'<svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="'+paths[k]+'"/></svg>';
  const logo='<svg class="logo" aria-hidden="true" viewBox="0 0 42 46"><path fill="#123344" d="M21 0 41 11v24L21 46 1 35V11Z"/><path stroke="#70ebc5" d="M11 17 21 11 31 17V29L21 35 11 29ZM11 17l10 6 10-6M21 23v12" fill="none" stroke-width="2.3"/><circle cx="21" cy="23" r="3" fill="white"/></svg>';
  // Isometric illustration of a closed test bench. All coordinates are decorative.
  function bench(){
    let grid='',pins='',vents='',tracks='',nodes='';
    for(let i=-16;i<=16;i++){
      grid+='<path d="M'+(220+i*42)+' -15l625 335M'+(220+i*42)+' -15l-625 335"/>';
    }
    for(let i=0;i<9;i++){
      const x=171+i*11,y=170+i*5.7;
      pins+='<path d="M'+x+' '+y+'v8l-18 10v5M'+(413-i*11)+' '+y+'v8l18 10v5"/>';
    }
    for(let i=0;i<7;i++)vents+='<path d="M'+(66+7*i)+' '+(121+i*3.6)+'v12"/>';
    const centers=[[99,101],[472,190],[420,67],[145,225]];
    centers.forEach(([x,y],i)=>{
      const dx=x<285?1:-1, dy=y<145?1:-1;
      tracks+='<path d="M'+x+' '+y+'v18l'+(dx*54)+' '+(dy*28)+'h'+(58*dx)+'l'+(dx*60)+' '+(dy*32)+'"/>';
      nodes+='<g transform="translate('+x+' '+y+')"><path d="M-50 2 0-23 50 2v26L0 54-50 28Z" fill="#133c4c" stroke="#55a5ac"/><path d="M-50 2 0-23 50 2 0 28Z" fill="#275b68" stroke="#8acaca"/><path d="M0 28v26M50 10 0 36-50 10" stroke="#558d95" fill="none"/><circle cx="33" cy="26" r="3" fill="#83f4bc"/>';
      if(i===0)nodes+='<path d="M-9 4h20M0 7v-42M-9-44q-10 10 0 19M9-44q10 10 0 19M-16-51q-17 17 0 33M16-51q17 17 0 33" stroke="#87f1d8" stroke-width="3" fill="none"/><circle cy="-34" r="4" fill="white"/>';
      if(i===1)nodes+='<path d="M-15-56 34-32v40l-49-25ZM-23 3l20-11 21 12-20 11Z" fill="#112d3b" stroke="#7edcc9" stroke-width="2"/><path d="M-8-30l8 4 5-7 6 17 6-9 10 5" fill="none" stroke="#7effc5" stroke-width="2"/>';
      if(i===2)nodes+='<g transform="translate(0,-12)"><path d="M-29-6 0-21 29-6v15L0 24-29 9Z" fill="#28505a" stroke="#85c8c0"/><path d="M-29-6 0 9 29-6M0 9v15" fill="none" stroke="#75ccb9"/><circle cx="17" cy="8" r="3" fill="#aafed8"/></g>';
      if(i===3)nodes+='<ellipse rx="23" ry="12" cy="2" fill="#133246" stroke="#73ebd2" stroke-width="2"/><ellipse rx="13" ry="7" cy="2" fill="#72efbb"/>';
      nodes+='</g>';
    });
    return `<svg aria-hidden="true" class="bench" viewBox="0 0 570 302">
    <defs>
      <radialGradient id="glow"><stop stop-color="#35cca8" stop-opacity=".42"/><stop offset="1" stop-color="#28ada8" stop-opacity="0"/></radialGradient>
      <linearGradient id="chip" x1="0" x2="1" y1="0" y2="1"><stop stop-color="#38847e"/><stop offset="1" stop-color="#144051"/></linearGradient>
      <linearGradient id="edge"><stop stop-color="#88f8cb"/><stop offset="1" stop-color="#49d6e0"/></linearGradient>
    </defs>
    <g stroke="#76dad5" stroke-opacity=".15" stroke-width=".8">${grid}</g>
    <ellipse cx="288" cy="165" rx="270" ry="144" fill="url(#glow)"/>
    <g stroke="#56daba" fill="none" stroke-width="2">${tracks}</g>
    <g stroke="#c1ffdb" fill="none" stroke-width="3" stroke-dasharray="4 32" class="flow">${tracks}</g>
    ${nodes}<g stroke="#75cbc7" stroke-width="4" fill="none">${pins}</g>
    <path d="M163 145 291 78 421 145v32L291 244 163 177Z" fill="#102b3b" stroke="#559697"/>
    <path d="M163 162 291 229 421 162" fill="none" stroke="#63d2b7" stroke-width="3"/>
    <path d="M163 145 291 78 421 145 291 212Z" fill="#215661" stroke="#8de3c7" stroke-width="2"/>
    <path d="M183 118 291 62 400 118v36L291 210 183 154Z" fill="#12393f" stroke="#42a591"/>
    <path d="M183 118 291 62 400 118 291 174Z" fill="url(#chip)" stroke="url(#edge)" stroke-width="2"/>
    <path d="M184 136 291 191 400 136M291 174v36" stroke="#53e7bf" fill="none"/>
    <g stroke="#60aaac" stroke-width="2">${vents}</g>
    <path d="M291 49 336 63v38q0 29-45 47-45-18-45-47V63Z" fill="#123b47" fill-opacity=".92" stroke="#76f9ca" stroke-width="3"/>
    <path d="M291 59 327 70v29q0 23-36 39-36-16-36-39V70Z" fill="#52d1af" fill-opacity=".18" stroke="#66c9ac"/>
    <path d="m274 97 12 11 23-26" fill="none" stroke="#b3ffdb" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>`;
  }
  return {icon,logo,bench};
})();
