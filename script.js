// ===== helpers =====
const $ = (s, r=document)=>r.querySelector(s);
const $$ = (s, r=document)=>[...r.querySelectorAll(s)];
const clamp=(v,min,max)=>Math.max(min,Math.min(max,v));
const rand=(a,b)=>Math.random()*(b-a)+a|0;

const toast = (msg)=>{
  const t = $('#toast'); t.textContent = msg;
  t.classList.add('show'); setTimeout(()=>t.classList.remove('show'), 1500);
};

// ===== base state =====
const base = {
  coins: 20, rating: 0,
  player: { lvl:1, xp:0, xpMax:50, pow:5, sta:5, spd:5, class:'Новичок', energy:0, stamina:100 },
  shop: [
    { key:'pow', name:'Гантели', desc:'+1 к Силе', cost:10, inc:1 },
    { key:'sta', name:'Кардио', desc:'+1 к Выносливости', cost:10, inc:1 },
    { key:'spd', name:'Реакция', desc:'+1 к Реакции', cost:10, inc:1 },
  ],
  opponent: { lvl:1, pow:5, sta:5, spd:5, title:'Претендент', diff:1.0 }
};

let G = JSON.parse(localStorage.getItem('awt_save_v2')||'null') || structuredClone(base);
const save=()=>localStorage.setItem('awt_save_v2', JSON.stringify(G));

// ===== UI refs =====
const u = {
  coins: $('#coins'), rating: $('#rating'),
  p:{ lvl:$('#pLvl'), xp:$('#pXp'), xpMax:$('#pXpMax'),
      pow:$('#pPow'), powV:$('#pPowV'),
      sta:$('#pSta'), staV:$('#pStaV'),
      spd:$('#pSpd'), spdV:$('#pSpdV'),
      badge:$('#pClass')},
  o:{ title:$('#oTitle'), lvl:$('#oLvl'),
      pow:$('#oPow'), powV:$('#oPowV'),
      sta:$('#oSta'), staV:$('#oStaV'),
      spd:$('#oSpd'), spdV:$('#oSpdV'),
      name:$('#oppName')},
  energy:$('#energy'), energyPct:$('#energyPct'),
  staminaF:$('#staminaF'), staminaPct:$('#staminaPct'),
  tug:$('#tug'), cursor:$('#cursor'), shopRows:$('#shopRows'),
  armL:$('#armL'), armR:$('#armR'),
  diffBtns: $$('button[data-diff]')
};

function render(){
  u.coins.textContent = G.coins|0;
  u.rating.textContent = G.rating|0;
  const P=G.player, O=G.opponent;
  u.p.lvl.textContent=P.lvl; u.p.xp.textContent=P.xp|0; u.p.xpMax.textContent=P.xpMax|0;
  u.p.pow.style.width=(P.pow*4)+'%'; u.p.powV.textContent=P.pow|0;
  u.p.sta.style.width=(P.sta*4)+'%'; u.p.staV.textContent=P.sta|0;
  u.p.spd.style.width=(P.spd*4)+'%'; u.p.spdV.textContent=P.spd|0;
  u.p.badge.textContent=P.class;

  u.o.title.textContent=O.title; u.o.name.textContent=O.title; u.o.lvl.textContent=O.lvl|0;
  u.o.pow.style.width=(O.pow*4)+'%'; u.o.powV.textContent=O.pow|0;
  u.o.sta.style.width=(O.sta*4)+'%'; u.o.staV.textContent=O.sta|0;
  u.o.spd.style.width=(O.spd*4)+'%'; u.o.spdV.textContent=O.spd|0;

  u.energy.style.width=clamp(P.energy,0,100)+'%'; u.energyPct.textContent=(P.energy|0)+'%';
  u.staminaF.style.width=clamp(P.stamina,0,100)+'%'; u.staminaPct.textContent=(P.stamina|0)+'%';

  // shop
  u.shopRows.innerHTML='';
  G.shop.forEach((it,i)=>{
    const row=document.createElement('div'); row.className='line';
    row.innerHTML=`<div>• <strong>${it.name}</strong> <span class="muted">${it.desc}</span></div>
                   <div><span class="chip">${it.cost}💰</span> <button data-buy="${i}">Купить</button></div>`;
    u.shopRows.appendChild(row);
  });

  save();
}

function addXP(v){
  const P=G.player; P.xp+=v;
  while(P.xp>=P.xpMax){
    P.xp-=P.xpMax; P.lvl++; P.pow++; P.sta++; P.spd++; P.xpMax=Math.round(P.xpMax*1.25);
    if(P.lvl===3) P.class='Любитель';
    if(P.lvl===6) P.class='Профи';
    if(P.lvl===10) P.class='Легенда';
    toast(`Новый уровень ${P.lvl}!`);
  }
}

function genOpponent(){
  const tier = 1 + Math.floor(G.rating/100);
  const baseStat = 4 + tier*2, spread = 2 + Math.floor(G.rating/40);
  G.opponent = {
    lvl: Math.max(1, tier + rand(0,2)),
    pow: Math.round((baseStat+rand(0,spread))*G.opponent.diff),
    sta: Math.round((baseStat+rand(0,spread))*G.opponent.diff),
    spd: Math.round((baseStat+rand(0,spread))*G.opponent.diff),
    title: ['Претендент','Бульдог','Титан','Кобра','Валькирия','Кранч'][rand(0,6)],
    diff: G.opponent.diff||1.0
  };
  render();
}

// ===== fight loop =====
let fighting=false, progress=0, lastT=0, burst=0, qte=Math.random(), qteDir=1;

function qteTick(dt){
  const spd = 0.25 + G.player.spd*0.015;
  qte += qteDir*spd*dt; if(qte>1){qte=1;qteDir=-1} if(qte<0){qte=0;qteDir=1}
}
function handleHit(){
  if(!fighting) return;
  const P=G.player; const dist=Math.abs(qte-0.5);
  const window=clamp(0.22 - P.spd*0.008, 0.06, 0.22);
  if(dist<window){
    const power=(window-dist)/window;
    burst += (20+P.pow*2)*power;
    P.energy=clamp(P.energy+8,0,100);
    wiggleArms(power);
  }
}
function wiggleArms(k){
  const a=2+k*6;
  u.armL.style.transform=`rotate(${a}deg)`;
  u.armR.style.transform=`scaleX(-1) rotate(${-a}deg)`;
  setTimeout(()=>{u.armL.style.transform='rotate(0deg)';u.armR.style.transform='scaleX(-1) rotate(0deg)'},120);
}

function fightStart(){
  if(fighting) return;
  fighting=true; progress=0; burst=0; qte=Math.random();
  G.player.stamina = clamp(G.player.stamina,20,100);
  $('#fight').textContent='⏹️ Стоп';
  loop(performance.now());
}
function fightStop(end=false){
  if(!fighting) return; fighting=false;
  $('#fight').textContent='▶️ Бой'; if(!end) toast('Бой остановлен');
}

function special(){
  if(!fighting) return; const P=G.player;
  if(P.energy<60){toast('Недостаточно энергии');return;}
  burst += 80 + P.pow*5; P.energy=0; toast('⚡ Рывок!');
}
function rest(){
  const P=G.player; if(G.coins<3){toast('Нужно 3 монеты');return;}
  G.coins-=3; P.stamina=clamp(P.stamina+40+P.sta*2,0,100); P.energy=clamp(P.energy+10,0,100);
  render(); toast('Восстановились');
}

function loop(t){
  if(!fighting) return;
  const dt=Math.min(0.033,(t-(lastT||t))/1000); lastT=t;

  const P=G.player, O=G.opponent;
  // стамина
  const drain = 4 + (P.pow+P.spd)*0.12;
  P.stamina = clamp(P.stamina - drain*dt*10/10, 0, 100);
  const pFat = 0.5 + (P.sta/20) + (P.stamina/150);
  const oFat = 0.5 + (O.sta/22);

  // сила
  const pForce=(P.pow*1.6+P.spd*0.7)*pFat;
  const oForce=(O.pow*1.6+O.spd*0.7)*oFat;

  // burst
  const b=burst*0.05; burst=Math.max(0,burst-b);

  // итог
  progress += ((pForce - oForce) + b) * dt * 1.4;
  progress = clamp(progress,-100,100);

  // энергия и qte
  P.energy = clamp(P.energy + (0.8 + P.spd*0.06)*dt*10/10, 0, 100);
  qteTick(dt);

  // UI
  const pct=(progress+100)/200; u.cursor.style.left=(pct*100)+'%';
  u.energy.style.width=P.energy+'%'; u.energyPct.textContent=(P.energy|0)+'%';
  u.staminaF.style.width=P.stamina+'%'; u.staminaPct.textContent=(P.stamina|0)+'%';

  if(progress>=100){ result(true); return; }
  if(progress<=-100 || P.stamina<=0){ result(false); return; }

  requestAnimationFrame(loop);
}

function result(win){
  fightStop(true);
  const P=G.player, O=G.opponent;
  if(win){
    const reward=8+O.lvl*2, xp=18+O.lvl*3;
    G.coins+=reward; G.rating+=10+Math.max(0,O.lvl-P.lvl)*2; addXP(xp);
    toast(`Победа! +${reward}💰, +${xp} XP`);
  }else{
    const xp=6+Math.max(1,O.lvl-P.lvl)*2; addXP(xp); G.rating=Math.max(0,G.rating-4);
    toast(`Поражение. +${xp} XP, рейтинг -4`);
  }
  P.stamina=clamp(P.stamina+20+P.sta,0,100);
  genOpponent(); render();
}

// ===== events =====
$('#fight').addEventListener('click', ()=>fighting?fightStop():fightStart());
$('#special').addEventListener('click', special);
$('#heal').addEventListener('click', rest);
$('#train').addEventListener('click', ()=>{
  if(G.coins<5){toast('Нужно 5 монет');return;}
  G.coins-=5; const keys=['pow','sta','spd']; const k=keys[rand(0,3)];
  G.player[k]+=1; G.player.stamina=clamp(G.player.stamina+10,0,100); addXP(8);
  toast(`Тренировка: +1 к ${k==='pow'?'силе':k==='sta'?'выносливости':'реакции'}`); render();
});
$('#reroll').addEventListener('click', ()=>{genOpponent();toast('Новый соперник');});
u.diffBtns.forEach(b=>b.addEventListener('click',()=>{
  u.diffBtns.forEach(x=>x.classList.remove('primary','danger'));
  b.classList.add(b.dataset.diff>1?'danger':'primary');
  G.opponent.diff=parseFloat(b.dataset.diff); genOpponent();
}));
u.shopRows.addEventListener('click',e=>{
  const btn=e.target.closest('button[data-buy]'); if(!btn) return;
  const it=G.shop[+btn.dataset.buy]; if(G.coins<it.cost){toast('Не хватает монет');return;}
  G.coins-=it.cost; G.player[it.key]+=it.inc; it.cost=Math.round(it.cost*1.35+2);
  render(); toast('Улучшение куплено');
});
u.tug.addEventListener('click', handleHit);
window.addEventListener('keydown',e=>{ if(e.code==='Space'){e.preventDefault();handleHit()} if(e.code==='Enter'){$('#fight').click()} });

$('#reset').addEventListener('click',()=>{ localStorage.removeItem('awt_save_v2'); G=structuredClone(base); genOpponent(); render(); toast('Сброс!') });

// ===== init =====
render(); genOpponent();