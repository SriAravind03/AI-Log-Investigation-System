'use strict';
const $ = sel => document.querySelector(sel);
const all = sel => document.querySelectorAll(sel);
const link = (base, params) => {
  const url = new URL(base, location.href);
  for (const [key, val] of Object.entries(params)) if (val) url.searchParams.set(key, val);
  return url.href;
};
$('#menu').onclick = e => {
  const shown = $('#rail').classList.toggle('visible');
  e.currentTarget.setAttribute('aria-expanded', String(shown));
};
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && $('#rail').classList.contains('visible')) $('#menu').click();
});
all('[data-open]').forEach(el => el.onclick = () => document.getElementById(el.dataset.open).showModal());
all('[data-close]').forEach(el => el.onclick = () => el.closest('dialog').close());
all('dialog').forEach(d => {
  d.addEventListener('click', e => {
    if (e.target === d && (e.clientX < d.offsetLeft || e.clientX > d.offsetLeft + d.offsetWidth ||
      e.clientY < d.offsetTop || e.clientY > d.offsetTop + d.offsetHeight)) d.close();
  });
  if (d.hasAttribute('data-auto')) {
    d.onclose = () => location.replace(d.dataset.return);
    d.showModal();
  }
});
all('[data-event]').forEach(row => row.onclick = e => {
  if (!e.target.closest('a') && !getSelection().toString()) row.querySelector('.event-link').click();
});
if ($('#defaults')) $('#defaults').onclick = () => all('[data-default]').forEach(el => el.value = el.dataset.default);
if ($('#drop')) {
  const field = $('#drop input');
  field.onchange = () => $('#filename').textContent = field.files.length > 1 ? field.files.length+' files selected' : field.files[0]?.name || 'Drop logs here or browse files';
  field.ondragenter = () => $('#drop').classList.add('drag');
  field.ondragleave = field.ondrop = () => $('#drop').classList.remove('drag');
  field.form.onsubmit = () => { $('#analyze').textContent = 'Analyzing…'; };
}
if ($('#draft')) $('#draft').onsubmit = async e => {
  e.preventDefault();
  const form = e.target;
  $('#answer').textContent = 'Generating on this computer…';
  form.querySelector('button').disabled = true;
  try {
    const res = await fetch(form.action,{method:'POST',body:new FormData(form)});
    const data = await res.json();
    $('#answer').textContent = data.error || data.text;
  } catch { $('#answer').textContent = 'Draft unavailable. Refresh the page and try again.'; }
  finally { form.querySelector('button').disabled = false; }
};
if ($('#points')) {
  const points = JSON.parse($('#points').textContent);
  const ns = 'http://www.w3.org/2000/svg';
  const map = $('.world');
  const list = $('#iprows');
  let shown = 60;
  const draw = () => {
    const query = $('#find-ip').value.trim().toLowerCase();
    const matches = points.filter(p => (p.ip+' '+p.label).toLowerCase().includes(query));
    list.replaceChildren();
    map.querySelectorAll('a').forEach(a => a.remove());
    const pins = matches.filter(p=>p.lat!==null && p.lon!==null);
    for (const p of pins.slice(0,500)) {
      const anchor = document.createElementNS(ns,'a');
      const circle = document.createElementNS(ns,'circle');
      const title = document.createElementNS(ns,'title');
      anchor.setAttribute('href',link(map.dataset.href,{ip:p.ip}));
      circle.setAttribute('cx',p.lon+180);
      circle.setAttribute('cy',90-p.lat);
      circle.setAttribute('r',Math.min(3.3,1+Math.log1p(p.count)/2));
      title.textContent = p.ip+' · '+p.label+' · '+p.count+' events';
      anchor.onmouseenter = anchor.onfocus = () => $('#pointinfo').textContent = title.textContent;
      anchor.append(title,circle);
      map.append(anchor);
    }
    $('#pointinfo').textContent = Math.min(500,pins.length)+' of '+matches.length+' IPs mapped. Select a source to view its events.';
    for (const p of matches.slice(0,shown)) {
      const a = document.createElement('a');
      a.className = 'period row';
      a.href = link(list.dataset.href,{ip:p.ip});
      a.textContent = p.ip;
      const sub = document.createElement('small');
      sub.textContent = p.label+' · '+p.count;
      a.append(sub);
      list.append(a);
    }
    $('#more').hidden = shown >= matches.length;
  };
  $('#find-ip').oninput = () => {shown=60; draw();};
  $('#more').onclick = () => {shown+=60;draw();};
  draw();
}
if ($('#charts') && window.Chart) {
  const {buckets,levels} = JSON.parse($('#charts').textContent);
  Chart.defaults.font.family='Inter, system-ui, sans-serif';
  Chart.defaults.color = '#77839b';
  Chart.defaults.font.size = 11;
  Chart.defaults.animation = false;
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.plugins.legend.display=false;
  const labels = buckets.map(b=>b.label);
  const series = (el,key,color,label,mini=false) => {
    const grad = el.getContext('2d').createLinearGradient(0,0,0,mini?36:165);
    grad.addColorStop(0,color+'44');
    grad.addColorStop(1,color+'02');
    return {label,data:buckets.map(b=>b[key]),borderColor:color,backgroundColor:grad,fill:true,borderWidth:mini?1.6:2.2,cubicInterpolationMode:'monotone',pointRadius:!mini && buckets.length<3?4:0,pointHoverRadius:mini?0:4,pointBackgroundColor:color};
  };
  all('[data-metric]').forEach(el => {
    const color=getComputedStyle(el.closest('.metric')).getPropertyValue('--accent').trim();
    new Chart(el,{type:'line',data:{labels,datasets:[series(el,el.dataset.metric,color,'',true)]},
      options:{events:[],scales:{x:{display:false},y:{display:false,beginAtZero:true}},layout:{padding:2}}});
  });
  const plot = $('#activity');
  if(plot)new Chart(plot,{type:'line',data:{labels,datasets:[series(plot,'alerts','#f08d48','Alerts'),series(plot,'events','#6557e7','Events')]},
    options:{interaction:{mode:'index',intersect:false},onHover:e=>e.native.target.style.cursor='pointer',
      onClick:(e,items)=>{if(items.length){const b=buckets[items[0].index];location.assign(link(plot.dataset.href,{start:b.start,end:b.end}));}},
      plugins:{tooltip:{padding:11,callbacks:{title:it=>buckets[it[0].dataIndex].start+' UTC'}}},
      scales:{x:{grid:{display:false},border:{display:false},ticks:{maxRotation:0,maxTicksLimit:plot.parentNode.clientWidth<420?4:7}},y:{beginAtZero:true,ticks:{precision:0,maxTicksLimit:6},grid:{color:'#edf0f6'},border:{display:false}}}}});
  const ring=$('#severity');
  if(ring)new Chart(ring,{type:'doughnut',data:{labels:levels.map(x=>x[0]),datasets:[{data:levels.map(x=>x[1]),backgroundColor:['#ef476c','#f98a4b','#f7bd44','#2cbaaa'],borderWidth:2,hoverOffset:2}]},
    options:{cutout:'74%',onClick:(e,items)=>{if(items.length)location.assign(link(ring.dataset.href,{severity:levels[items[0].index][0]}));}}});
}
