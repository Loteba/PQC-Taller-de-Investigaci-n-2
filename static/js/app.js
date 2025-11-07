(function(){
  const html = document.documentElement;
  const themeBtn = document.getElementById('themeBtn');
  function setTheme(t, persist){
    html.setAttribute('data-theme', t);
    if(persist) localStorage.setItem('theme', t);
    if(themeBtn){
      const isDark = (t === 'dark');
      themeBtn.textContent = 'Tema: ' + (isDark ? 'Oscuro' : 'Claro');
      themeBtn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
      themeBtn.title = 'Cambiar a ' + (isDark ? 'claro' : 'oscuro');
    }
  }
  if(themeBtn){
    themeBtn.addEventListener('click', ()=>{
      const cur = html.getAttribute('data-theme') || 'dark';
      setTheme(cur === 'light' ? 'dark' : 'light', true);
    });
    let saved = localStorage.getItem('theme');
    if(!saved){
      try{ saved = (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light'; }
      catch(_){ saved = 'dark'; }
    }
    setTheme(saved, false);
  }

  // Global toast helper (reusable in todas las vistas)
  function ensureToastWrap(){
    if(!document.getElementById('toast_wrap')){
      const tw=document.createElement('div');
      tw.id='toast_wrap'; tw.className='toast-wrap';
      document.body.appendChild(tw);
    }
  }
  window.toast = function(title, msg, kind){
    try{
      ensureToastWrap();
      const tw=document.getElementById('toast_wrap');
      const el=document.createElement('div');
      el.className='toast '+(kind||'ok');
      el.innerHTML = '<div class="title">'+(title||'Listo')+'</div>'+
                     '<div class="msg">'+(msg||'')+'</div>';
      tw.appendChild(el);
      setTimeout(()=>{ try{ tw.removeChild(el); }catch(_){ } }, 3200);
    }catch(_){ /* no-op */ }
  };

  // PQC badge (muestra backend actual)
  async function loadPqcBadge(){
    try{
      const el = document.getElementById('pqcBadge'); if(!el) return;
      const r = await fetch('/api/pqc_info');
      const j = await r.json();
      if(j && j.status === 'ok'){
        const isReal = (j.backend === 'pqc_lib');
        const txt = isReal ? (`PQC: ${j.algorithm||'ML-KEM'}`) : 'PQC: LWE demo';
        el.textContent = txt;
        el.title = `Backend: ${j.backend} · módulo: ${j.module}`;
        el.setAttribute('aria-live','polite');
        el.classList.remove('ok','demo');
        el.classList.add(isReal? 'ok' : 'demo');
      } else {
        el.textContent = 'PQC: -';
        el.classList.remove('ok','demo');
      }
    }catch(_){ /* no-op */ }
  }
  if(document.readyState === 'loading') document.addEventListener('DOMContentLoaded', loadPqcBadge); else loadPqcBadge();

  // Toggle PQC backend
  async function togglePqc(){
    try{
      const btn = document.getElementById('pqcToggle'); if(btn) btn.disabled=true;
      const r = await fetch('/api/pqc_info'); const j = await r.json();
      let target = 'pqc', alg = undefined;
      if(j && j.status === 'ok' && j.backend === 'pqc_lib'){
        target = 'lwe';
      } else {
        // Por defecto usar ML-KEM-512; podríamos leer de localStorage una preferencia
        alg = 'ML-KEM-512';
      }
      let resp = await fetch('/api/pqc_set',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:target, alg})});
      let raw = await resp.text(); let js=null; try{ js=JSON.parse(raw);}catch(_){ }
      let changedOk = false; let errMsg = null;
      if(resp.ok && js && js.status === 'ok'){
        await loadPqcBadge();
        // Verificar realmente el estado final
        const r2 = await fetch('/api/pqc_info'); const j2 = await r2.json();
        if(j2 && j2.status==='ok' && j2.backend !== (j? j.backend : '')){
          changedOk = true;
          if(window.toast) toast('PQC cambiado', `Modo: ${j2.backend === 'pqc_lib' ? (j2.algorithm||'ML-KEM') : 'LWE demo'}`);
        }
      } else {
        // Fallback GET para depurar (permite probar vía URL también)
        resp = await fetch(`/api/pqc_set?mode=${encodeURIComponent(target)}${alg?`&alg=${encodeURIComponent(alg)}`:''}`);
        raw = await resp.text(); js=null; try{ js=JSON.parse(raw);}catch(_){ }
        if(resp.ok && js && js.status==='ok'){
          await loadPqcBadge();
          const r2 = await fetch('/api/pqc_info'); const j2 = await r2.json();
          if(j2 && j2.status==='ok' && j2.backend !== (j? j.backend : '')){
            changedOk = true;
            if(window.toast) toast('PQC cambiado', `Modo: ${j2.backend === 'pqc_lib' ? (j2.algorithm||'ML-KEM') : 'LWE demo'}`);
          }
        } else {
          errMsg = (js && js.error) ? js.error : (raw||'Solicitud fallida');
        }
      }
      if(!changedOk){
        // Estado no cambió; avisar claramente.
        const r3 = await fetch('/api/pqc_info'); const j3 = await r3.json();
        const modeTxt = j3 && j3.status==='ok' ? (j3.backend === 'pqc_lib' ? (j3.algorithm||'ML-KEM') : 'LWE demo') : '-';
        if(window.toast) toast('Sin cambios', `Modo actual: ${modeTxt}${errMsg?`\n${errMsg}`:''}`, errMsg? 'err': '');
      }
      if(btn) btn.disabled=false;
    }catch(e){ if(window.toast) toast('Error', String(e),'err'); }
  }
  const pqcBtn = document.getElementById('pqcToggle'); if(pqcBtn) pqcBtn.addEventListener('click', togglePqc);
})();
