/* Apply before CSS paints; preference is scoped to this LAB app. */
(() => {
  'use strict';
  const key='cisco-lab.theme';
  const root=document.documentElement;
  const media=window.matchMedia('(prefers-color-scheme: dark)');
  const valid=value=>['light','dark','system'].includes(value)?value:'system';
  let preference='system';
  try {preference=valid(localStorage.getItem(key));}catch(_error){}
  function apply(value) {
    preference=valid(value);
    root.dataset.themePreference=preference;
    root.dataset.theme=preference==='system'?(media.matches?'dark':'light'):preference;
    for(const select of document.querySelectorAll('[data-theme-select]'))select.value=preference;
  }
  apply(preference);
  // Collapsible side menu on wide screens; per-browser convenience only.
  const navKey='cisco-lab.nav';
  try {if(localStorage.getItem(navKey)==='collapsed')root.dataset.nav='collapsed';}catch(_error){}
  function navButtons(){
    const collapsed=root.dataset.nav==='collapsed';
    for(const button of document.querySelectorAll('[data-nav-collapse]')){
      const label=collapsed?'Menü ausklappen':'Menü einklappen';
      button.setAttribute('aria-pressed',String(collapsed));button.setAttribute('aria-label',label);button.title=label;
    }
    for(const link of document.querySelectorAll('.sidebar nav a')){
      if(collapsed&&!link.title)link.title=link.textContent.trim(),link.dataset.navTitle='1';
      else if(!collapsed&&link.dataset.navTitle){link.removeAttribute('title');delete link.dataset.navTitle;}
    }
  }
  media.addEventListener('change',()=>{if(preference==='system')apply('system');});
  window.addEventListener('storage',event=>{if(event.key===key||event.key===null)apply(event.newValue);});
  document.addEventListener('DOMContentLoaded',()=>{
    navButtons();
    for(const button of document.querySelectorAll('[data-nav-collapse]'))button.addEventListener('click',()=>{
      if(root.dataset.nav==='collapsed')delete root.dataset.nav;else root.dataset.nav='collapsed';
      try {localStorage.setItem(navKey,root.dataset.nav==='collapsed'?'collapsed':'open');}catch(_error){}
      navButtons();
    });
    for(const select of document.querySelectorAll('[data-theme-select]')) {
      select.value=preference;
      select.addEventListener('change',()=>{
        apply(select.value);
        try {localStorage.setItem(key,preference);}catch(_error){}
      });
    }
  });
})();
