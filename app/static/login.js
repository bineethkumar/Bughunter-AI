'use strict';
const form=document.getElementById('login-form');
form.addEventListener('submit', async (event)=>{
  event.preventDefault();
  const button=document.getElementById('login-submit');
  const error=document.getElementById('login-error');
  button.disabled=true; error.textContent='';
  try {
    const response=await fetch('/api/security/login',{
      method:'POST',credentials:'same-origin',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({password:form.elements.password.value})
    });
    form.elements.password.value='';
    if(!response.ok) {
      const info=await response.json().catch(()=>({}));
      throw new Error(info.detail||'Unable to sign in');
    }
    window.location.replace('/');
  } catch (e) {error.textContent=e.message; button.disabled=false;}
});
