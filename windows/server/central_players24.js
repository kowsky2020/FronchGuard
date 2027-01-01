(()=>{
  'use strict';
  const get=id=>document.getElementById(id);
  const form=get('playerForm'),verify=get('playerVerify'),profile=get('playerProfile');
  const user=get('playerName'),mail=get('playerMail'),password=get('playerPassword');
  const toggle=get('playerSwitch'),note=get('playerNote'),title=get('playerTitle');
  if(!form)return;
  let create=true,ticket='',busy=false;
  async function call(op,fields={}){
    const response=await fetch('/central/players24',{method:'POST',credentials:'same-origin',
      headers:{'Content-Type':'application/json','X-FG-Player':'1'},
      body:JSON.stringify({op,...fields})});
    if(!response.ok)throw Error();
    return response.json();
  }
  function reset(next){
    create=next;ticket='';note.textContent='';
    title.textContent=create?'Crear cuenta':'Ingresar como jugador';
    toggle.textContent=create?'Ya tengo cuenta · Ingresar':'Crear cuenta gratis';
    get('playerMailRow').hidden=mail.disabled=!create;
    get('nameLabel').textContent=create?'Usuario':'Usuario o correo electrónico';
    user.maxLength=create?24:254;
    user.pattern=create?'[a-zA-Z0-9][a-zA-Z0-9_]{2,23}':'.+';
    user.placeholder=create?'3 a 24 letras, números o _':'Tu usuario o correo';
    password.autocomplete=create?'new-password':'current-password';
    verify.hidden=profile.hidden=true;
    toggle.hidden=form.hidden=false;
    get('playerSecret').value='';get('playerGid').textContent='';
    form.reset();verify.reset();
  }
  function show(data){
    form.hidden=toggle.hidden=verify.hidden=true;
    profile.hidden=false;ticket='';verify.reset();
    title.textContent='Hola, '+data.username;
    get('profile').textContent='Jugador';
    get('playerGid').textContent=data.gid;
    get('playerBackup').hidden=!data.backup;
    get('playerSecret').value=data.backup||'';
  }
  async function run(action,message){
    if(busy)return;
    busy=true;note.textContent='Comprobando…';
    const buttons=document.querySelectorAll('#playerForm button,#playerVerify button,#playerSwitch,#playerLogout');
    buttons.forEach(b=>b.disabled=true);
    try{await action();note.textContent='';}
    catch{note.textContent=message;}
    finally{busy=false;buttons.forEach(b=>b.disabled=false);}
  }
  toggle.onclick=()=>reset(ticket?create:!create);
  form.onsubmit=e=>{
    e.preventDefault();
    run(async()=>{
      const pending=call(create?'new':'login',{user:user.value,email:create?mail.value:'',password:password.value});
      password.value='';
      ticket=(await pending).ticket;
      title.textContent='Verificá tu correo';form.hidden=true;verify.hidden=false;
      toggle.textContent='Volver';get('playerCode').focus();
    },'Revisá los datos y esperá un minuto antes de volver a intentar.');
  };
  verify.onsubmit=e=>{
    e.preventDefault();
    run(async()=>show(await call('verify',{ticket,code:get('playerCode').value})),
        'No se pudo confirmar. Revisá el código, la vigencia y si el usuario o correo ya está registrado.');
  };
  get('playerSaved').onclick=()=>{get('playerSecret').value='';get('playerBackup').hidden=true;};
  get('playerLogout').onclick=()=>run(async()=>{await call('logout');reset(false);get('profile').textContent='Beta';},'No se pudo cerrar la sesión. Recargá la página.');
  window.addEventListener('pagehide',()=>{reset(true);});
  window.addEventListener('pageshow',e=>{if(e.persisted)location.reload();});
  run(async()=>show(await call('me')),'');
})();
