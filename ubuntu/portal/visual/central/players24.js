(()=>{
  'use strict';
  const get=id=>document.getElementById(id);
  const form=get('playerForm'),verify=get('playerVerify'),profile=get('playerProfile');
  const user=get('playerName'),mail=get('playerMail'),password=get('playerPassword');
  const toggle=get('playerSwitch'),note=get('playerNote'),title=get('playerTitle');
  const intro=get('playerIntro');
  if(!form)return;
  if(location.origin!=='https://play.fronchguard.net.ar'){
    form.hidden=toggle.hidden=true;
    title.textContent='Mi cuenta';
    intro.hidden=true;
    note.textContent='El ingreso y el registro solo están disponibles en el portal oficial.';
    const link=document.createElement('a');
    link.href='https://play.fronchguard.net.ar/central/';
    link.textContent='Abrir el portal oficial';
    link.className='btn primary';
    note.after(link);
    return;
  }
  let create=true,ticket='',busy=false;
  async function call(op,fields={}){
    const response=await fetch('/central/players24',{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',
      headers:{'Content-Type':'application/json','X-FG-Player':'1'},
      body:JSON.stringify({op,...fields})});
    if(!response.ok)throw Error();
    return response.json();
  }
  function reset(next){
    create=next;ticket='';note.textContent='';note.classList.remove('error');
    title.textContent=create?'Crear cuenta':'Iniciar sesión';
    intro.hidden=false;
    intro.textContent=create?'Usá un correo al que tengas acceso para verificar tu cuenta.':'Ingresá con tus datos. Te enviaremos un código de acceso por correo.';
    get('playerNameHint').hidden=!create;
    get('playerPasswordHint').hidden=!create;
    get('playerNext').textContent=create?'Enviar código':'Ingresar';
    get('profile').textContent='Mi cuenta';
    toggle.textContent=create?'Ya tengo cuenta · Ingresar':'Crear cuenta gratis';
    get('playerMailRow').hidden=mail.disabled=!create;
    get('nameLabel').textContent=create?'Usuario':'Usuario o correo electrónico';
    user.maxLength=create?24:254;
    user.pattern=create?'[a-zA-Z0-9][a-zA-Z0-9_]{2,23}':'.+';
    user.placeholder=create?'Tu nombre de jugador':'Tu usuario o correo';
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
    intro.hidden=true;
    get('profile').textContent='Sesión iniciada';
    get('playerGid').textContent=data.gid;
    get('playerBackup').hidden=!data.backup;
    get('playerSecret').value=data.backup||'';
  }
  async function run(action,message){
    if(busy)return;
    busy=true;note.classList.remove('error');note.textContent='Esperá un momento…';
    const buttons=document.querySelectorAll('#playerForm button,#playerVerify button,#playerSwitch,#playerLogout');
    buttons.forEach(b=>b.disabled=true);
    try{await action();note.textContent='';}
    catch{note.classList.toggle('error',Boolean(message));note.textContent=message;}
    finally{busy=false;buttons.forEach(b=>b.disabled=false);}
  }
  toggle.onclick=()=>reset(ticket?create:!create);
  form.onsubmit=e=>{
    e.preventDefault();
    run(async()=>{
      const pending=call(create?'new':'login',{user:user.value,email:create?mail.value:'',password:password.value});
      password.value='';
      ticket=(await pending).ticket;
      title.textContent='Verificá tu correo';intro.hidden=true;form.hidden=true;verify.hidden=false;
      toggle.textContent='Volver al inicio';get('playerCode').focus();
    },'No pudimos completar la solicitud. Revisá tus datos y volvé a intentar en un minuto.');
  };
  verify.onsubmit=e=>{
    e.preventDefault();
    run(async()=>{const pending=call('verify',{ticket,code:get('playerCode').value}); get('playerCode').value='';show(await pending);},
        'No pudimos confirmar el acceso. Revisá el código y su vigencia. Si estás creando una cuenta, verificá que el usuario o correo no estén registrados.');
  };
  get('playerSaved').onclick=()=>{get('playerSecret').value='';get('playerBackup').hidden=true;};
  get('playerLogout').onclick=()=>run(async()=>{await call('logout');reset(false);get('profile').textContent='Mi cuenta';},'No se pudo cerrar la sesión. Recargá la página.');
  window.addEventListener('pagehide',()=>{reset(true);});
  window.addEventListener('pageshow',e=>{if(e.persisted)location.reload();});
  run(async()=>show(await call('me')),'');
})();
