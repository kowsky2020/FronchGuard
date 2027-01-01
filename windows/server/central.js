'use strict';
const $=id=>document.getElementById(id);
const web=!!$('pair');
const open21=!!$('download21');
const el=(tag,text,cls)=>{
  const n=document.createElement(tag);
  if(text!==undefined)n.textContent=text;
  if(cls)n.className=cls;
  return n;
};
const button=(label,fn,style)=>{
  const b=el('button',label,style); b.type='button'; b.onclick=fn; return b;
};
const date=t=>t?new Date(t*1000).toLocaleString('es-AR'):'—';
const roles={admin:'Administración',owner:'Propietario',player:'Jugador'};
const stateNames={approved:'En emisión',pending:'Pendiente',active:'Activo',blocked:'Bloqueado',
  superseded:'Reemplazado',revoked:'Revocado',crl:'Revocado por CA',expired:'Vencido',unavailable:'Sin confianza'};
const badge=(key,ok)=>el('span',stateNames[key]||key,'badge '+(ok?'good':'warn'));
const dialog=$('dialog');
let session=null,tab='Resumen',register=false,loading=false;
async function api(op,args={}){
  const r=await fetch('/central/api',{method:'POST',credentials:'same-origin',
    headers:{'Content-Type':'application/json','X-FG-Panel':'1'},body:JSON.stringify({op,args})});
  if(!r.ok)throw new Error(r.status===403?'Acceso denegado. Revisá la cuenta, los datos o la vigencia de la sesión.':'Servicio temporalmente no disponible.');
  return op==='installer'?r.arrayBuffer():r.json();
}
async function download(e){
  const b=e.currentTarget;b.disabled=true;
  try{
    const data=await api('installer');
    const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',data)),
      n=>n.toString(16).padStart(2,'0')).join('');
    if(hash!==(web?'f7265bf64086936e215bd2bf8aec32e6bc094fe206f5db3f26f9e7f03b04bc59':'ae531fff850334086460bb53cc6f10a04750dc0ae3920d492501803ba33460fc'))
      throw new Error('La huella del instalador es incorrecta.');
    const a=el('a');a.download=web?'FronchGuard-D15-Beta.zip':'FronchGuard-D12-Beta.zip';
    a.href=URL.createObjectURL(new Blob([data],{type:'application/zip'}));a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),60000);
    showText('Verificá el ZIP','Compará esta huella con la del operador por otro canal antes de extraer el ZIP. El instalador exterior carece de firma Authenticode.',hash);
  }catch(err){$('message').textContent=err.message;}
  finally{b.disabled=false;}
}
function box(title,...actions){
  const n=el('section',undefined,'box'),head=el('div',undefined,'heading');
  head.append(el('h2',title),...actions);n.append(head);$('view').append(n);return n;
}
function table(parent,headers,rows,empty='No hay registros para mostrar.'){
  if(!rows.length){parent.append(el('p',empty));return;}
  const wrapper=el('div',undefined,'scroll'), t=el('table'),head=t.createTHead().insertRow(),body=t.createTBody();
  headers.forEach(h=>head.append(el('th',h)));
  rows.forEach(row=>{
    const tr=body.insertRow();
    row.forEach(value=>{
      const td=tr.insertCell();
      for(const child of Array.isArray(value)?value:[value])td.append(child??'—');
    });
  });
  wrapper.append(t);parent.append(wrapper);
}
function modal(title){
  $('body').replaceChildren();$('error').textContent='';$('dlgTitle').textContent=title;
  if(!dialog.open)dialog.showModal();
  return $('body');
}
$('close').onclick=()=>dialog.close();
dialog.onclose=()=>$('body').replaceChildren();
function showText(title,help,content){
  const body=modal(title);
  body.append(el('p',help),el('code',content),button('Copiar',async e=>{
    const b=e.currentTarget;
    try{await navigator.clipboard.writeText(content); b.textContent='Copiado';}
    catch{$('error').textContent='Seleccioná el texto y copialo manualmente.';}
  }));
}
function ask(title,op,fields=[],fixed={},help='',danger=false){
  const body=modal(title),form=el('form');
  if(help)body.append(el('p',help));
  for(const [name,label,type='text'] of fields){
    const group=el('label',label);
    const input=el(Array.isArray(type)?'select':type==='textarea'?'textarea':'input');
    if(Array.isArray(type))type.forEach(([v,k])=>input.add(new Option(k,v)));
    else if(type!=='textarea')input.type=type;
    if(type==='number'){input.min=name==='hours'&&!fixed.server?0:1;input.max=name==='minutes'?1440:65535;}
    input.required=true;input.name=name;group.append(input);form.append(group);
  }
  const submit=el('button','Confirmar',danger?'danger':'primary');
  form.append(submit);body.append(form);
  form.onsubmit=async e=>{
    e.preventDefault();submit.disabled=true;$('error').textContent='';
    const args={...fixed};
    for(const [name,value] of new FormData(form))args[name]=form.elements.namedItem(name).type==='number'?Number(value):value.trim();
    if(args.login)args.login=args.login.toLowerCase();
    if(args.player)args.player=args.player.toLowerCase();
    try{
      const data=await api(op,args);
      if(data.once && op==='setup21')showText('Vincular mi cuenta','Pegá este código en Cuenta web del instalador. Vence en 10 minutos. No lo compartas ni cierres la sesión hasta terminar.',data.once);
      else if(data.once)showText('Código de un solo uso','Guardalo ahora. Compartilo únicamente con el destinatario por un canal privado.',data.once);
      else if(data.proof)showText('Solicitud recibida','Confirmá estos valores con el operador por otro canal.',data.id+'\n'+data.proof);
      else if(data.certificate)showText('Certificado público','Usalo solo en la instalación que generó la solicitud.',data.certificate);
      else{dialog.close();$('message').textContent='Operación registrada.';}
      await refresh();
    }catch(err){$('error').textContent=err.message;}
    finally{submit.disabled=false;}
  };
}
const device=previous=>ask(previous?'Renovar identidad':'Vincular equipo','device',[],{previous},
 'Pegá el código en el instalador '+(web?'D15':'D12')+'. El código vence en 24 horas. Si generás otro se cancela el anterior sin usar.');
function identities(){
  const eligible=!web||session.offers.length||session.permits.length;
  const actions=[];
  if(!open21 && eligible && session.role==='player')actions.push(button('Vincular equipo',()=>device(null),'primary'));
  if(!open21 && eligible && session.role==='player')actions.push(button('Descargar beta',download));
  if(session.role==='owner')actions.push(button('Registrar servidor',()=>ask('Registrar servidor','server',
    [['ip','IPv4 del servidor'],['game','Puerto de juego','number'],['auth','Puerto de Auth','number'],['csr','Solicitud pública PEM','textarea']],
    {},'Ingresá únicamente una solicitud de certificado pública. Nunca pegues claves.'),'primary'));
  const p=box('Identidades',...actions);
  table(p,['ID','Cuenta','Destino','Estado','Vence','Acciones'],session.identities.map(i=>{
    const title=i.ip?i.ip+':'+i.game+'/'+i.auth:'Equipo Windows',ops=[];
    if(web && session.hostLink && i.role==='server' && ['pending','approved','active'].includes(i.status)){
      ops.push(button('Vincular servidor',()=>ask('Autorizar servidor','host-link',
        [['proof','Huella confirmada por otro canal'],['endpoint','Repetí IP:juego/auth tras verificar titularidad']],
        {id:i.id},i.login+' · '+title+' · '+i.id+' · Requiere llave de acceso reciente. El código vence en 15 minutos.')));
    }else if(i.status==='pending' && session.role==='admin'){
      const fields=[['proof','Huella confirmada por otro canal']];
      if(i.ip)fields.push(['endpoint','Repetí IP:juego/auth tras verificar titularidad']);
      ops.push(button('Aprobar',()=>ask('Aprobar solicitud','approve',fields,{id:i.id},i.login+' · '+title+' · '+i.id)));
    }
    if(session.role==='admin' && ['pending','approved','active'].includes(i.status)){
      ops.push(button('Revocar',()=>ask('Revocar en Central','revoke',[['confirm','Repetí el ID']],{id:i.id},
      i.id+' · Revoca el permiso local. La CA debe publicar la revocación global.',true),'danger'));
    }
    if(i.status==='active' && i.role==='server' && i.login===session.login){
      ops.push(button('Dar acceso',()=>ask('Autorizar jugador','grant',[['player','Cuenta del jugador','email']],{server:i.id,allow:true},i.id)));
      ops.push(button('Certificado',()=>ask('Obtener certificado público','certificate',[],{id:i.id})));
    }
    if(!open21 && eligible && i.status==='active' && session.role==='player')ops.push(button('Renovar',()=>device(i.id)));
    let status=i.status;
    if(status==='active' && i.expires<=session.time)status='expired';
    if(status==='active' && !session.trust.some(t=>t.role===i.role && t.start<=session.time && t.end>session.time))status='unavailable';
    return [i.id,i.login,title,badge(status,status==='active'),date(i.expires),ops];
  }));
}
function access(){
  const p=box('Permisos de juego');
  table(p,['Servidor','Jugador','Dirección','Pausa hasta','Acciones'],session.permits.map(r=>{
    const f={server:r.server,player:r.player},ops=[];
    if(session.identities.some(i=>i.id===r.server && i.login===session.login))ops.push(button('Retirar',()=>ask('Retirar permiso','grant',[],{...f,allow:false},r.server+' · '+r.player,true)));
    if(session.role!=='player')ops.push(r.until?button('Reanudar',()=>ask('Levantar pausa','resume',[],f,r.player)):
      button('Pausar',()=>ask('Pausa temporal','pause',[['minutes','Minutos (1 a 1440)','number'],
      ['reason','Motivo',[['conduct','Conducta'],['review','Revisión'],['requested','Solicitud del jugador']]]],f,r.server+' · '+r.player,true)));
    if(!web && session.role==='player')ops.push(button('Ver conexión',()=>showText('Conectar','Iniciá Counter-Strike desde el Launcher y ejecutá en la consola del juego', 'connect '+r.ip+':'+r.game)));
    return [r.server,r.player,r.ip+':'+r.game,date(r.until),ops];
  }));
  p.append(el('p','El servidor de laboratorio consulta Central al ingresar y durante la partida.'));
  const actions=[];
  for(const s of session.identities.filter(i=>i.login===session.login && i.role==='server' && i.status==='active')){
    const invite=create=>ask('Invitar a '+s.id,'offer',[['player',web?'Correo del jugador':'Correo exacto de Tailscale','email']],
      {server:s.id,create},create?'El alta vence en 24 horas. Enviá el código por un canal privado.':'El jugador debe tener cuenta en Central.');
    if(session.role==='admin')actions.push(button('Nuevo jugador · '+s.id,()=>invite(true),'primary'));
    actions.push(button('Cuenta existente · '+s.id,()=>invite(false)));
  }
  const offers=box('Invitaciones de servidor',...actions);
  if(session.role==='player')offers.append(el('p','Vinculá el equipo y recogé tu certificado antes de aceptar.'+(web?'':' Después usá Ver conexión.')));
  table(offers,['Servidor','Jugador','Vence','Acciones'],session.offers.map(o=>{
    const args={server:o.server,player:o.player},ops=[];
    if(session.role==='player')ops.push(button('Aceptar',()=>ask('Aceptar invitación','accept',[],args,web?o.server:o.server+' · '+o.ip+':'+o.game)));
    ops.push(button('Cancelar',()=>ask('Cancelar invitación','cancel',[],args,o.server+' · '+o.player,true)));
    return [o.server,o.player,date(o.deadline),ops];
  }));
}
function overview(){
  const s=session,grid=el('div',undefined,'grid');
  if(open21){
    const panel=box('FronchGuard para Windows');
    panel.append($('download21').cloneNode(true));
    panel.lastChild.removeAttribute('id');
    if(s.setup21){
      panel.append(el('p','¿Ya tenés cuenta web? Vinculala una sola vez con tu llave de acceso y el correo. Mantené esta sesión abierta hasta terminar.'));
      panel.append(button('Vincular con el instalador',()=>ask('Vincular mi cuenta','setup21',[],{},
        'Elegí Vincular cuenta anterior en el instalador y usá el código durante los próximos 10 minutos. No lo compartas. Requiere ingreso reciente con tu llave de acceso.')));
    }
  }else if(web && s.role==='player' && (s.offers.length || s.permits.length)){
    box('Counter-Strike 1.6',button('Descargar FronchGuard',download,'primary'))
      .append(el('p','Beta D15 para Windows · Steam y GoldClient. Extraé el ZIP y abrí FronchGuard antes del juego.'));
  }
  const certs=s.identities.filter(i=>i.expires>s.time && i.status==='active');
  for(const [label,value] of [['Certificados vigentes',certs.length],['Permisos registrados',s.permits.length],
        ['Consultas en 60 s',s.recent.length],['Altas pendientes',s.identities.filter(i=>i.status==='pending').length]]){
    const stat=el('div',undefined,'box');
    stat.append(el('p',label),el('strong',String(value),'stat'));grid.append(stat);
  }
  $('view').append(grid);
  const deadlines=[...s.trust.map(t=>['CRL '+t.role,t.end,8*3600]),
    ...s.release.map(v=>['Política del cliente',v.expires,7*86400]),
    ...s.identities.filter(i=>i.status==='active').map(i=>[i.id,i.expires,7*86400])];
  const alerts=deadlines.filter(([,end,window])=>end-s.time<=window);
  if(alerts.length)table(box('Vencimientos que requieren atención'),['Control','Fecha local','Estado'],
    alerts.map(([label,end])=>[label,date(end),badge(end<=s.time?'Vencido':'Renovar',false)]));
  if(web && !open21 && s.role==='player')
    box('Acceso al juego').append(el('p','Tu cuenta web ya está activa. Con una invitación de servidor y tu llave de acceso podés descargar D15 y vincular tu equipo sin VPN. Las partidas por Internet están pendientes del servidor público.'));
  if(!web && s.role==='player' && s.offers.length)
    box('Invitación pendiente').append(el('p','Descargá la beta y vinculá tu equipo. Una vez emitido el certificado, abrí Permisos para aceptar la invitación.'));
  if(s.role!=='admin')identities();
  const p=box('Confianza y versión');
  const items=s.trust.map(t=>[t.role==='client'?'Lista de clientes':'Lista de servidores','N.º '+t.number,t.end,t.start<=s.time]);
  for(const v of s.release)items.push(['Cliente firmado','RC'+v.level+' · Protocolo '+v.protocol,v.expires,true]);
  table(p,['Control','Versión','Vence','Estado'],items.map(([k,v,end,start])=>
    [k,v,date(end),badge(start && end>s.time?'Vigente':'No vigente',start && end>s.time)]));
  const q=box('Actividad de autorización');
  table(q,['Servidor','Cuenta','Última consulta'],s.recent.map(e=>[e.server,e.login,date(e.seen)]),
        'Sin consultas favorables en el último minuto.');
  q.append(el('p','Se muestran pares únicos de servidor y equipo. Una consulta no confirma que el jugador esté en partida.'));
  if(s.queue?.length)table(box('Renovaciones solicitadas'),['ID','Desde'],s.queue.map(e=>[e.id,date(e.requested)]));
}
async function security(){
  const p=box('Mi cuenta · Seguridad');
  try{
    const data=await api('security');
    if(!p.isConnected)return;
    const keyLogin=data.method==='passkey';
    p.append(el('p','Ingreso con '+({email:'correo',passkey:'llave de acceso',recovery:'código de recuperación'})[data.method]+'. Códigos de recuperación disponibles: '+data.remaining+'.'));
    p.append(el('p','Para quitar llaves o generar códigos, ingresá con una llave en los últimos cinco minutos. Para agregar otra llave también podés usar un código de recuperación.'));
    const actions=[];
    if(data.method!=='email' && data.keys.length<5)actions.push(button('Agregar llave',async()=>{
      const name=window.prompt('Nombre para reconocer este dispositivo');
      if(!name?.trim() || name.trim().length>48)return;
      try{
        const start=await api('add-begin');
        const auth=await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(start.options)});
        await api('add-finish',{ticket:start.ticket,response:auth.toJSON(),label:name.trim()});
        await refresh();
      }catch(err){$('message').textContent=err.message;}
    },'primary'));
    if(keyLogin)actions.push(button('Generar códigos',async()=>{
      if(!window.confirm('Se invalidarán los códigos anteriores. ¿Generar ocho códigos de un solo uso?'))return;
      try{
        const result=await api('backups');
        showText('Guardá estos códigos','Solo se muestran una vez. Conservá cada código separado de la credencial de Central.',result.codes.join('\n'));
        await refresh();
      }catch(err){$('message').textContent=err.message;}
    }));
    const devices=box('Dispositivos',...actions);
    table(devices,['Llave','Registro','Acciones'],data.keys.map(k=>[
      k.name,date(k.created),k.current?'En uso':keyLogin && data.keys.length>1?
        button('Quitar',()=>ask('Quitar llave','remove-key',[],{id:k.id},k.name+' · Esta llave perderá acceso a Central.',true),'danger'):null]));
  }catch(err){if(p.isConnected)p.append(el('p',err.message));}
}
function networkPanel(){
  const admin=session.role==='admin';
  const ban=server=>ask(server?'Sanción local':'Sanción global','ban',[
    ['gid','FronchGuard ID'],['confirm','Repetí el ID'],
    ['reason','Motivo',server?[['rules','Reglas'],['abuse','Abuso']]:
      [['cheat-confirmed','Trampa confirmada'],['tampering-confirmed','Manipulación confirmada'],['evasion-confirmed','Evasión confirmada']]],
    ['hours',server?'Horas':'Horas · 0 para permanente','number'],['evidence','Referencia de evidencia verificada','textarea']
  ],{server},'Se requiere ingreso con llave en los últimos cinco minutos. Nunca sanciones errores técnicos.',true);
  const p=box('Admisión de la red',...(admin?[button('Sanción global',()=>ban(null),'danger')]:[]));
  table(p,['Servidor','Admisión','Acciones'],session.network.map(n=>[n.id,n.public?'Red':'Privada',[
    button(n.public?'Pasar a privada':'Admitir la red',()=>ask('Cambiar admisión','visibility',
      [['confirm','Repetí el servidor']],{server:n.id,public:!n.public},n.id,true)),
    button('Sanción local',()=>ban(n.id))]]));
  table(box('Jugadores'),['Cuenta','FronchGuard ID'],(session.accounts||session.recent).filter(a=>a.gid).map(a=>[a.login,a.gid]));
  table(box('Historial y apelaciones'),['Caso','ID','Alcance','Motivo','Evidencia','Vence','Apelación','Decisión','Acciones'],
    session.cases.map(r=>[r.ref,r.gid,r.server||'Global',r.reason,r.evidence,r.until?date(r.until):'Permanente',r.appeal,r.decision,
      r.lifted?'Retirada':r.until&&r.until<=session.time?'Vencida':[true,false].filter(lift=>lift||r.appeal).map(lift=>
        button(lift?'Retirar':'Mantener',()=>ask('Revisar caso','review',[['decision','Fundamento','textarea']],{ref:r.ref,lift},r.ref,true)))]));
}
function render(){
  const s=session,panels={'Resumen':overview,'Identidades':identities,'Permisos':access};
  if(s.role==='admin')panels.Cuentas=()=>{
    const p=box('Cuentas',button('Invitar',()=>ask('Invitar a Central','invite',
      [['login',web?'Correo':'Cuenta de Tailscale','email'],['kind','Perfil',[['player','Jugador'],['owner','Propietario']]]]),'primary'));
    table(p,['Usuario','Perfil','Estado','Acciones'],s.accounts.map(a=>[a.login,roles[a.kind],a.blocked?'Bloqueada':a.registered?'Registrada':a.login.endsWith('@device.invalid')?'Equipo local':'Invitada',
      !web && a.kind==='player' && a.registered && !a.blocked?button('Recuperar',()=>ask('Recuperación supervisada','recover',
        [['confirm','Repetí el correo verificado','email']],{player:a.login},
        'Verificá la identidad por otro canal. Se invalidan la sesión y la credencial del panel. El código dura 15 minutos y se usa en Tengo una invitación. Conserva el certificado.',true)):null]));
  };
  panels.Eventos=()=>table(box('Registro reciente'),['Hora local','Actor','Acción','Referencia'],
    s.events.map(e=>[date(e.at),e.actor,e.action,e.subject]));
  if(web)panels['Mi cuenta']=security;
  if(web && s.network)panels['Red y sanciones']=networkPanel;
  if(!Object.hasOwn(panels,tab))tab='Resumen';
  $('view').replaceChildren();$('tabs').replaceChildren();
  $('role').textContent=roles[s.role].toUpperCase();$('profile').textContent=s.login;$('title').textContent=tab;
  Object.keys(panels).forEach(k=>{
    const btn=button(k,()=>{tab=k;$('message').textContent='';render();});
    btn.setAttribute('aria-current',String(k===tab));$('tabs').append(btn);
  });
  panels[tab]();
}
function reset(){
  session=null;tab='Resumen';dialog.close();$('view').replaceChildren();$('tabs').replaceChildren();
  $('profile').textContent='Beta privada';$('dashboard').hidden=true;$('access').hidden=false;
}
async function refresh(){
  if(loading)return;
  loading=true;
  try{
    session=await api('snapshot');$('dashboard').hidden=false;$('access').hidden=true;
    $('sync').textContent='Actualizado '+new Date().toLocaleTimeString('es-AR');render();
  }catch(e){if(session){reset();$('authmsg').textContent=e.message;}}
  finally{loading=false;}
}
let mailTicket=null;
function factorMode(){
  const factor=$('factor').value;
  $('methods').hidden=register;
  $('pairbox').hidden=register || factor!=='passkey';
  $('backupbox').hidden=register || factor!=='backup';
  $('backup').value='';$('pair').value='';
  $('signin').querySelector('button').textContent=register?'Registrarme':factor==='email'?'Enviar código por correo':'Ingresar';
}
if(web){
  $('factor').onchange=factorMode;
  $('cancelmail').onclick=()=>{
    mailTicket=null;$('otp').value='';$('authmsg').textContent='';
    $('verify').hidden=true;$('signin').hidden=false;$('toggle').hidden=false;
  };
  $('otpform').onsubmit=async e=>{
    e.preventDefault();
    const otp=$('otp').value;$('otp').value='';
    const btn=e.target.querySelector('button');btn.disabled=true;
    try{
      await api('confirm-mail',{ticket:mailTicket,otp});
      $('cancelmail').click();await refresh();
    }catch{$('authmsg').textContent='Código incorrecto, vencido o agotado. Revisá el último correo o volvé a empezar.';}
    finally{btn.disabled=false;}
  };
}
function mode(create){
  if(web){$('pair').value='';$('pairbox').hidden=create;}
  register=create;$('key').value='';$('authmsg').textContent='';
  $('mode').textContent=create?'Crear cuenta':'Iniciar sesión';
  $('credential').textContent=create?'Código de invitación de Central':'Credencial de Central';
  $('toggle').textContent=create?'Ya tengo cuenta':'Tengo una invitación';
  $('signin').querySelector('button').textContent=create?'Registrarme':'Ingresar';
  if(web)factorMode();
}
$('toggle').onclick=()=>mode(!register);
$('signin').onsubmit=async e=>{
  e.preventDefault();
  const key=$('key').value.trim();$('key').value='';
  if(web){
    const pair=$('pair').value.trim();$('pair').value='';
    const action=register?'register':pair?'pair':'login';
    const btn=e.target.querySelector('button');btn.disabled=true;$('toggle').disabled=true;
    try{
      if(!register && $('factor').value==='email'){
        const start=await api('mail',{code:key});
        mailTicket=start.ticket;$('signin').hidden=true;$('toggle').hidden=true;
        $('verify').hidden=false;$('otp').focus();
        return;
      }
      if(!register && $('factor').value==='backup'){
        const backup=$('backup').value.trim();$('backup').value='';
        await api('recover-code',{code:key,backup});await refresh();return;
      }
      if(!window.PublicKeyCredential?.parseCreationOptionsFromJSON || !PublicKeyCredential.parseRequestOptionsFromJSON)
        throw new Error('Usá una versión reciente de Chrome, Edge, Firefox o Safari con llaves de acceso.');
      const {ticket,options}=await api('begin',{mode:action,code:key,pair});
      const auth=action==='login'
        ?await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(options)})
        :await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(options)});
      const result=await api('finish',{ticket,response:auth.toJSON(),code:key});
      mode(false);
      if(result.once)showText('Guardá tu credencial de Central','Necesitás esta credencial y tu llave de acceso para ingresar. Guardala en tu gestor de contraseñas.',result.once);
      else if(result.paired){$('pairbox').open=false;$('authmsg').textContent='Llave vinculada. Ingresá de nuevo con tu credencial de Central.';}
      else await refresh();
    }catch(err){$('authmsg').textContent=err.name==='NotAllowedError'?'Se canceló la validación de la llave o se agotó el tiempo.':err.message;}
    finally{btn.disabled=false;$('toggle').disabled=false;}
    return;
  }
  try{
    if(register){
      const result=await api('register',{code:key});mode(false);
      showText('Tu credencial personal','Guardala en un gestor de contraseñas y usala para iniciar sesión. No vuelvas a compartirla.',result.once);
    }else{await api('login',{code:key});await refresh();}
  }catch(err){$('authmsg').textContent=err.message;}
};
$('logout').onclick=async()=>{try{await api('logout');reset();}catch(e){$('message').textContent=e.message;}};
$('refresh').onclick=refresh;
refresh();
setInterval(()=>{if(session && !document.hidden && !dialog.open)refresh();},10000);
