'use strict';
const $=id=>document.getElementById(id);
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
    if(hash!=='ae531fff850334086460bb53cc6f10a04750dc0ae3920d492501803ba33460fc')
      throw new Error('La huella del instalador es incorrecta.');
    const a=el('a');a.download='FronchGuard-D12-Beta.zip';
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
    if(type==='number'){input.min=1;input.max=name==='minutes'?1440:65535;}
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
      if(data.once)showText('Código de un solo uso','Guardalo ahora. Compartilo únicamente con el destinatario por un canal privado.',data.once);
      else if(data.proof)showText('Solicitud recibida','Confirmá estos valores con el operador por otro canal.',data.id+'\n'+data.proof);
      else if(data.certificate)showText('Certificado público','Usalo solo en la instalación que generó la solicitud.',data.certificate);
      else{dialog.close();$('message').textContent='Operación registrada.';}
      await refresh();
    }catch(err){$('error').textContent=err.message;}
    finally{submit.disabled=false;}
  };
}
const device=previous=>ask(previous?'Renovar identidad':'Vincular equipo','device',[],{previous},
 'Pegá el código en el instalador D12. El código vence en 24 horas. Si generás otro se cancela el anterior sin usar.');
function identities(){
  const actions=[];
  if(session.role==='player')actions.push(button('Vincular equipo',()=>device(null),'primary'));
  if(session.role==='player')actions.push(button('Descargar beta',download));
  if(session.role==='owner')actions.push(button('Registrar servidor',()=>ask('Registrar servidor','server',
    [['ip','IPv4 del servidor'],['game','Puerto de juego','number'],['auth','Puerto de Auth','number'],['csr','Solicitud pública PEM','textarea']],
    {},'Ingresá únicamente una solicitud de certificado pública. Nunca pegues claves.'),'primary'));
  const p=box('Identidades',...actions);
  table(p,['ID','Cuenta','Destino','Estado','Vence','Acciones'],session.identities.map(i=>{
    const title=i.ip?i.ip+':'+i.game+'/'+i.auth:'Equipo Windows',ops=[];
    if(i.status==='pending' && session.role==='admin'){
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
    if(i.status==='active' && session.role==='player')ops.push(button('Renovar',()=>device(i.id)));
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
    if(session.role==='player')ops.push(button('Ver conexión',()=>showText('Conectar','Iniciá Counter-Strike desde el Launcher y ejecutá en la consola del juego', 'connect '+r.ip+':'+r.game)));
    return [r.server,r.player,r.ip+':'+r.game,date(r.until),ops];
  }));
  p.append(el('p','El servidor de laboratorio consulta Central al ingresar y durante la partida.'));
  const actions=[];
  for(const s of session.identities.filter(i=>i.login===session.login && i.role==='server' && i.status==='active')){
    const invite=create=>ask('Invitar a '+s.id,'offer',[['player','Correo exacto de Tailscale','email']],
      {server:s.id,create},create?'El alta vence en 24 horas. Enviá el código por un canal privado.':'El jugador debe tener cuenta en Central.');
    if(session.role==='admin')actions.push(button('Nuevo jugador · '+s.id,()=>invite(true),'primary'));
    actions.push(button('Cuenta existente · '+s.id,()=>invite(false)));
  }
  const offers=box('Invitaciones de servidor',...actions);
  if(session.role==='player')offers.append(el('p','Vinculá el equipo y recogé tu certificado antes de aceptar. Después usá Ver conexión.'));
  table(offers,['Servidor','Jugador','Vence','Acciones'],session.offers.map(o=>{
    const args={server:o.server,player:o.player},ops=[];
    if(session.role==='player')ops.push(button('Aceptar',()=>ask('Aceptar invitación','accept',[],args,o.server+' · '+o.ip+':'+o.game)));
    ops.push(button('Cancelar',()=>ask('Cancelar invitación','cancel',[],args,o.server+' · '+o.player,true)));
    return [o.server,o.player,date(o.deadline),ops];
  }));
}
function overview(){
  const s=session,grid=el('div',undefined,'grid');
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
  if(s.role==='player' && s.offers.length)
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
function render(){
  const s=session,panels={'Resumen':overview,'Identidades':identities,'Permisos':access};
  if(s.role==='admin')panels.Cuentas=()=>{
    const p=box('Cuentas',button('Invitar',()=>ask('Invitar a Central','invite',
      [['login','Cuenta de Tailscale','email'],['kind','Perfil',[['player','Jugador'],['owner','Propietario']]]]),'primary'));
    table(p,['Usuario','Perfil','Estado','Acciones'],s.accounts.map(a=>[a.login,roles[a.kind],a.blocked?'Bloqueada':a.registered?'Registrada':a.login.endsWith('@device.invalid')?'Equipo local':'Invitada',
      a.kind==='player' && a.registered && !a.blocked?button('Recuperar',()=>ask('Recuperación supervisada','recover',
        [['confirm','Repetí el correo verificado','email']],{player:a.login},
        'Verificá la identidad por otro canal. Se invalidan la sesión y la credencial del panel. El código dura 15 minutos y se usa en Tengo una invitación. Conserva el certificado.',true)):null]));
  };
  panels.Eventos=()=>table(box('Registro reciente'),['Hora local','Actor','Acción','Referencia'],
    s.events.map(e=>[date(e.at),e.actor,e.action,e.subject]));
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
function mode(create){
  register=create;$('key').value='';$('authmsg').textContent='';
  $('mode').textContent=create?'Crear cuenta':'Iniciar sesión';
  $('credential').textContent=create?'Código de invitación de Central':'Credencial de Central';
  $('toggle').textContent=create?'Ya tengo cuenta':'Tengo una invitación';
  $('signin').querySelector('button').textContent=create?'Registrarme':'Ingresar';
}
$('toggle').onclick=()=>mode(!register);
$('signin').onsubmit=async e=>{
  e.preventDefault();
  const key=$('key').value.trim();$('key').value='';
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
