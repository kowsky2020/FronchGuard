'use strict';
const $ = s => document.querySelector(s), app = $('#app'), portal = '/central/';
let lang = 0, protectedView = true;
const t = s => s.split('|')[lang] || s.split('|')[0];
const release = {
  version: '0.9.4',
  from: 1798745825,
  until: 1799712000,
  sha256: '762669d43857d9f7441463b26be28e9013e36b8ef56379f4f2aeef3355866273'
};
const paths = {
  user:'M18 21v-2a6 5 0 0 0-12 0v2 M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0',
  down:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
  server:'M3 4h18v6H3ZM3 14h18v6H3ZM6 7h1m-1 10h1',
  pc:'M2 4h20v13H2Zm10 13v4m-5 0h10',
  central:'M12 2 22 8v9l-10 5-10-5V8Zm0 20V12L2 8m10 4 10-4M7 5l10 5v4',
  arrow:'M4 12h16m-7-7 7 7-7 7',
  next:'M6 18 18 6M7 6h11v11',
  globe:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
  win:'M2 5l9-1v7H2Zm12-1 8-1v8h-8ZM2 14h9v7l-9-1Zm12 0h8v8l-8-1Z',
  menu:'M3 6h18M3 12h18M3 18h18',
  shield:'M12 2 21 5v6q0 7-9 11-9-4-9-11V5Zm-4 10 3 3 5-6',
  activity:'M2 12h5l3-7 4 14 3-7h5',
  lock:'M5 11h14v11H5Zm3 0V7a4 4 0 0 1 8 0v4m-4 4v3',
  audit:'M5 3h10l4 4v14H5Zm9 0v5h5M8 12h8m-8 4h8',
  refresh:'M20 7a9 9 0 0 0-16 5m16-10v5h-5M4 17a9 9 0 0 0 16-5m-16 10v-5h5'
};
const i = k => `<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[k]}"/></svg>`;
const logo = () => '<a class="brand" href="#home" aria-label="FronchGuard"><img src="assets/fg1-blue.svg" alt=""><span>FRONCHGUARD</span></a>';
const downloadText = () => t('Descargar FronchGuard|Download FronchGuard|Baixar FronchGuard');
const accountText = () => t('Mi cuenta|My account|Minha conta');
const menu = () => `<header><div class="wrap bar">${logo()}
<nav id="links" aria-label="${t('Navegación principal|Main navigation|Navegação principal')}">
${[['tech','Protección|Protection|Proteção'],['servers','Servidores|Servers|Servidores'],['download','Descargas|Downloads|Downloads'],['docs','Soporte|Support|Suporte']].map(([a,b])=>`<a href="#${a}">${t(b)}</a>`).join('')}</nav>
<div class="tools"><label class="lang">${i('globe')}<select aria-label="${t('Idioma|Language|Idioma')}" id="lang">${['ES','EN','PT'].map((s,j)=>`<option ${j===lang?'selected':''}>${s}</option>`).join('')}</select></label>
<a class="btn thin account-link" href="central/index.html" aria-label="${accountText()}">${i('user')}<span>${accountText()}</span></a>
<button id="hamb" aria-label="${t('Abrir menú|Open menu|Abrir menu')}" aria-controls="links" aria-expanded="false">${i('menu')}</button></div></div></header>`;
const items = [
  ['pc','Integridad del juego|Game integrity|Integridade do jogo','Comprobaciones de integridad y registro de módulos.|Integrity checks and module reporting.|Verificações de integridade e registro de módulos.'],
  ['shield','Protección del servidor|Server protection|Proteção do servidor','Limita la información sobre rivales ocultos.|Limits information about hidden opponents.|Limita informações sobre adversários ocultos.'],
  ['central','Acceso y cuenta|Access and account|Acesso e conta','Verifica la autorización antes de jugar.|Verifies authorization before playing.|Verifica a autorização antes de jogar.']
];
function home() {
  const head = t('Competí en/igualdad.|Compete on/equal terms.|Compita em/igualdade.').split('/');
  return menu()+`<main>
<section class="hero">
  <div class="wrap intro">
    <p class="hero-tag">ANTI-CHEAT · COUNTER-STRIKE 1.6</p>
    <h1>${head[0]}<br><em>${head[1]}</em></h1>
    <p class="hero-copy">${t('FronchGuard protege la competencia en Counter-Strike 1.6 con una arquitectura que integra seguridad del cliente, control de acceso y protección del servidor.|FronchGuard protects competitive Counter-Strike 1.6 with an architecture that combines client security, access control and server-side protection.|O FronchGuard protege a competição no Counter-Strike 1.6 com uma arquitetura que integra segurança do cliente, controle de acesso e proteção do servidor.')}</p>
    <div class="actions"><a class="btn primary" href="#download">${i('down')} ${downloadText()}</a><a class="btn secondary" href="#start">${t('Cómo empezar|Getting started|Como começar')} ${i('arrow')}</a></div>
    <div class="compat">${i('win')} Windows <span></span> Steam <span class="compat-dot">·</span> GoldClient</div>
  </div>
</section>
<div class="feature-band"><div class="wrap features">
  ${items.map(([icon,heading,desc])=>`<article class="feature">${i(icon)}<div><h3>${t(heading)}</h3><p>${t(desc)}</p></div></article>`).join('')}
</div></div>
<section class="wrap block" id="start">
  <div class="section-head"><h2>${t('Empezá a jugar|Get started|Comece a jogar')}</h2><p>${t('Una cuenta, un cliente y acceso a partidas protegidas.|One account, one client and access to protected matches.|Uma conta, um cliente e acesso a partidas protegidas.')}</p></div>
  <div class="steps">
    ${[
      ['user','Creá tu cuenta|Create your account|Crie sua conta','Confirmá tu correo para activar el acceso a tu cuenta.|Verify your email to activate your account access.|Confirme seu e-mail para ativar o acesso à conta.','Crear cuenta|Create account|Criar conta','central/index.html'],
      ['down','Descargá el cliente|Download the client|Baixe o cliente','FronchGuard es gratuito para jugadores. Revisá los requisitos de Windows.|FronchGuard is free for players. Check the Windows requirements.|FronchGuard é gratuito para jogadores. Confira os requisitos do Windows.','Ir a descargas|Go to downloads|Ir para downloads','#download'],
      ['pc','Entrá al juego|Launch the game|Entre no jogo','Abrí FronchGuard, iniciá sesión y elegí Steam o GoldClient. Mantenelo abierto mientras jugás.|Open FronchGuard, sign in and choose Steam or GoldClient. Keep it open while you play.|Abra o FronchGuard, entre na conta e escolha Steam ou GoldClient. Mantenha-o aberto enquanto joga.','Consultar ayuda|Get help|Consultar ajuda','#docs']
    ].map(([icon,heading,desc,label,url])=>`<article class="step"><div class="step-icon">${i(icon)}</div><h3>${t(heading)}</h3><p>${t(desc)}</p><a class="text-link" href="${url}">${t(label)} ${i('arrow')}</a></article>`).join('')}
  </div>
</section>
<section class="section-dark" id="tech"><div class="wrap block">
  <div class="section-head"><h2>${t('Protección desde el inicio hasta el final de la partida|Protection from launch to the final round|Proteção do início ao fim da partida')}</h2><p>${t('La seguridad no depende de una sola comprobación. FronchGuard combina controles de integridad, identidad y acceso con medidas de protección aplicadas directamente en el servidor.|Security does not depend on a single check. FronchGuard combines integrity, identity and access controls with protection applied directly on the server.|A segurança não depende de uma única verificação. O FronchGuard combina controles de integridade, identidade e acesso com medidas de proteção aplicadas diretamente no servidor.')}</p></div>
  <div class="protection-grid">
    ${[
      ['pc','Integridad del cliente|Client integrity|Integridade do cliente','El cliente comprueba la integridad de componentes y registra información de los módulos durante la sesión. Estas comprobaciones aportan información para evaluar el entorno de juego.|The client verifies component integrity and records module information during the session. These checks provide information for evaluating the game environment.|O cliente verifica a integridade dos componentes e registra informações de módulos durante a sessão. Essas verificações fornecem informações para avaliar o ambiente de jogo.'],
      ['activity','Supervisión durante la partida|In-game monitoring|Monitoramento durante a partida','La sesión de juego se mantiene vinculada a FronchGuard mientras el jugador está conectado. La supervisión mantiene el vínculo de sesión y permite detectar su interrupción; una alerta técnica no equivale a una sanción confirmada.|The game session remains linked to FronchGuard while the player is connected. Monitoring detects interruptions to the session; a technical alert is not a confirmed penalty.|A sessão de jogo permanece vinculada ao FronchGuard enquanto o jogador está conectado. O monitoramento identifica interrupções da sessão; um alerta técnico não equivale a uma sanção confirmada.'],
      ['win','Seguridad del sistema|System security|Segurança do sistema','El cliente consulta el estado de Secure Boot, TPM 2.0, VBS, integridad de memoria y otras protecciones de Windows. Estas comprobaciones ayudan a identificar ajustes de seguridad que requieren atención.|The client checks the status of Secure Boot, TPM 2.0, VBS, memory integrity and other Windows protections. These checks help identify security settings that need attention.|O cliente consulta o estado do Secure Boot, TPM 2.0, VBS, integridade de memória e outras proteções do Windows. Essas verificações ajudam a identificar configurações que exigem atenção.'],
      ['lock','Identidad y autorización|Identity and authorization|Identidade e autorização','La identidad del dispositivo se vincula a la cuenta del jugador mediante credenciales criptográficas, con protección de clave mediante TPM. Central y el servidor validan la autorización de acceso para cada sesión protegida.|The device identity is linked to the player account through cryptographic credentials, with TPM-backed key protection. Central and the server validate access authorization for each protected session.|A identidade do dispositivo é vinculada à conta do jogador por credenciais criptográficas, com proteção de chave por TPM. A Central e o servidor validam a autorização de acesso para cada sessão protegida.'],
      ['shield','Protección Anti-Wallhack y Anti-ESP|Anti-Wallhack and Anti-ESP|Proteção Anti-Wallhack e Anti-ESP','Los controles de visibilidad del servidor reducen la exposición de información sobre oponentes ocultos. Esta capa complementa las comprobaciones del cliente y limita la información que ciertas trampas visuales podrían utilizar.|Server-side visibility controls reduce exposure of information about hidden opponents. This layer complements client checks and limits the information that certain visual cheats could use.|Os controles de visibilidade do servidor reduzem a exposição de informações sobre oponentes ocultos. Essa camada complementa as verificações do cliente e limita as informações que certas trapaças visuais poderiam utilizar.'],
      ['audit','Evidencias y revisión|Evidence and review|Evidências e revisão','Los eventos de seguridad se registran para facilitar la investigación de incidentes y la revisión de decisiones. Una anomalía, una incompatibilidad del equipo o una pérdida de conexión no constituyen por sí solas una trampa confirmada.|Security events are recorded to support incident investigation and decision review. An anomaly, device incompatibility or connection loss alone does not establish confirmed cheating.|Eventos de segurança são registrados para facilitar a investigação de incidentes e a revisão de decisões. Uma anomalia, incompatibilidade do computador ou perda de conexão, por si só, não comprova trapaça.']
    ].map(([icon,heading,desc])=>`<article class="protection-card"><div class="protection-icon">${i(icon)}</div><h3>${t(heading)}</h3><p>${t(desc)}</p></article>`).join('')}
  </div>
  <div class="tech-grid protection-example">
    <div class="demo-card">
      <div class="demo-head"><h3>${t('Visibilidad de los rivales|Opponent visibility|Visibilidade dos adversários')}</h3><span id="demoState" class="demo-state"></span></div>
      <div class="scene" id="scene" aria-label="${t('Ejemplo ilustrativo de visibilidad detrás de un muro|Illustrative example of visibility behind a wall|Exemplo ilustrativo de visibilidade atrás de uma parede')}">
        <div class="wall"></div><div class="target" aria-hidden="true"><svg viewBox="0 0 80 135"><path d="M32 20Q30 3 43 4Q57 4 57 19L53 20L51 27L63 33L67 54L59 60L58 75L66 95L63 124L69 131H51L50 102L43 84L34 105L27 127L27 132H9L11 126L16 122L20 96L29 72L29 57L21 50L12 45L2 45V39H23L30 34L35 29L35 22Z"/></svg></div><div class="cross" aria-hidden="true">+</div>
        <span class="scene-label">${t('Demostración ilustrativa|Illustrative demo|Demonstração ilustrativa')}</span>
      </div>
      <div class="demo-bottom"><p id="message" role="status" aria-live="polite"></p><button class="btn secondary" id="compare"></button></div>
    </div>
    <div class="protection-explain">
      <h3>${t('La protección empieza en el servidor|Protection starts on the server|A proteção começa no servidor')}</h3>
      <p>${t('Un wallhack o ESP intenta aprovechar información del juego para mostrar posiciones que el jugador no debería conocer. La protección de visibilidad reduce la exposición de esos datos desde el servidor, en lugar de depender únicamente de detectar una trampa instalada en el equipo.|A wallhack or ESP attempts to use game information to reveal positions the player should not know. Visibility protection reduces the exposure of this data on the server, rather than relying solely on detecting a cheat installed on the device.|Um wallhack ou ESP tenta usar informações do jogo para revelar posições que o jogador não deveria conhecer. A proteção de visibilidade reduz a exposição desses dados no servidor, em vez de depender apenas da detecção de uma trapaça instalada no computador.')}</p>
      <p>${t('El objetivo es preservar la experiencia original de Counter-Strike: jugar con las plataformas compatibles, sin modelos ni recursos personalizados impuestos por FronchGuard.|The goal is to preserve the original Counter-Strike experience: play on supported platforms without custom models or assets imposed by FronchGuard.|O objetivo é preservar a experiência original do Counter-Strike: jogar nas plataformas compatíveis, sem modelos ou recursos personalizados impostos pelo FronchGuard.')}</p>
      <div class="protection-note">${i('shield')}<p>${t('Ningún anti-cheat puede garantizar la ausencia total de trampas. Las distintas capas de protección reducen riesgos y ayudan a aplicar decisiones basadas en evidencias.|No anti-cheat can guarantee a completely cheat-free environment. Multiple protection layers reduce risk and support evidence-based decisions.|Nenhum anti-cheat pode garantir a ausência total de trapaças. As diferentes camadas de proteção reduzem riscos e auxiliam decisões baseadas em evidências.')}</p></div>
    </div>
  </div>
</div></section>
<section class="wrap block" id="servers">
  <div class="section-head"><h2>${t('Servidores|Servers|Servidores')}</h2></div>
  <div class="server-grid">
    <article class="server-card">${i('server')}<h3>${t('Dónde jugar|Where to play|Onde jogar')}</h3><p>${t('Consultá con el administrador la dirección del servidor habilitado por FronchGuard. El acceso requiere una cuenta y una sesión autorizada.|Ask the administrator for the address of the FronchGuard-enabled server. Access requires an account and an authorized session.|Consulte o administrador para obter o endereço do servidor habilitado pelo FronchGuard. O acesso exige conta e sessão autorizada.')}</p><a class="text-link" href="#start">${t('Preparar mi equipo|Prepare my device|Preparar meu computador')} ${i('arrow')}</a></article>
    <article class="server-card" id="protect">${i('shield')}<h3>${t('Administradores|Server administrators|Administradores')}</h3><p>${t('FronchGuard integra protección del servidor y autorización de jugadores. La incorporación de servidores externos y las licencias comerciales todavía no están disponibles.|FronchGuard integrates server protection and player authorization. External server onboarding and commercial licenses are not yet available.|O FronchGuard integra proteção do servidor e autorização de jogadores. O cadastro de servidores externos e as licenças comerciais ainda não estão disponíveis.')}</p><a class="text-link" href="#docs">${t('Información para administradores|Information for administrators|Informações para administradores')} ${i('arrow')}</a></article>
  </div>
</section>
<section class="section-dark" id="download"><div class="wrap block">
  <div class="download-card">
    <div class="download-main"><div class="download-platform">${i('win')} Windows</div><h2>${t('Descargá FronchGuard|Download FronchGuard|Baixe o FronchGuard')}</h2>
    <p>${t('Cliente gratuito para Counter-Strike 1.6, compatible con Steam y GoldClient. Una única aplicación para gestionar tu acceso y mantener tu protección durante la partida.|Free client for Counter-Strike 1.6, compatible with Steam and GoldClient. One application to manage your access and maintain protection during matches.|Cliente gratuito para Counter-Strike 1.6, compatível com Steam e GoldClient. Um aplicativo para gerenciar o acesso e manter a proteção durante as partidas.')}</p>
    <a id="package" class="btn primary" href="${portal}descargar/FronchGuard-Setup.exe">${i('down')} ${downloadText()}</a>
    <p id="releaseNote" class="release-note" aria-live="polite"></p>
    <div class="update-info">${i('refresh')}<div><h3>${t('Versiones verificables|Verifiable releases|Versões verificáveis')}</h3><p>${t('Cada descarga oficial incluye un manifiesto firmado y su huella SHA-256. Las nuevas versiones se descargan desde este portal.|Each official download includes a signed manifest and its SHA-256 hash. New releases are downloaded from this portal.|Cada download oficial inclui um manifesto assinado e seu hash SHA-256. Novas versões são baixadas neste portal.')}</p></div></div>
    <details class="release-details"><summary>${t('Datos de verificación · 0.9.4|Verification details · 0.9.4|Dados de verificação · 0.9.4')}</summary>
      <p><strong>SHA-256</strong><code>${release.sha256}</code></p>
      <div class="release-links"><a href="${portal}descargar/bundle413.txt">${t('Manifiesto del archivo|File manifest|Manifesto do arquivo')}</a><a href="${portal}descargar/bundle413.sig">${t('Firma Ed25519|Ed25519 signature|Assinatura Ed25519')}</a></div>
      <p>${t('La firma del manifiesto permite verificar el archivo publicado. No es una firma de editor de Windows.|The manifest signature verifies the published file. It is not a Windows publisher signature.|A assinatura do manifesto permite verificar o arquivo publicado. Não é uma assinatura de editor do Windows.')}</p>
    </details>
    </div>
    <div class="requirements"><h3>${t('Seguridad del equipo|Device security|Segurança do computador')}</h3><ul>
    <li>${t('Windows actualizado|Up-to-date Windows|Windows atualizado')}</li>
    <li>UEFI · Secure Boot</li><li>TPM 2.0</li><li>VBS · HVCI · KMCI</li>
    <li>${t('Bloqueo de controladores vulnerables|Vulnerable driver blocklist|Bloqueio de drivers vulneráveis')}</li>
    </ul><p>${t('Consultá el estado de estas protecciones desde Seguridad de Windows en el cliente antes de jugar.|Review the status of these protections in the client’s Windows Security section before playing.|Confira o estado dessas proteções na seção de segurança do Windows do cliente antes de jogar.')}</p></div>
  </div>
</div></section>
<section class="wrap block support" id="docs">
  <div class="section-head"><h2>${t('Ayuda y soporte|Help & support|Ajuda e suporte')}</h2><p>${t('Respuestas a las preguntas más comunes.|Answers to frequently asked questions.|Respostas às perguntas mais frequentes.')}</p></div>
  ${[
    ['¿Cómo empiezo a jugar?|How do I start playing?|Como começo a jogar?','Creá tu cuenta, confirmá tu correo y abrí FronchGuard antes de iniciar Counter-Strike. Elegí Steam o GoldClient desde el selector y conectate a tu servidor. No cierres FronchGuard mientras jugás.|Create your account, verify your email and open FronchGuard before starting Counter-Strike. Choose Steam or GoldClient in the launcher and connect to your server. Keep FronchGuard open while playing.|Crie sua conta, confirme o e-mail e abra o FronchGuard antes do Counter-Strike. Escolha Steam ou GoldClient no seletor e conecte-se ao servidor. Não feche o FronchGuard enquanto joga.'],
    ['¿Qué hago si Windows muestra una advertencia?|What if Windows displays a warning?|E se o Windows mostrar um aviso?','El cliente todavía no cuenta con firma Authenticode. Descargá únicamente desde el portal oficial y verificá el archivo. No desactives SmartScreen ni las protecciones de Windows. Si no podés verificar la descarga, no la ejecutes.|The client does not yet have an Authenticode signature. Download only from the official portal and verify the file. Do not disable SmartScreen or Windows security protections. If you cannot verify the download, do not run it.|O cliente ainda não tem assinatura Authenticode. Baixe somente pelo portal oficial e verifique o arquivo. Não desative o SmartScreen nem as proteções do Windows. Se não puder verificar o download, não execute o arquivo.'],
    ['¿Cómo recupero mi cuenta?|How can I recover my account?|Como recupero minha conta?','Usá la opción «Olvidé mi contraseña» en FronchGuard. Necesitás tu correo y el código de recuperación. No compartas tu contraseña ni tus códigos.|Use the “Forgot password” option in FronchGuard. You need your email and recovery code. Do not share your password or codes.|Use a opção de recuperação de senha no FronchGuard. Você precisa do seu e-mail e código de recuperação. Não compartilhe sua senha nem seus códigos.'],
    ['¿Cómo incorporo mi servidor?|How can I onboard my server?|Como cadastro meu servidor?','Por el momento el acceso se realiza en el servidor habilitado por FronchGuard. La incorporación de servidores de terceros no está abierta.|Access is currently available on the server enabled by FronchGuard. Third-party server onboarding is not open.|O acesso está disponível no servidor habilitado pelo FronchGuard. O cadastro de servidores de terceiros não está aberto.'],
    ['¿Una alerta de seguridad implica un ban?|Does a security alert mean a ban?|Um alerta de segurança significa banimento?','No. Las comprobaciones pueden impedir el acceso por incompatibilidad o pérdida de autorización. Las sanciones por trampas requieren una revisión de las evidencias.|No. Checks may prevent access due to incompatibility or loss of authorization. Cheating penalties require evidence review.|Não. As verificações podem impedir o acesso por incompatibilidade ou perda de autorização. Sanções por trapaças exigem revisão das evidências.'],
    ['¿FronchGuard cambia los archivos del juego?|Does FronchGuard change game files?|O FronchGuard altera os arquivos do jogo?','FronchGuard está diseñado para trabajar con las plataformas compatibles y conservar la experiencia original de Counter-Strike, sin distribuir versiones modificadas del juego.|FronchGuard is designed to work with supported platforms and preserve the original Counter-Strike experience without distributing modified versions of the game.|O FronchGuard foi projetado para trabalhar com plataformas compatíveis e preservar a experiência original do Counter-Strike, sem distribuir versões modificadas do jogo.'],
    ['Privacidad y términos|Privacy and terms|Privacidade e termos','Central gestiona tu cuenta y verifica el correo. Los documentos legales definitivos continúan en revisión. Si necesitás ayuda, consultá al administrador de tu servidor.|Central manages your account and verifies your email. Final legal documents are still under review. If you need help, contact your server administrator.|A Central gerencia sua conta e verifica o e-mail. Os documentos legais definitivos continuam em revisão. Se precisar de ajuda, consulte o administrador do servidor.']
  ].map(([q,a])=>`<details class="faq"><summary>${t(q)}</summary><p>${t(a)}</p></details>`).join('')}
</section>
</main>${footer()}`;
}
function footer() { return `<footer><div class="wrap footer-row">${logo()}<span class="footer-copy">Counter-Strike 1.6</span><nav aria-label="${t('Enlaces del pie de página|Footer links|Links do rodapé')}"><a href="#docs">${t('Soporte|Support|Suporte')}</a><a href="central/index.html">${accountText()} ${i('next')}</a></nav></div></footer>`; }
function compare() {
  $('#scene').classList.toggle('protected', protectedView);
  $('#demoState').textContent = protectedView ? t('Con protección|Protected|Com proteção') : t('Sin protección|Unprotected|Sem proteção');
  $('#demoState').classList.toggle('unprotected', !protectedView);
  $('#compare').textContent = protectedView ? t('Ver sin protección|View unprotected|Ver sem proteção') : t('Ver con protección|View protected|Ver com proteção');
  $('#message').textContent = protectedView ? t('El rival oculto no aparece en este ejemplo.|The hidden opponent is not shown in this example.|O adversário oculto não aparece neste exemplo.') : t('La silueta indica la posición del rival oculto.|The outline indicates the hidden opponent’s position.|A silhueta indica a posição do adversário oculto.');
}
function validity() {
  const now = Date.now() / 1000, valid = now >= release.from && now < release.until, button = $('#package');
  button.href = valid ? portal + 'descargar/FronchGuard-Setup.exe' : portal;
  button.innerHTML = valid ? i('down') + ' ' + downloadText() : t('Consultar versión vigente|Check current release|Consultar versão atual') + ' ' + i('arrow');
  $('#releaseNote').textContent = valid ? t('Versión|Version|Versão') + ' ' + release.version : t('Consultá el portal para obtener la versión vigente.|Check the portal for the current release.|Consulte o portal para obter a versão vigente.');
}
function closeNav() {
  $('#links').classList.remove('open');
  $('#hamb').setAttribute('aria-expanded', 'false');
  $('#hamb').setAttribute('aria-label', t('Abrir menú|Open menu|Abrir menu'));
}
function render() {
  document.documentElement.lang = ['es','en','pt'][lang];
  document.title = t('FronchGuard — Anti-cheat para Counter-Strike 1.6|FronchGuard — Anti-cheat for Counter-Strike 1.6|FronchGuard — Anti-cheat para Counter-Strike 1.6');
  app.innerHTML = home();
  compare(); validity();
  $('#lang').onchange = e => { lang = e.target.selectedIndex; render(); $('#lang').focus(); };
  $('#compare').onclick = () => { protectedView = !protectedView; compare(); };
  $('#hamb').onclick = () => {
    const open = $('#links').classList.toggle('open');
    $('#hamb').setAttribute('aria-expanded', String(open));
    $('#hamb').setAttribute('aria-label', open ? t('Cerrar menú|Close menu|Fechar menu') : t('Abrir menú|Open menu|Abrir menu'));
  };
  $('#links').onclick = closeNav;
}
document.addEventListener('keydown', e => { if (e.key === 'Escape' && $('#links').classList.contains('open')) { closeNav(); $('#hamb').focus(); } });
window.addEventListener('pageshow', validity);
render();
