const http = require('node:http');
const { randomUUID, timingSafeEqual } = require('node:crypto');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const VERSION = '0.12.0';
const os = require('node:os');
delete process.env.DEBUG;
delete process.env.PWDEBUG;
const PORT = Number(process.env.PORT || 3000);
const TOKEN = process.env.LAB_TOKEN || '';
const TIMEOUT = 15000;
const MAX_HTML = 6 * 1024 * 1024;
const ITEMS = ['326200884907', '126789113092', '324069969733'];
let running = false, latest = null, liveRunConsumed = false;
const LIVE_AUTHORIZED = process.env.EBAY_AUTOMATION_AUTHORIZED === '1';
const APPROVED_URL = String(process.env.EBAY_APPROVED_TEST_URL || '').trim();
let activeTimeline = null;
const snapshots = new Map();
const snapshotTimeline = [];
const HISTORY = [
  {version:'0.5.0', observation:'HTTP 403 en las tres publicaciones mediante Node.js Fetch.'},
  {version:'0.7.0', observation:'Chromium operativo. Primera publicación HTTP 403. Detector de verificación humana en intento de login HTTP 200; contraseña no enviada.'},
  {version:'0.8.0', observation:'IPv4 estática e IPv6 operativas. Chromium devuelve HTTP 403 de Akamai; login no ejecutado.'},
  {version:'0.10.0', observation:'Chromium shell y completo headless correctos en controles; Xvfb no arrancó; Firefox y WebKit sin bibliotecas; Chrome y Edge no instalados.'},
  {version:'0.11.0', observation:'11/11 modalidades correctas en controles. Ninguna consulta nueva a eBay.'}
];
const STATUS_TEXT = {PASS:'Correcto', PARTIAL:'Resultado parcial', OBSERVED:'Respuesta recibida', ERROR:'Error técnico', NOT_RUN:'Prueba no ejecutada', HTTP_ERROR:'Respuesta HTTP no exitosa', NO_RECORDS:'Sin registros DNS',ACCESS_RESTRICTED:'Acceso restringido',UNCONFIRMED_PAGE:'Página no confirmada'};
const TEST_TEXT = {control_https:'HTTPS de Node.js (example.com)', xvfb:'Pantalla virtual Xvfb',runtime_info:'Entorno de ejecución',control_tls:'TLS de control (example.com)'};
const testLabel = name => TEST_TEXT[name] || name;
function log(event, message, data = {}) {
  const entry={time:new Date().toISOString(),event,message,...data};
  if(activeTimeline) activeTimeline.push(entry);
  const details=Object.keys(data).length ? ' | '+JSON.stringify(data) : '';
  console.log(`[${entry.time}] [${event}] ${message}${details}`);
}
function auth(req) {
  const a = Buffer.from(req.headers.authorization || ''), b = Buffer.from(`Bearer ${TOKEN}`);
  return Boolean(TOKEN) && a.length === b.length && timingSafeEqual(a, b);
}
function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(typeof body === 'string' ? body : JSON.stringify(body, null, 2));
}
function safeError(e) {
  const raw=String(e?.message||'');
  const code=e?.displayDiagnostic?.code || e?.cause?.code || e?.code || raw.match(/net::(ERR_[A-Z0-9_]+)/)?.[1] || null;
  const safeCode=typeof code==='string' && /^(?:ERR_|E)[A-Z0-9_]{1,64}$/.test(code)?code:null;
  let reason='UNCLASSIFIED_ERROR', detail='Error no clasificado; no se exporta el mensaje original por seguridad.';
  if(/xvfb|missing x server|missing.*display|no display|failed to open display/i.test(raw)) {reason='DISPLAY_UNAVAILABLE';detail='No se pudo iniciar la pantalla virtual Xvfb.';}
  else if(/executable doesn.t exist|browser executable|could not find chromium|distribution .* is not found/i.test(raw)) {reason='BROWSER_BINARY_MISSING'; detail='No se encontró el ejecutable del navegador. Revisar instalación en Build Logs.';}
  else if(/missing dependencies|shared libraries|cannot open shared object|host system is missing/i.test(raw)) {reason='BROWSER_DEPENDENCIES_MISSING';detail='Faltan bibliotecas del sistema requeridas por el navegador.';}
  else if(/sandbox/i.test(raw)&&/failed|error|no usable/i.test(raw)) {reason='BROWSER_SANDBOX_ERROR';detail='El entorno no permite arrancar el navegador con su configuración actual.';}
  else if(/out of memory|ENOMEM|oom.kill/i.test(raw)||safeCode==='ENOMEM') {reason='MEMORY_ERROR';detail='Memoria insuficiente o proceso terminado por el sistema.';}
  else if(e?.name==='TimeoutError'||e?.name==='AbortError'||/timeout|timed out/i.test(raw)||safeCode==='ETIMEDOUT') {reason='TIMEOUT';detail='Se agotó el tiempo de espera.';}
  else if(/target.*closed|browser.*closed|browser.*exited/i.test(raw)) {reason='BROWSER_CLOSED';detail='El navegador o la página se cerró antes de completar la prueba.';}
  else if(/ERR_BLOCKED_BY_ADMINISTRATOR|ERR_BLOCKED_BY_CLIENT/.test(safeCode||'')) {reason='ENVIRONMENT_POLICY_BLOCK';detail='El entorno o navegador bloqueó la navegación de control.';}
  else if(/ERR_NAME_NOT_RESOLVED|ENOTFOUND|EAI_AGAIN/.test(safeCode||'')) {reason='DNS_ERROR';detail='No se pudo resolver el nombre del servidor.';}
  else if(/ERR_CERT|CERT_|TLS/.test(safeCode||'')) {reason='TLS_ERROR';detail='No se pudo verificar la conexión TLS.';}
  else if(/ENETUNREACH|EHOSTUNREACH|ERR_ADDRESS_UNREACHABLE|ECONNREFUSED|ECONNRESET|ERR_CONNECTION/.test(safeCode||'')) {reason='CONNECTION_ERROR';detail='No se pudo establecer o mantener la conexión.';}
  else if(safeCode==='MODULE_NOT_FOUND') {reason='MODULE_MISSING';detail='No está instalada una dependencia de Node.js.';}
  else if(/response exceeded size limit/i.test(raw)) {reason='SIZE_LIMIT';detail='La respuesta supera el límite de seguridad.';}
  if(e?.displayDiagnostic) return {status:'ERROR',error_type:'Error',code:safeCode,error_reason:e.displayDiagnostic.reason,error_detail:e.displayDiagnostic.detail,display_exit_code:e.displayDiagnostic.exitCode??null,display_signal:e.displayDiagnostic.signal??null,display_stderr:e.displayDiagnostic.stderr??null};
  const libraries=[...new Set(raw.match(/\b(?:lib|ld-)[A-Za-z0-9_+.\-]+\.so(?:\.[0-9]+)*/g)||[])].slice(0,30);
  if(libraries.length && /not found|missing|cannot open shared object/i.test(raw)) return {status:'ERROR',error_type:'Error',code:safeCode,error_reason:'BROWSER_DEPENDENCIES_MISSING',error_detail:'Faltan bibliotecas del sistema.',missing_library_candidates:libraries};
  return {status:'ERROR',error_type:e?.name==='TimeoutError'?'TimeoutError':'Error',code:safeCode,error_reason:reason,error_detail:detail};
}
function inspect(html, item = null) {
  let blocks = 0, invalid = 0; const products = [];
  function visit(node, depth = 0) {
    if (!node || typeof node !== 'object' || depth > 18) return;
    if ([node['@type']].flat().some(v => typeof v === 'string' && /(?:^|\/)Product$/i.test(v))) products.push(node);
    for (const child of Object.values(node)) if (child && typeof child === 'object') visit(child, depth + 1);
  }
  for (const match of html.matchAll(/<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    blocks++; try { visit(JSON.parse(match[1])); } catch { invalid++; }
  }
  const matching = item ? products.filter(p => [p.url,p.productID,p.sku,p.offers?.url].some(v => typeof v === 'string' && new RegExp('(?:^|[^0-9])'+item+'(?:$|[^0-9])').test(v))) : [];
  const p = matching.length === 1 ? matching[0] : !item && products.length === 1 ? products[0] : {};
  const identity = matching.length === 1 ? 'MATCHED' : matching.length > 1 ? 'AMBIGUOUS' : item ? 'NOT_CONFIRMED' : 'NOT_REQUESTED';
  const offers = p.offers ? [p.offers].flat() : [], o = offers.length === 1 ? offers[0] : {};
  const price = String(o.price ?? ''), currency = String(o.priceCurrency ?? '');
  const imageCount = new Set([p.image].flat().map(x => typeof x === 'string' ? x : x?.url || x?.contentUrl).filter(x => typeof x === 'string' && /^https?:\/\//i.test(x))).size;
  const signal = String(o.availability ?? '').split('/').pop();
  const availability = ['InStock','OutOfStock','SoldOut','Discontinued','PreOrder','LimitedAvailability'].includes(signal) ? signal : 'UNKNOWN';
  return { bytes: Buffer.byteLength(html), json_ld_blocks: blocks, invalid_json_ld_blocks: invalid, product_nodes: products.length, identity,
    open_graph_present: /(?:property|name)\s*=\s*["']og:/i.test(html), title_present: typeof p.name === 'string' && !!p.name.trim(),
    price: /^\d{1,10}(?:\.\d{1,4})?$/.test(price) ? price : null, currency: /^[A-Z]{3}$/.test(currency) ? currency : null,
    image_count: imageCount, description_length: typeof p.description === 'string' ? p.description.length : 0,
    availability_signal: availability, verified_available: false };
}
function decodeText(text) {
  return String(text || '').replace(/&#(x[0-9a-f]+|[0-9]+);/gi, (_, n) => {
    const value = n[0].toLowerCase() === 'x' ? parseInt(n.slice(1), 16) : Number(n);
    return value > 0 && value <= 0x10ffff ? String.fromCodePoint(value) : ' ';
  }).replace(/&(?:nbsp|amp|lt|gt|quot|apos);/gi, x => ({'&nbsp;':' ','&amp;':'&','&lt;':'<','&gt;':'>','&quot;':'"','&apos;':"'"}[x.toLowerCase()] || ' '));
}
function normalizedText(text) {
  return decodeText(String(text || '').replace(/<[^>]*>/g,' ')).normalize('NFD').replace(/\p{M}/gu,'').replace(/\s+/g,' ').trim().toLowerCase();
}
function readAttributes(tag) {
  const attrs = Object.create(null);
  const content = tag.replace(/^<\s*[\w:-]+/,'').replace(/\/?\s*>$/,'');
  for (const m of content.matchAll(/([^\s=<>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
    const name=m[1].toLowerCase();
    if (!(name in attrs)) attrs[name] = decodeText(m[2] ?? m[3] ?? m[4] ?? '');
  }
  return attrs;
}
function stripInactiveMarkup(html) {
  return html.replace(/<!--[\s\S]*?-->/g,' ').replace(/<(script|style|template|noscript|svg)\b[^>]*>[\s\S]*?<\/\1\s*>/gi,' ');
}
function inspectPageSnapshot(html, declaredKind, item = null) {
  const source = String(html || '');
  const staticMarkup = stripInactiveMarkup(source);
  const body = staticMarkup.match(/<body\b[^>]*>([\s\S]*?)<\/body\s*>/i)?.[1] || staticMarkup;
  const title = normalizedText(staticMarkup.match(/<title\b[^>]*>([\s\S]*?)<\/title\s*>/i)?.[1] || '');
  const headings = Array.from(body.matchAll(/<h[1-3]\b[^>]*>([\s\S]*?)<\/h[1-3]\s*>/gi), m => normalizedText(m[1]));
  const text = normalizedText(body);
  const primaryText = [title,...headings].join(' ');
  const controls = Array.from(body.matchAll(/<input\b[^>]*>/gi), m => readAttributes(m[0]));
  const links = Array.from(body.matchAll(/<a\b[^>]*>([\s\S]*?)<\/a\s*>/gi), m => normalizedText(m[1]));
  const formCount = Array.from(body.matchAll(/<form\b[^>]*>/gi)).length;
  const passwordFields = controls.filter(a => a.type?.toLowerCase() === 'password');
  const identityFields = controls.filter(a => a.type?.toLowerCase() === 'email' || a.autocomplete?.toLowerCase().split(/\s+/).includes('username'));
  const guestMarker = links.some(t => /^(?:sign in|inicia sesion|iniciar sesion|log in)$/.test(t));
  const signOutMarker = links.some(t => /^(?:sign out|log out|cerrar sesion)$/.test(t));
  const challengeSignals = [];
  if (/verify (?:that )?you(?: are|'re) (?:a )?human|verifica que (?:eres|sos) human|comprueba que (?:eres|sos) human|pardon our interruption|security check|verificacion de seguridad/.test(primaryText)) challengeSignals.push('CHALLENGE_HEADING');
  if (/verify (?:that )?you(?: are|'re) (?:a )?human|verifica que (?:eres|sos) human|comprueba que (?:eres|sos) human/.test(text)) challengeSignals.push('CHALLENGE_TEXT_CANDIDATE');
  if (/access denied|acceso denegado|request blocked|error page/.test(primaryText)) challengeSignals.push('ACCESS_ERROR_HEADING');
  const sourceOnlyChallenge = /captcha|recaptcha|hcaptcha/i.test(source) && !/captcha|recaptcha|hcaptcha/i.test(text);
  let pageType = 'UNKNOWN';
  if (challengeSignals.includes('ACCESS_ERROR_HEADING')) pageType = 'ACCESS_ERROR_SNAPSHOT';
  else if (challengeSignals.includes('CHALLENGE_HEADING')) pageType = 'CHALLENGE_CANDIDATE_SNAPSHOT';
  else if (passwordFields.length && formCount) pageType = 'SIGNIN_FORM_CANDIDATE';
  else if (declaredKind === 'listing') pageType = 'LISTING_SNAPSHOT';
  else if (guestMarker || signOutMarker) pageType = 'HOME_OR_ACCOUNT_SNAPSHOT';
  const lang = staticMarkup.match(/<html\b[^>]*\blang\s*=\s*["']([a-z]{2}(?:-[a-zA-Z]{2,8})?)["']/i)?.[1] || null;
  return {
    source:'MANUALLY_SAVED_HTML',
    declared_kind:declaredKind,
    page_type_candidate:pageType,
    language:lang,
    html_bytes:Buffer.byteLength(source),
    title_present:!!title,
    form_count:formCount,
    email_or_username_fields:identityFields.length,
    password_fields:passwordFields.length,
    guest_link_marker:guestMarker,
    sign_out_link_marker:signOutMarker,
    challenge_signals:challengeSignals,
    captcha_reference_only_in_markup_or_scripts:sourceOnlyChallenge,
    live_http_status:null,
    authentication_confirmed:false,
    visibility_verified:false,
    metadata:declaredKind==='listing'?inspect(source,item):null,
    note:'Inspección estática: no se ejecuta JavaScript, no se usan credenciales, no se confirma una sesión ni una restricción real.'
  };
}
function compareSnapshots() {
  return ITEMS.map(id => {
    const guest=snapshots.get(`${id}:guest`)?.metadata;
    const authenticated=snapshots.get(`${id}:authenticated`)?.metadata;
    const comparable=guest?.identity==='MATCHED' && authenticated?.identity==='MATCHED';
    return {
      listing_id:id,
      guest_html_received:!!guest,
      authenticated_html_received:!!authenticated,
      product_identity_matched_in_both:!!comparable,
      price_changed:comparable && guest.price!==null && authenticated.price!==null && guest.currency===authenticated.currency ? guest.price!==authenticated.price : null,
      availability_changed:comparable && guest.availability_signal!=='UNKNOWN' && authenticated.availability_signal!=='UNKNOWN' ? guest.availability_signal!==authenticated.availability_signal : null,
      live_access_verified:false
    };
  });
}
function executablePresent(path) {
  try { fs.accessSync(path,fs.constants.X_OK); return true; } catch {return false;}
}
function runtimeInfo() {
  let playwrightVersion=null, browsers={};
  try {
    const pw=require('playwright');
    playwrightVersion=require('playwright/package.json').version;
    browsers=Object.fromEntries(['chromium','firefox','webkit'].map(name=>[name,executablePresent(pw[name].executablePath())]));
  } catch {}
  return {status:'OBSERVED',node:process.version,platform:process.platform,architecture:process.arch,playwright_version:playwrightVersion,
    logical_cpus:os.cpus().length,total_memory_mb:Math.round(os.totalmem()/1048576),
    bundled_browsers:browsers,xvfb_present:executablePresent('/usr/bin/Xvfb'),xauth_present:executablePresent('/usr/bin/xauth'),
    chrome_present:executablePresent('/opt/google/chrome/chrome'),edge_present:executablePresent('/opt/microsoft/msedge/msedge'),
    custom_browser_configured:!!process.env.LAB_CHROMIUM_EXECUTABLE};
}
const MATRIX = [
  {name:'chromium_headless_shell', engine:'chromium', headless:true},
  {name:'chromium_full_headless', engine:'chromium', headless:true, channel:'chromium'},
  {name:'chromium_full_headed', engine:'chromium', headless:false},
  {name:'firefox_headless', engine:'firefox', headless:true},
  {name:'firefox_headed', engine:'firefox', headless:false},
  {name:'webkit_headless', engine:'webkit', headless:true},
  {name:'webkit_headed', engine:'webkit', headless:false},
  {name:'chrome_headless', engine:'chromium', headless:true, channel:'chrome'},
  {name:'chrome_headed', engine:'chromium', headless:false, channel:'chrome'},
  {name:'edge_headless', engine:'chromium', headless:true, channel:'msedge'},
  {name:'edge_headed', engine:'chromium', headless:false, channel:'msedge'}
];
const LIVE_MATRIX = [
  'chromium_full_headed','chromium_full_headless','chrome_headed','chrome_headless',
  'firefox_headed','firefox_headless','webkit_headed','webkit_headless','edge_headed','edge_headless'
].map(name=>MATRIX.find(spec=>spec.name===name));
function approvedTarget() {
  if(!LIVE_AUTHORIZED) return null;
  try {
    const u=new URL(APPROVED_URL);
    if(u.protocol!=='https:'||u.hostname!=='www.ebay.com'||u.port||u.username||u.password||u.search||u.hash) return null;
    const m=u.pathname.match(/^\/itm\/(\d{12})\/?$/);
    if(!m) return null;
    return {url:u.href,id:m[1]};
  } catch {return null;}
}
function childEnv(display) {
  const env={};
  for(const key of ['PATH','HOME','USER','LOGNAME','TMPDIR','TMP','TEMP','LANG','LANGUAGE','LC_ALL','LC_CTYPE','LD_LIBRARY_PATH','XDG_RUNTIME_DIR','XDG_CACHE_HOME','XDG_CONFIG_HOME','FONTCONFIG_PATH','PLAYWRIGHT_BROWSERS_PATH','SSL_CERT_FILE','SSL_CERT_DIR'])
    if(process.env[key]!==undefined) env[key]=process.env[key];
  if(display) env.DISPLAY=display;
  return env;
}
function displayStderr(raw) {
  return String(raw||'').replace(/[^\x20-\x7e\n\t]/g,'').replace(/(?:https?:\/\/|file:\/\/)[^\s]+/gi,'[URL]').replace(/\b[^\s@]+@[^\s@]+\b/g,'[EMAIL]').replace(/\b(?:password|token|secret|authorization)\s*[:=]\s*[^\s]+/gi,'[REDACTED]').trim().slice(0,600);
}
function displayFailure(reason,detail,meta={}) {
  const e=new Error(detail);
  e.displayDiagnostic={reason,detail,...meta};
  return e;
}
async function startDisplay() {
  const child=spawn('Xvfb',['-displayfd','3','-screen','0','1280x800x24','-nolisten','tcp'],{env:childEnv(),stdio:['ignore','ignore','pipe','pipe']});
  let stderr='';
  child.stderr.on('data',chunk=>{stderr=(stderr+chunk.toString()).slice(-2000);});
  try {
    const display=await new Promise((resolve,reject)=>{
      let buf='', settled=false;
      const timeout=setTimeout(()=>finish(displayFailure('XVFB_TIMEOUT','Xvfb no anunció una pantalla en 8 segundos.',{stderr:displayStderr(stderr)})),8000);
      function finish(err,value){if(settled)return;settled=true;clearTimeout(timeout);err?reject(err):resolve(value);}
      child.once('error',err=>finish(displayFailure(err.code==='ENOENT'?'XVFB_BINARY_MISSING':'XVFB_SPAWN_ERROR',err.code==='ENOENT'?'No se encontró el ejecutable Xvfb.':'No se pudo ejecutar Xvfb.',{stderr:displayStderr(stderr),code:err.code})));
      child.once('close',(exitCode,signal)=>finish(displayFailure('XVFB_EXITED','Xvfb terminó antes de publicar una pantalla.',{exitCode,signal,stderr:displayStderr(stderr)})));
      child.stdio[3].on('error',()=>finish(displayFailure('XVFB_PIPE_ERROR','Falló el canal de confirmación de la pantalla virtual.',{stderr:displayStderr(stderr)})));
      child.stdio[3].on('data',chunk=>{buf+=chunk.toString();const m=buf.match(/^\s*(\d+)\s*\n/);if(m)finish(null,':'+m[1]);});
    });
    return {child,display};
  } catch(e) {child.kill();throw e;}
}
async function stopDisplay(display) {
  if(!display?.child || display.child.exitCode!==null || display.child.signalCode!==null)return;
  const child=display.child;
  await new Promise(resolve=>{
    let done=false;
    const finish=()=>{if(done)return;done=true;clearTimeout(timer);resolve();};
    const timer=setTimeout(()=>{child.kill('SIGKILL');finish();},1500);
    child.once('exit',finish);child.kill('SIGTERM');
  });
}
function classifyLive(status,dom,metadata) {
  if([401,403,407,429,451].includes(status)) return 'ACCESS_RESTRICTED';
  if(!Number.isInteger(status)||status<200||status>=300) return 'HTTP_ERROR';
  if(dom.accessError||dom.challenge||dom.signIn) return 'ACCESS_RESTRICTED';
  if(!dom.listingHeading||metadata.identity!=='MATCHED') return 'UNCONFIRMED_PAGE';
  return 'PASS';
}
async function probeAuthorizedListing(pw,spec,display,target) {
  const detail={engine:spec.engine,headless:spec.headless,channel:spec.channel||null,listing_id:target.id};
  if(!spec.headless&&!display) return {status:'ERROR',...detail,reason:'Pantalla virtual no disponible.'};
  const options={headless:spec.headless,timeout:12000,env:childEnv(spec.headless?null:display.display)};
  if(spec.channel) options.channel=spec.channel;
  let browser,context,phase='launch';
  const navigation=[];
  let unexpectedNavigation=false, restrictedResponse=false, nonSuccessResponse=false, mainRequests=0;
  try {
    log('BROWSER','Iniciando modalidad autorizada.',{test:spec.name,...detail});
    browser=await pw[spec.engine].launch(options);
    detail.browser_version=browser.version();
    context=await browser.newContext({serviceWorkers:'block',acceptDownloads:false});
    const page=await context.newPage();
    page.setDefaultTimeout(TIMEOUT);
    await context.route('**/*',async route=>{
      const request=route.request();
      if(nonSuccessResponse||unexpectedNavigation)return route.abort();
      if(request.isNavigationRequest()&&request.frame()===page.mainFrame()){
        mainRequests++;
        if(mainRequests!==1||request.url()!==target.url){unexpectedNavigation=true;return route.abort();}
      }
      return route.continue();
    });
    page.on('response',response=>{
      const req=response.request();
      if(!req.isNavigationRequest()||req.frame()!==page.mainFrame())return;
      const status=response.status();
      navigation.push({http_status:status});
      if(status<200||status>=300) nonSuccessResponse=true;
      if([401,403,407,429,451].includes(status)) restrictedResponse=true;
      log('NAV','Respuesta del documento principal.',{test:spec.name,http_status:status});
    });
    phase='navigation';
    log('NAV','Solicitando una sola vez la publicación habilitada.',{test:spec.name,listing_id:target.id});
    const response=await page.goto(target.url,{waitUntil:'domcontentloaded',timeout:TIMEOUT});
    const status=response?.status()??null;
    detail.http_status=status;
    detail.navigation_responses=navigation;
    if(unexpectedNavigation||nonSuccessResponse||status<200||status>=300||status===null){
      return {status:[401,403,407,429,451].includes(status)||restrictedResponse?'ACCESS_RESTRICTED':'HTTP_ERROR',...detail,reason:restrictedResponse?'Acceso restringido por el servidor. Se detiene toda la batería.':'Respuesta HTTP no exitosa o redirección fuera del alcance. Se detiene toda la batería.'};
    }
    phase='inspection';
    const dom=await page.evaluate(()=>{
      const primary=[document.title,...Array.from(document.querySelectorAll('h1,h2,h3')).filter(el=>el.getClientRects().length).map(el=>el.innerText)].join(' ');
      const normalized=primary.normalize('NFD').replace(/\p{M}/gu,'').toLowerCase();
      const visible=el=>el.getClientRects().length>0&&getComputedStyle(el).visibility!=='hidden'&&getComputedStyle(el).display!=='none';
      return {
        accessError:/access denied|acceso denegado|request blocked|error page|forbidden|too many requests/.test(normalized),
        challenge:/verify (?:that )?you(?: are|'re) (?:a )?human|pardon our interruption|security check|verificacion de seguridad|comprueba que (?:eres|sos) human/.test(normalized)||Array.from(document.querySelectorAll('iframe[title*="captcha" i],iframe[title*="challenge" i],input[autocomplete="one-time-code"]')).some(visible),
        signIn:Array.from(document.querySelectorAll('input[type="password"]')).some(visible),
        listingHeading:Array.from(document.querySelectorAll('h1')).some(el=>visible(el)&&!!el.innerText.trim())
      };
    });
    detail.page_signals=dom;
    if(dom.accessError||dom.challenge||dom.signIn||unexpectedNavigation||nonSuccessResponse) return {status:'ACCESS_RESTRICTED',...detail,reason:'Pantalla restringida, de autenticación o verificación; no se interactúa con ella.'};
    const html=await page.content();
    if(Buffer.byteLength(html)>MAX_HTML)return {status:'UNCONFIRMED_PAGE',...detail,reason:'Documento demasiado grande para la inspección.'};
    detail.metadata=inspect(html,target.id);
    const result=classifyLive(status,dom,detail.metadata);
    return {status:result,...detail,reason:result==='PASS'?'Página recibida e identidad del producto comprobada en los metadatos.':'La página no quedó confirmada como publicación solicitada.'};
  } catch(e){
    const status=navigation.at(-1)?.http_status??null;
    return {...safeError(e),status:restrictedResponse?'ACCESS_RESTRICTED':unexpectedNavigation||nonSuccessResponse?'HTTP_ERROR':'ERROR',...detail,http_status:status,navigation_responses:navigation,failed_phase:phase};
  } finally {
    if(context)await context.close().catch(()=>{});
    if(browser)await browser.close().catch(()=>{});
  }
}
async function run(trigger,dependencies={}) {
  if(running||liveRunConsumed||!approvedTarget())return null;
  const target=approvedTarget();
  liveRunConsumed=true;
  running=true;
  const id=randomUUID(),started=Date.now(),results=[],timeline=[];
  activeTimeline=timeline;
  let display=null,stopReason=null;
  log('RUN_START','Prueba de navegación real dentro del alcance aprobado.',{run_id:id,trigger,version:VERSION,listing_id:target.id});
  async function test(name,fn,mode){
    const start=Date.now();log('TEST_START',testLabel(name),{test:name,mode});
    let result;try{result=await fn();}catch(e){result=safeError(e);}
    const entry={name,mode,duration_ms:Date.now()-start,...result};results.push(entry);
    log('TEST_END',`${testLabel(name)}: ${STATUS_TEXT[entry.status]||entry.status}`,entry);return entry;
  }
  try {
    let pw;
    try {pw=dependencies.pw||require('playwright');}
    catch(e){await test('playwright_module',async()=>safeError(e),'BROWSER_RUNTIME');stopReason='Playwright no disponible.';}
    if(pw){
      const setup=await test('xvfb',async()=>{display=await (dependencies.startDisplay||startDisplay)();return {status:'PASS',display:display.display};},'BROWSER_RUNTIME');
      if(setup.status!=='PASS')stopReason='Pantalla virtual no disponible.';
    }
    for(const spec of LIVE_MATRIX){
      if(stopReason){await test(spec.name,async()=>({status:'NOT_RUN',reason:stopReason}),'AUTHORIZED_LIVE_EBAY');continue;}
      const result=await test(spec.name,()=> (dependencies.probe||probeAuthorizedListing)(pw,spec,display,target),'AUTHORIZED_LIVE_EBAY');
      if(result.status!=='PASS'){
        stopReason=`Secuencia detenida después de ${spec.name}: ${result.status}. No se cambia de navegador para superar una restricción.`;
        log('STOP',stopReason);
      }
    }
    const counts={};for(const result of results)counts[result.status]=(counts[result.status]||0)+1;
    const finished_at=new Date().toISOString(),duration_ms=Date.now()-started;
    log('RUN_END','Informe de navegación disponible.',{run_id:id,duration_ms,counts,stop_reason:stopReason});
    latest={version:VERSION,id,trigger,finished_at,duration_ms,scope:'AUTHORIZED_LIVE_EBAY_READ_ONLY',listing_id:target.id,results,timeline,stop_reason:stopReason};
    return latest;
  }finally{
    await (dependencies.stopDisplay||stopDisplay)(display);
    running=false;activeTimeline=null;
  }
}
function reportText() {
  if(!latest)return ['OLDSCOINS - AUTHORIZED BROWSER LAB',`Version: ${VERSION}`,'Live navigation: NOT_RUN','La prueba se inicia únicamente mediante POST /test tras la habilitación expresa de eBay.','No se repiten controles neutrales. No se utilizan credenciales.'].join('\n')+'\n';
  const lines=['OLDSCOINS - AUTHORIZED BROWSER LAB','=====================================',`Version: ${VERSION}`,`Run ID: ${latest.id}`,`Finished (UTC): ${latest.finished_at}`,`Trigger: ${latest.trigger}`,`Total duration: ${latest.duration_ms} ms`,'Scope: read-only navigation of expressly approved eBay URL',`Listing ID: ${latest.listing_id}`,`Stop reason: ${latest.stop_reason||'none'}`,'Authentication: NOT_RUN','', 'LIVE BROWSER MATRIX'];
  for(const spec of LIVE_MATRIX){const r=latest.results.find(x=>x.name===spec.name);lines.push(`${spec.name}: ${r?.status||'NOT_RUN'} | HTTP=${r?.http_status??'-'} | identity=${r?.metadata?.identity??'-'}`);}
  lines.push('', 'PREVIOUS EBAY OBSERVATIONS (historical; not new requests)');
  for(const entry of HISTORY) lines.push(`${entry.version}: ${entry.observation}`);
  lines.push('');
  for(const r of latest.results){lines.push(`[${r.status}] ${r.name} (${r.mode})`);for(const [k,v] of Object.entries(r))if(!['name','status','mode'].includes(k))lines.push(`  ${k}: ${JSON.stringify(v)}`);lines.push('');}
  if(snapshots.size) {
    lines.push('MANUAL HTML SNAPSHOTS (separate from live browser results)');
    for(const [key,value] of snapshots) lines.push(`${key}: ${JSON.stringify(value)}`);
    lines.push('', 'MANUAL SNAPSHOT COMPARISON');
    for(const row of compareSnapshots()) lines.push(JSON.stringify(row));
    lines.push('');
  }
  lines.push('CONSOLE TIMELINE (sanitized)');
  for(const entry of latest.timeline){const {time,event,message,...details}=entry;lines.push(`[${time}] [${event}] ${message} | ${JSON.stringify(details)}`);}
  if(snapshotTimeline.length){
    lines.push('', 'MANUAL SNAPSHOT TIMELINE');
    for(const entry of snapshotTimeline)lines.push(JSON.stringify(entry));
  }
  lines.push('','No passwords, emails, cookies, full page bodies or screenshots are exported.','No payment, checkout, CAPTCHA bypass, OTP automation, proxies or IP rotation.','Only the expressly approved URL is requested. No real account credentials are used.','No further browser is launched after an inconclusive or restricted response. Metadata does not establish buyability.');
  return lines.join('\n')+'\n';
}
const PAGE='<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Oldscoins Test</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#faf7ef;font:16px system-ui}a{background:#172821;color:#faf7ef;padding:16px 28px;border-radius:4px;text-decoration:none}</style><a href="/report.txt" download>Download test results (.txt)</a>';
const server=http.createServer(async(req,res)=>{
  const path=req.url;
  if(req.method==='GET'&&path==='/')return send(res,200,PAGE,'text/html; charset=utf-8');
  if(req.method==='GET'&&path==='/health')return send(res,200,{ok:true,version:VERSION,running,report_ready:!running,approved_scope_configured:!!approvedTarget(),live_run_consumed:liveRunConsumed});
  if(req.method==='GET'&&path==='/report.txt'){if(running)return send(res,503,{error:'Tests running; report is not ready'});return send(res,200,reportText(),'text/plain; charset=utf-8',{'Content-Disposition':'attachment; filename="oldscoins-test-results.txt"'});}
  if(req.method==='POST'&&path==='/inspect'){
    if(!auth(req))return send(res,401,{error:'Unauthorized'});
    const id=String(req.headers['x-listing-id']||'');
    const mode=String(req.headers['x-snapshot-mode']||'');
    const kind=String(req.headers['x-snapshot-kind']||'listing');
    if(!['listing','home','signin'].includes(kind)||!['guest','authenticated'].includes(mode)||(kind==='listing'&&!ITEMS.includes(id)))return send(res,400,{error:'Use X-Snapshot-Kind: listing, home or signin; X-Snapshot-Mode: guest or authenticated; X-Listing-ID required for listing'});
    if(!/^text\/html(?:;|$)/i.test(req.headers['content-type']||''))return send(res,415,{error:'Send sanitized text/html only'});
    if(Number(req.headers['content-length']||0)>MAX_HTML)return send(res,413,{error:'Maximum HTML size: 6 MiB'});
    let bytes=0; const chunks=[];
    try {
      for await(const chunk of req){bytes+=chunk.length;if(bytes>MAX_HTML)return send(res,413,{error:'Maximum HTML size: 6 MiB'});chunks.push(chunk);}
      const data=inspectPageSnapshot(Buffer.concat(chunks).toString('utf8'),kind,kind==='listing'?id:null);
      const key=kind==='listing'?`${id}:${mode}`:`${kind}:${mode}`;
      snapshots.set(key,data);
      const entry={time:new Date().toISOString(),snapshot:key,page_type_candidate:data.page_type_candidate,challenge_signals:data.challenge_signals,html_bytes:data.html_bytes};
      snapshotTimeline.push(entry);
      if(snapshotTimeline.length>100)snapshotTimeline.shift();
      log('INSPECT','HTML manual analizado; no se ha realizado una solicitud a eBay.',entry);
      return send(res,200,data);
    }catch{return send(res,400,{error:'Snapshot read failed'});}
  }
  if(req.method==='POST'&&path==='/test'){
    if(!auth(req))return send(res,401,{error:'Unauthorized'});
    if(running||liveRunConsumed)return send(res,409,{error:'La ejecución ya fue iniciada. No se reintenta.'});
    if(!approvedTarget())return send(res,403,{error:'Falta autorización expresa de eBay y URL de publicación habilitada.'});
    run('curl').catch(e=>log('ERROR','Error general del laboratorio',safeError(e)));return send(res,202,{accepted:true,version:VERSION,report:'/report.txt',health:'/health'});
  }
  return send(res,404,{error:'Not found'});
});
server.requestTimeout=180000;
if(require.main===module)server.listen(PORT,'0.0.0.0',()=>{
  log('SERVICE','Servidor listo. No se repiten diagnósticos de compatibilidad.',{version:VERSION,port:PORT,approved_scope_configured:!!approvedTarget()});
  log('SCOPE',approvedTarget()?'Alcance configurado; se requiere autorización real. Prueba mediante POST /test.':'No hay URL expresamente habilitada configurada; no se realizan solicitudes a eBay.');
});
module.exports={inspect,inspectPageSnapshot,compareSnapshots,runtimeInfo,safeError,server,run,reportText,probeAuthorizedListing,startDisplay,stopDisplay,LIVE_MATRIX,approvedTarget,classifyLive};
