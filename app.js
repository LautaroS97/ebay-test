const http = require('node:http');
const { randomUUID, timingSafeEqual } = require('node:crypto');
const { spawn } = require('node:child_process');
const VERSION = '0.13.0';
const PORT = Number(process.env.PORT || 3000);
const TOKEN = process.env.LAB_TOKEN || '';
const TIMEOUT = 15000;
const MAX_HTML = 6 * 1024 * 1024;
const ITEMS = ['326200884907','126789113092','324069969733'];
let running = false, latest = null, started = false;
const plan = [
  {name:'chromium_headless_shell',engine:'chromium',headless:true,item:ITEMS[0]},
  {name:'chromium_full_headless',engine:'chromium',headless:true,channel:'chromium',item:ITEMS[0]},
  {name:'chromium_full_headed',engine:'chromium',headless:false,item:ITEMS[0]},
  {name:'chrome_headless',engine:'chromium',headless:true,channel:'chrome',item:ITEMS[1]},
  {name:'chrome_headed',engine:'chromium',headless:false,channel:'chrome',item:ITEMS[1]},
  {name:'firefox_headless',engine:'firefox',headless:true,item:ITEMS[2]},
  {name:'firefox_headed',engine:'firefox',headless:false,item:ITEMS[2]},
  {name:'webkit_headless',engine:'webkit',headless:true,item:ITEMS[0]},
  {name:'webkit_headed',engine:'webkit',headless:false,item:ITEMS[0]},
  {name:'edge_headless',engine:'chromium',headless:true,channel:'msedge',item:ITEMS[1]},
  {name:'edge_headed',engine:'chromium',headless:false,channel:'msedge',item:ITEMS[1]}
].map(x=>({...x,url:`https://www.ebay.com/itm/${x.item}`}));
function log(event,message,data={}) {
  console.log(`[${new Date().toISOString()}] [${event}] ${message} | ${JSON.stringify(data)}`);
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
function cleanText(value, limit=300) {
  let text=String(value??'').replace(/[\u0000-\u001f\u007f]/g,' ').replace(/\s+/g,' ').trim();
  for(const secret of [TOKEN,process.env.EBAY_EMAIL,process.env.EBAY_PASSWORD].filter(Boolean))text=text.split(secret).join('[REDACTADO]');
  return text.replace(/\b[^\s@]+@[^\s@]+\.[^\s@]+\b/g,'[EMAIL]').slice(0,limit);
}
function cleanUrl(value) {
  try {const url=new URL(value);return url.protocol==='https:'||url.protocol==='http:'?url.origin+url.pathname:null;}catch{return null;}
}
function headersForReport(headers) {
  const result={};
  for(const key of ['server','date','content-type','content-length','content-encoding','cache-control','retry-after','via']){
    if(headers[key]!==undefined)result[key]=cleanText(headers[key],240);
  }
  if(headers.location)result.location=cleanUrl(headers.location);
  return result;
}
function outcome(status, signals={}) {
  if(status===403)return 'HTTP_403';
  if(status===429)return 'HTTP_429';
  if(status===401||status===407||status===451)return `HTTP_${status}`;
  if(!Number.isInteger(status))return 'SIN_RESPUESTA_HTTP';
  if(status<200||status>=300)return `HTTP_${status}`;
  if(signals.challenge)return 'VERIFICACION_HUMANA';
  if(signals.denied)return 'ACCESO_DENEGADO';
  if(signals.login)return 'PANTALLA_LOGIN';
  return signals.listing?'PUBLICACION_RECIBIDA':'PAGINA_RECIBIDA';
}
async function probe(pw,spec,display) {
  const result={metodo:spec.name,motor:spec.engine,modo:spec.headless?'headless':'headed',canal:spec.channel||null,url:spec.url,version_navegador:null,http_status:null,resultado:null,redirecciones:[],headers:{},titulo:null,bytes_html:null,datos:null};
  if(!spec.headless&&!display)return {...result,resultado:'ERROR_TECNICO',fase:'arranque',duracion_ms:0,error:'Pantalla virtual no disponible'};
  let browser,context,page,phase='arranque';
  const start=Date.now();
  let retryAfter=false;
  try {
    const options={headless:spec.headless,timeout:TIMEOUT,env:childEnv(spec.headless?null:display.display)};
    if(spec.channel)options.channel=spec.channel;
    browser=await pw[spec.engine].launch(options);
    result.version_navegador=browser.version();
    context=await browser.newContext({acceptDownloads:false});
    page=await context.newPage();
    page.setDefaultTimeout(TIMEOUT);
    page.on('response',res=>{
      const req=res.request();
      if(!req.isNavigationRequest()||req.frame()!==page.mainFrame())return;
      const headers=headersForReport(res.headers());
      if(headers['retry-after'])retryAfter=true;
      result.redirecciones.push({url:cleanUrl(res.url()),http_status:res.status(),headers});
      log('HTTP',`${spec.name}: HTTP ${res.status()}`,{url:cleanUrl(res.url()),server:headers.server||null});
    });
    phase='navegacion';
    const navStart=Date.now();
    const response=await page.goto(spec.url,{waitUntil:'domcontentloaded',timeout:TIMEOUT});
    result.navegacion_ms=Date.now()-navStart;
    result.http_status=response?.status()??null;
    result.url_final=cleanUrl(page.url());
    if(response)result.headers=headersForReport(response.headers());
    phase='lectura';
    if(response&&Number(result.headers['content-length']||0)<=MAX_HTML){
      try{result.bytes_respuesta=(await response.body()).length;}catch{}
    }
    try {result.titulo=cleanText(await page.title(),300)||null;}catch{}
    const status=result.http_status;
    let signals={};
    try{
      signals=await page.evaluate(()=>{
        const visible=el=>el.getClientRects().length>0&&getComputedStyle(el).visibility!=='hidden'&&getComputedStyle(el).display!=='none';
        const h=Array.from(document.querySelectorAll('h1,h2,h3')).filter(visible).map(e=>e.innerText);
        const main=[document.title,...h].join(' ').normalize('NFD').replace(/\p{M}/gu,'').toLowerCase();
        return {denied:/access denied|acceso denegado|request blocked|error page|forbidden/.test(main),challenge:/verify (?:that )?you(?: are|'re) (?:a )?human|pardon our interruption|security check|verificacion de seguridad|comprueba que (?:eres|sos) human/.test(main)||Array.from(document.querySelectorAll('iframe[title*="captcha" i],input[autocomplete="one-time-code"]')).some(visible),login:Array.from(document.querySelectorAll('input[type="password"]')).some(visible),listing:!!document.querySelector('h1.x-item-title__mainTitle, [data-testid="x-item-title"]')};
      });
      result.senales_pagina=signals;
    }catch{}
    try{
      const html=await page.content();
      result.bytes_html=Buffer.byteLength(html);
      if(status>=200&&status<300&&!signals.challenge&&!signals.login&&!signals.denied&&result.bytes_html<=MAX_HTML)result.datos=inspect(html,spec.item);
    }catch{}
    result.resultado=outcome(status,signals);
    result.detener_bateria=retryAfter||[401,407,429,451].includes(status)||Boolean(signals.challenge||signals.login);
    return result;
  }catch(e){
    const observed=result.redirecciones.at(-1);
    if(observed){result.http_status=observed.http_status;result.headers=observed.headers;result.url_final=observed.url;}
    const err=safeError(e);
    result.resultado=result.http_status>=400?`HTTP_${result.http_status}`:'ERROR_TECNICO';
    result.fase=phase;
    result.error={tipo:err.error_type,codigo:err.code,motivo:err.error_reason,detalle:err.error_detail};
    result.detener_bateria=retryAfter||[401,407,429,451].includes(result.http_status);
    return result;
  }finally{
    if(context)await context.close().catch(()=>{});
    if(browser)await browser.close().catch(()=>{});
    result.duracion_ms=Date.now()-start;
  }
}
async function run(trigger='startup',deps={}) {
  if(started)return latest;
  started=true;running=true;
  const begin=Date.now();
  latest={version:VERSION,run_id:randomUUID(),inicio_utc:new Date().toISOString(),origen:trigger,estado:'EN_CURSO',resultados:[]};
  log('INICIO','Inicio de pruebas de navegacion.',{version:VERSION,metodos:plan.length});
  let display=null,pw=null,stop=null;
  try{
    try{pw=deps.pw||require('playwright');}catch(e){stop='Playwright no disponible';latest.error_playwright=safeError(e);}
    if(pw){
      try{display=await (deps.startDisplay||startDisplay)();latest.xvfb={resultado:'OK',display:display.display};log('XVFB','Pantalla virtual iniciada.',latest.xvfb);}
      catch(e){latest.xvfb={resultado:'ERROR',...safeError(e)};log('XVFB','Error de pantalla virtual.',latest.xvfb);}
    }
    for(const spec of plan){
      log('PRUEBA',`Iniciando ${spec.name}`,{url:spec.url,headless:spec.headless});
      let result;
      if(stop)result={metodo:spec.name,motor:spec.engine,modo:spec.headless?'headless':'headed',url:spec.url,resultado:'NO_EJECUTADO',http_status:null,motivo:stop};
      else{
        try{result=await (deps.probe||probe)(pw,spec,display);}
        catch(e){result={metodo:spec.name,url:spec.url,resultado:'ERROR_TECNICO',http_status:null,error:safeError(e)};}
      }
      latest.resultados.push(result);
      log('RESULTADO',`${spec.name}: ${result.resultado}`,result);
      if(result.detener_bateria&&!stop)stop=`${result.resultado} en ${spec.name}`;
      if(!stop&&spec!==plan.at(-1))await new Promise(resolve=>setTimeout(resolve,deps.delay??1000));
    }
  }finally{
    try{await (deps.stopDisplay||stopDisplay)(display);}catch(e){latest.error_cierre=safeError(e);}
    latest.fin_utc=new Date().toISOString();latest.duracion_ms=Date.now()-begin;latest.estado='FINALIZADO';
    running=false;
    const counts={};for(const r of latest.resultados)counts[r.resultado]=(counts[r.resultado]||0)+1;
    latest.resumen=counts;
    log('FIN','Informe disponible.',{duracion_ms:latest.duracion_ms,resumen:counts});
  }
  return latest;
}
function reportText() {
  if(!latest)return 'OLDSCOINS - RESULTADOS DE NAVEGACION\nEstado: PENDIENTE\n';
  const lines=['OLDSCOINS - RESULTADOS DE NAVEGACION',`Version: ${VERSION}`,`Inicio UTC: ${latest.inicio_utc}`,`Fin UTC: ${latest.fin_utc||'-'}`,`Estado: ${latest.estado}`,`Duracion (ms): ${latest.duracion_ms??'-'}`,`Resumen: ${JSON.stringify(latest.resumen||{})}`,'','METODO | URL | HTTP | RESULTADO'];
  for(const spec of plan){const r=latest.resultados.find(x=>x.metodo===spec.name);lines.push(`${spec.name} | ${spec.url} | ${r?.http_status??'-'} | ${r?.resultado||'PENDIENTE'}`);}
  if(latest.xvfb)lines.push('',`Xvfb: ${JSON.stringify(latest.xvfb)}`);
  if(latest.error_playwright)lines.push(`Playwright: ${JSON.stringify(latest.error_playwright)}`);
  lines.push('','DETALLES');
  for(const r of latest.resultados){lines.push('',`[${r.metodo}]`);for(const [k,v] of Object.entries(r))if(k!=='metodo'&&k!=='detener_bateria')lines.push(`${k}: ${JSON.stringify(v)}`);}
  return lines.join('\n')+'\n';
}
const PAGE='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Oldscoins Test</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#faf7ef;font:16px system-ui}a{background:#172821;color:#faf7ef;padding:16px 28px;border-radius:4px;text-decoration:none}</style><a href="/report.txt" download>Download test results (.txt)</a></html>';
const server=http.createServer((req,res)=>{
  const path=req.url.split('?')[0];
  if(req.method==='GET'&&path==='/')return send(res,200,PAGE,'text/html; charset=utf-8');
  if(req.method==='GET'&&path==='/health')return send(res,200,{ok:true,version:VERSION,running,report_ready:!!latest&&!running,completed:latest?.resultados.length||0,total:plan.length});
  if(req.method==='GET'&&path==='/report.txt')return send(res,200,reportText(),'text/plain; charset=utf-8',{'Content-Disposition':'attachment; filename="oldscoins-test-results.txt"'});
  if(req.method==='POST'&&path==='/test'){
    if(!auth(req))return send(res,401,{error:'Unauthorized'});
    if(!started)run('curl').catch(e=>log('ERROR','Error de ejecucion.',safeError(e)));
    return send(res,200,{estado:latest?.estado||'PENDIENTE',report:'/report.txt',health:'/health'});
  }
  return send(res,404,{error:'Not found'});
});
if(require.main===module)server.listen(PORT,'0.0.0.0',()=>{
  log('SERVICIO','Servidor iniciado.',{port:PORT,version:VERSION});
  run().catch(e=>log('ERROR','Error de ejecucion.',safeError(e)));
});
module.exports={run,probe,reportText,outcome,plan,startDisplay,stopDisplay,server};
