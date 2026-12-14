const http = require('node:http');
const { randomUUID, timingSafeEqual } = require('node:crypto');
const dns = require('node:dns').promises;
const tls = require('node:tls');
const VERSION = '0.7.0';
// Keep Playwright action traces disabled: they can contain input values.
if (process.env.DEBUG?.includes('pw:')) delete process.env.DEBUG;
delete process.env.PWDEBUG;
const PORT = Number(process.env.PORT || 3000);
const TOKEN = process.env.LAB_TOKEN || '';
const TIMEOUT = 15000;
const EMAIL = (process.env.EBAY_EMAIL || '').trim();
const PASSWORD = process.env.EBAY_PASSWORD || '';
const LOGIN_URL = 'https://signin.ebay.com/signin/';
const ACCOUNT_URL = 'https://www.ebay.com/myb/Summary?MyEbay=&gbh=1';
const MAX_HTML = 6 * 1024 * 1024;
const ITEMS = ['326200884907', '126789113092', '324069969733'];
let running = false, latest = null;
const snapshots = new Map();
function log(event, data = {}) { console.log(JSON.stringify({ time: new Date().toISOString(), event, ...data })); }
function auth(req) {
  const a = Buffer.from(req.headers.authorization || ''), b = Buffer.from(`Bearer ${TOKEN}`);
  return Boolean(TOKEN) && a.length === b.length && timingSafeEqual(a, b);
}
function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(typeof body === 'string' ? body : JSON.stringify(body, null, 2));
}
function safeError(e) {
  const code = e?.cause?.code || e?.code || String(e?.message || '').match(/net::(ERR_[A-Z0-9_]+)/)?.[1] || null;
  return { status: 'ERROR', error_type: e?.name === 'TimeoutError' ? 'TimeoutError' : 'Error', code: typeof code === 'string' && /^(?:ERR_|E)[A-Z0-9_]{1,64}$/.test(code) ? code : null };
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
  const p = matching.length === 1 ? matching[0] : products.length === 1 ? products[0] : {};
  const offers = p.offers ? [p.offers].flat() : [], o = offers.length === 1 ? offers[0] : {};
  const price = String(o.price ?? ''), currency = String(o.priceCurrency ?? '');
  const imageCount = new Set([p.image].flat().map(x => typeof x === 'string' ? x : x?.url || x?.contentUrl).filter(x => typeof x === 'string' && /^https?:\/\//i.test(x))).size;
  const signal = String(o.availability ?? '').split('/').pop();
  const availability = ['InStock','OutOfStock','SoldOut','Discontinued','PreOrder','LimitedAvailability'].includes(signal) ? signal : 'UNKNOWN';
  return { bytes: Buffer.byteLength(html), json_ld_blocks: blocks, invalid_json_ld_blocks: invalid, product_nodes: products.length,
    open_graph_present: /(?:property|name)\s*=\s*["']og:/i.test(html), title_present: typeof p.name === 'string' && !!p.name.trim(),
    price: /^\d{1,10}(?:\.\d{1,4})?$/.test(price) ? price : null, currency: /^[A-Z]{3}$/.test(currency) ? currency : null,
    image_count: imageCount, description_length: typeof p.description === 'string' ? p.description.length : 0,
    availability_signal: availability, verified_available: false };
}
async function boundedText(response, max = 256 * 1024) {
  if (!response.body) return '';
  const reader = response.body.getReader(), chunks = []; let bytes = 0;
  try { while (true) { const { done, value } = await reader.read(); if (done) break; bytes += value.length; if (bytes > max) throw new Error('Response exceeded size limit'); chunks.push(Buffer.from(value)); } }
  finally { await reader.cancel().catch(() => {}); }
  return Buffer.concat(chunks).toString('utf8');
}
async function zincCheck() {
  const url = new URL('https://api.zinc.com/retailers/check');
  url.searchParams.set('url', `https://www.ebay.com/itm/${ITEMS[0]}`); url.searchParams.set('country', 'US');
  const r = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT) });
  if (!r.ok) { await r.body?.cancel(); return { status: 'OBSERVED', http_status: r.status }; }
  const j = JSON.parse(await boundedText(r)), bool = v => typeof v === 'boolean' ? v : null;
  return { status: 'OBSERVED', http_status: r.status, orderable: bool(j.orderable),
    support: ['verified','active','observed','untested','unsupported'].includes(j.support) ? j.support : null,
    own_account: bool(j.checkout?.use_your_account), guest_checkout: bool(j.checkout?.guest_checkout), orders_placed: Number.isSafeInteger(j.evidence?.orders_placed) && j.evidence.orders_placed >= 0 ? j.evidence.orders_placed : bool(j.evidence?.orders_placed),
    last_order_at: /^\d{4}-\d{2}-\d{2}(?:T[0-9:.+Z-]+)?$/.test(j.evidence?.last_order_at || '') ? j.evidence.last_order_at : null,
    supports_us: Array.isArray(j.ships_to) ? j.ships_to.includes('US') : null,
    unsupported_reason: typeof j.unsupported_reason === 'string' && /^[a-z_]{1,100}$/.test(j.unsupported_reason) ? j.unsupported_reason : null,
    note: 'Retailer-level compatibility only; not proof of stock, eBay authorization or a completed purchase.' };
}
// Real browser tests for permitted access only. No proxy, stealth, CAPTCHA/OTP solver,
// alternate network identity, checkout or purchase. A normal sign-in is tested once.
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const allowedHost = url => {
  try { const u = new URL(url); return u.protocol === 'https:' && ['signin.ebay.com','www.ebay.com','ebay.com','accounts.ebay.com'].includes(u.hostname); }
  catch { return false; }
};
const hostOf = url => { try { return new URL(url).hostname; } catch { return null; } };
const isLoginOrigin = url => {
  try { return new URL(url).origin === 'https://signin.ebay.com'; } catch { return false; }
};
const hardStop = status => ['ACCESS_DENIED','RATE_LIMITED','HUMAN_VERIFICATION_REQUIRED','MFA_REQUIRED','LOGIN_REQUIRED','ACCOUNT_REJECTED','UNEXPECTED_ORIGIN','UPSTREAM_ERROR'].includes(status);
function classify(status, signals, loginFlow = false) {
  if (status === 429) return 'RATE_LIMITED';
  if (signals?.captcha) return 'HUMAN_VERIFICATION_REQUIRED';
  if (signals?.mfa) return 'MFA_REQUIRED';
  if (status === 403 || status === 451 || status === 401) return 'ACCESS_DENIED';
  if (signals?.denied) return 'ACCESS_DENIED';
  if (signals?.invalid) return 'ACCOUNT_REJECTED';
  if (status === 404 || status === 410) return 'NOT_FOUND';
  if (status >= 500) return 'UPSTREAM_ERROR';
  if (!loginFlow && signals?.login_page) return 'LOGIN_REQUIRED';
  return null;
}
// Read only boolean signals. Never return names, email addresses, body text or cookies.
async function signals(page) {
  if (!allowedHost(page.url())) return { unexpected_origin: true };
  return page.evaluate(() => {
    const visible = e => !!e && !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length) && getComputedStyle(e).visibility !== 'hidden';
    const exists = s => Array.from(document.querySelectorAll(s)).some(visible);
    const title = document.title || '';
    const heading = Array.from(document.querySelectorAll('h1,h2,[role="alert"]')).filter(visible).map(e => (e.innerText || '').slice(0,300)).join('\n').slice(0,3000);
    const top = (document.body?.innerText || '').slice(0,3500);
    const key = title+'\n'+heading;
    const header = document.querySelector('#gh-ug, #gh-ug-flex, [data-testid="gh-user-menu"], [data-testid="gh-ug"]');
    const greet = header?.innerText || '';
    const out = Array.from(document.querySelectorAll('a,button')).some(e => /^sign out$|^log out$|^cerrar sesi[oó]n$/i.test((e.textContent||'').trim()) && (visible(e) || e.closest('#gh-ug, #gh-ug-flex, #gh-user, header')));
    const guest = Array.from(document.querySelectorAll('a')).some(e => visible(e) && /^(?:sign in|inicia sesi[oó]n|iniciar sesi[oó]n)$/i.test((e.innerText||'').trim()) && (e.closest('header,#gh,#gh-ug,#gh-ug-flex') || /signin\.ebay\.com/.test(e.href)));
    const passwordForm = exists('input[type="password"]');
    const loginPage = location.hostname === 'signin.ebay.com' || /\/signin(?:\/|$)/i.test(location.pathname) || passwordForm;
    return {
      captcha: /verify (?:that )?you are human|verify you.re human|security measure|robot check|pardon our interruption|captcha|comprueba que eres humano|verifica que eres humano/i.test(key) || exists('iframe[title*="captcha" i], iframe[src*="recaptcha" i], iframe[src*="hcaptcha" i], input[name*="captcha" i]'),
      mfa: exists('input[autocomplete="one-time-code"],input[name="otp"],input[name="verificationCode"]') || (loginPage && /verify your identity|confirm your identity|two.step verification|two.factor|enter (?:the |a |your )?(?:security |verification |one.time |six.digit |6.digit )?code|check your (?:phone|email)|approve (?:the |your )?(?:sign.in|notification)|c[oó]digo de verificaci[oó]n/i.test(key+'\n'+top)),
      denied: /access denied|request blocked|forbidden|error page\s*\|\s*ebay/i.test(key),
      invalid: loginPage && /incorrect password|wrong password|invalid credentials|doesn.t match|do not match|password is incorrect|account (?:is )?(?:locked|suspended)|too many attempts|contrase[nñ]a incorrecta/i.test(key+'\n'+top),
      login_page: loginPage,
      password_form: passwordForm,
      guest_marker: !!guest,
      signed_in_marker: !!out || (!!header && /^\s*(?:hi|hello|hola)[!\s,]+[^!\s]+/i.test(greet) && !/sign in|register|inicia sesi[oó]n|reg[ií]strate/i.test(greet) && !guest),
      account_summary_marker: /\/myb\/Summary/i.test(location.pathname) && !loginPage && !guest && /my ebay|summary|purchase history|watchlist/i.test(heading+'\n'+top),
      product_marker: !!document.querySelector('script[type="application/ld+json"], .x-item-title__mainTitle, [itemtype*="schema.org/Product"]')
    };
  });
}
function watchMain(page) {
  let status = null;
  const onResponse = r => { try { if (r.request().isNavigationRequest() && r.frame() === page.mainFrame()) status = r.status(); } catch {} };
  page.on('response', onResponse);
  return { get: () => status, clear: () => { status = null; }, close: () => page.off('response',onResponse) };
}
async function state(page, main, loginFlow=false) {
  let s;
  for (let i=0;i<4;i++) {
    try { s=await signals(page); break; } catch(e) { if(i===3) throw e; await wait(150); }
  }
  const http_status = main.get();
  const restriction = s.unexpected_origin ? 'UNEXPECTED_ORIGIN' : classify(http_status,s,loginFlow);
  return {http_status, host: allowedHost(page.url()) ? hostOf(page.url()) : null, signals:s, restriction};
}
async function firstVisible(locators) {
  for (const loc of locators) {
    try { const x=loc.filter({visible:true}).first(); if (await x.isVisible()) return x; } catch {}
  }
  return null;
}
async function findOrStop(page,main,locators,ms=TIMEOUT) {
  const end=Date.now()+ms;
  do {
    const s=await state(page,main,true);
    if(s.restriction) return {blocked:s};
    const loc=await firstVisible(locators);
    if(loc) return {loc};
    if(s.signals.signed_in_marker && !s.signals.login_page) return {confirmed:s};
    await wait(200);
  } while(Date.now()<end);
  return {missing:true};
}
async function formIsSafe(field,page) {
  if(!isLoginOrigin(page.url())) return false;
  const action=await field.evaluate(e=>e.form?.action || location.href);
  return isLoginOrigin(action);
}
const mailFields=p=>[p.getByRole('textbox',{name:/email or username|email address|username|correo electr[oó]nico/i}),p.locator('#userid,input[name="userid"],input[autocomplete="username"],input[type="email"]')];
const passFields=p=>[p.locator('input[type="password"]')];
const continueButtons=p=>[p.getByRole('button',{name:/^(?:continue|continuar)$/i}),p.locator('button#signin-continue-btn')];
const signInButtons=p=>[p.getByRole('button',{name:/^(?:sign in|iniciar sesi[oó]n)$/i}),p.locator('button#sgnBt,input#sgnBt')];
function step(name,s,extra={}) {
  return {step:name,http_status:s.http_status,host:s.host,restriction:s.restriction, ...extra};
}
async function login(page) {
  const stages=[]; const main=watchMain(page);
  let passwordAttempted=false,passwordSubmitted=false;
  const finish=(status,why,extra={})=>({status,reason:why,authenticated:status==='AUTHENTICATED',password_submission_attempted:passwordAttempted,password_submitted:passwordSubmitted,stages,...extra});
  try {
    main.clear(); await page.goto(LOGIN_URL,{waitUntil:'domcontentloaded',timeout:TIMEOUT});
    let s=await state(page,main,true); stages.push(step('signin_page',s));
    if(s.restriction) return finish(s.restriction,'Sign-in page rejected or challenged');
    const user=await findOrStop(page,main,mailFields(page));
    if(user.blocked) { stages.push(step('email_field',user.blocked)); return finish(user.blocked.restriction,'Blocked before email input'); }
    if(!user.loc) return finish('EMAIL_FIELD_NOT_FOUND','Expected official email/username field was not found');
    if(!await formIsSafe(user.loc,page)) return finish('UNEXPECTED_ORIGIN','Email form not on approved sign-in origin');
    await user.loc.fill(EMAIL); stages.push({step:'email_field',found:true,filled:true});
    // Some layouts expose the password in the first form; otherwise use the documented Continue step.
    let pw=await firstVisible(passFields(page));
    if(!pw) {
      const cont=await findOrStop(page,main,continueButtons(page));
      if(cont.blocked) { stages.push(step('continue',cont.blocked)); return finish(cont.blocked.restriction,'Blocked before Continue'); }
      if(!cont.loc) return finish('CONTINUE_NOT_FOUND','Expected Continue button not found');
      if(!isLoginOrigin(page.url())) return finish('UNEXPECTED_ORIGIN','Continue outside official sign-in origin');
      main.clear(); await cont.loc.click({timeout:TIMEOUT}); stages.push({step:'continue',clicked:true});
      const password=await findOrStop(page,main,passFields(page));
      if(password.blocked) { stages.push(step('password_field',password.blocked)); return finish(password.blocked.restriction,'Verification or rejection before password'); }
      if(!password.loc) return finish('PASSWORD_FIELD_NOT_FOUND','Expected password field not found');
      pw=password.loc;
    }
    if(!await formIsSafe(pw,page)) return finish('UNEXPECTED_ORIGIN','Password form not on approved sign-in origin');
    await pw.fill(PASSWORD); stages.push({step:'password_field',found:true,filled:true});
    const submit=await findOrStop(page,main,signInButtons(page));
    if(submit.blocked) { stages.push(step('sign_in',submit.blocked)); return finish(submit.blocked.restriction,'Verification or rejection before sign-in'); }
    if(!submit.loc) return finish('SIGN_IN_BUTTON_NOT_FOUND','Expected Sign in button not found');
    if(!isLoginOrigin(page.url()) || !await formIsSafe(pw,page)) return finish('UNEXPECTED_ORIGIN','Submit outside official sign-in origin');
    main.clear(); passwordAttempted=true;
    await submit.loc.click({timeout:TIMEOUT}); passwordSubmitted=true; stages.push({step:'sign_in',clicked:true});
    // Wait for the normal login result. Do not infer success from a cookie or HTTP 200.
    const end=Date.now()+TIMEOUT;
    do {
      s=await state(page,main,true);
      if(s.restriction) { stages.push(step('after_submit',s)); return finish(s.restriction,'Sign-in requires attention'); }
      if(!s.signals.login_page && !s.signals.guest_marker && (s.signals.signed_in_marker || s.signals.account_summary_marker)) {
        stages.push(step('after_submit',s,{signed_in_marker:true})); return finish('AUTHENTICATED','Account session confirmed by page markers');
      }
      if(!s.signals.login_page && !s.signals.password_form) break;
      await wait(250);
    } while(Date.now()<end);
    stages.push(step('after_submit',s,{login_page:!!s.signals.login_page,password_form:!!s.signals.password_form,guest_marker:!!s.signals.guest_marker}));
    if(s.signals.login_page || s.signals.password_form) return finish('AUTH_NOT_CONFIRMED','Sign-in form remains; no second submission');
    // Official read-only My eBay summary is used only to confirm a session.
    main.clear(); await page.goto(ACCOUNT_URL,{waitUntil:'domcontentloaded',timeout:TIMEOUT});
    s=await state(page,main,true);
    stages.push(step('account_verification',s,{signed_in_marker:!!s.signals.signed_in_marker,account_summary_marker:!!s.signals.account_summary_marker,guest_marker:!!s.signals.guest_marker}));
    if(s.restriction) return finish(s.restriction,'Account verification was restricted');
    if(s.signals.login_page || s.signals.guest_marker) return finish('AUTH_NOT_CONFIRMED','Account page still requires sign-in');
    if(s.signals.signed_in_marker || s.signals.account_summary_marker) return finish('AUTHENTICATED','Account session confirmed by My eBay');
    return finish('AUTH_NOT_CONFIRMED','No reliable account marker detected');
  } catch(e) { return finish('ERROR','Sign-in step failed',safeError(e)); } finally { main.close(); }
}
async function listing(page,id,authenticated) {
  const main=watchMain(page);
  try {
    main.clear(); const r=await page.goto(`https://www.ebay.com/itm/${id}`,{waitUntil:'domcontentloaded',timeout:TIMEOUT});
    let s=await state(page,main,false); const status=s.http_status ?? r?.status() ?? null;
    const serverHeader=r?.headers()?.server || '';
    const base={listing_id:id,session:authenticated?'authenticated':'guest',http_status:status,host:s.host,server:/^[A-Za-z0-9._ /-]{1,80}$/.test(serverHeader)?serverHeader:null};
    if(s.restriction) return {...base,status:s.restriction};
    if(!r || !r.ok()) return {...base,status:'HTTP_ERROR'};
    // Read initial HTML and compare the rendered DOM; keep neither document in report.
    let initial=null; const size=Number(r.headers()['content-length']||0);
    if(!size || size<=MAX_HTML) {
      try { const body=await r.text(); if(Buffer.byteLength(body)<=MAX_HTML) initial=inspect(body,id); } catch {}
    }
    await page.waitForLoadState('load',{timeout:4500}).catch(()=>{});
    s=await state(page,main,false);
    if(s.restriction) return {...base,status:s.restriction};
    if(authenticated && (s.signals.guest_marker || s.signals.login_page)) return {...base,status:'SESSION_NOT_CONFIRMED'};
    const finalUrl=new URL(page.url());
    if(!new RegExp('(?:^|/)'+id+'(?:/|$)').test(finalUrl.pathname)) return {...base,status:'UNEXPECTED_LISTING_REDIRECT'};
    const renderedHtml=await page.evaluate(max=>(document.documentElement?.outerHTML||'').slice(0,max),MAX_HTML);
    const rendered=inspect(renderedHtml,id);
    const dom=await page.evaluate(()=>{
      const txt=s=>document.querySelector(s)?.textContent?.trim()||'';
      const price=txt('.x-price-primary,[itemprop="price"]');
      const match=price.match(/(?:US\s*)?\$\s*([0-9][0-9,.]*)/);
      const imageCount=document.querySelectorAll('.ux-image-carousel-item img,.ux-image-grid img').length;
      return { title_present:!!txt('.x-item-title__mainTitle,h1'), price_signal:match?match[1].replace(/,/g,''):null, gallery_images_detected:imageCount, description_container_present:!!document.querySelector('iframe#desc_ifr,#desc_ifr,.d-item-description'), buy_button_present:!!document.querySelector('#binBtn_btn,.x-bin-action,[data-testid="x-bin-action"]') };
    });
    return {...base,status:rendered.product_nodes>0?'PRODUCT_METADATA_OBSERVED':dom.title_present?'DOM_OBSERVED':'HTML_WITHOUT_PRODUCT_METADATA',initial,rendered,dom,authenticated_marker_observed:!!s.signals.signed_in_marker};
  } catch(e) { return {listing_id:id,session:authenticated?'authenticated':'guest',...safeError(e)}; } finally { main.close(); }
}
async function listingBatch(page,test,mode) {
  let stop=null;
  for(const id of ITEMS) {
    if(stop) { await test(`ebay_${mode}_${id}`,async()=>({status:'NOT_RUN',listing_id:id,reason:stop}),`LIVE_EBAY_${mode.toUpperCase()}`); continue; }
    const r=await test(`ebay_${mode}_${id}`,()=>listing(page,id,mode==='authenticated'),`LIVE_EBAY_${mode.toUpperCase()}`);
    // Respect a denial or verification challenge in this context; no retries or identity changes.
    if(hardStop(r.status) || r.status==='SESSION_NOT_CONFIRMED') stop=`Stopped after ${r.status} on ${id}`;
  }
  return stop;
}
async function browserTests(test) {
  let browser;
  const launch=await test('chromium_launch',async()=>{
    const {chromium}=require('playwright');
    const env={...process.env}; delete env.EBAY_EMAIL; delete env.EBAY_PASSWORD; delete env.LAB_TOKEN; delete env.DEBUG; delete env.PWDEBUG;
    browser=await chromium.launch({headless:true,timeout:TIMEOUT,env,...(process.env.LAB_CHROMIUM_EXECUTABLE?{executablePath:process.env.LAB_CHROMIUM_EXECUTABLE}:{})});
    return {status:'PASS',browser_version:browser.version()};
  },'BROWSER_RUNTIME');
  if(launch.status!=='PASS') {
    for(const mode of ['guest','authenticated']) for(const id of ITEMS) await test(`ebay_${mode}_${id}`,async()=>({status:'NOT_RUN',listing_id:id,reason:'Chromium did not start'}),`LIVE_EBAY_${mode.toUpperCase()}`);
    await test('ebay_login',async()=>({status:'NOT_RUN',reason:'Chromium did not start'}),'LIVE_EBAY_AUTHENTICATION'); return;
  }
  try {
    const guest=await browser.newContext(); let guestStop=null;
    try {
      const page=await guest.newPage(); page.setDefaultTimeout(TIMEOUT); page.setDefaultNavigationTimeout(TIMEOUT);
      await test('chromium_control_https',async()=>{const r=await page.goto('https://example.com/',{waitUntil:'domcontentloaded'});return {status:'OBSERVED',http_status:r?.status()??null};},'LIVE_CONTROL');
      guestStop=await listingBatch(page,test,'guest');
    } finally { await guest.close(); }
    // The official account sign-in is an independent, intended authentication flow.
    // Do not proceed with account authentication after a rate limit or a human-verification challenge.
    const reason=!EMAIL||!PASSWORD?'Set EBAY_EMAIL and EBAY_PASSWORD': guestStop && /RATE_LIMITED|HUMAN_VERIFICATION_REQUIRED|MFA_REQUIRED/.test(guestStop)?'Guest session received a rate limit or verification challenge':null;
    if(reason) {
      await test('ebay_login',async()=>({status:'NOT_RUN',reason}),'LIVE_EBAY_AUTHENTICATION');
      for(const id of ITEMS) await test(`ebay_authenticated_${id}`,async()=>({status:'NOT_RUN',listing_id:id,reason}),'LIVE_EBAY_AUTHENTICATED'); return;
    }
    const account=await browser.newContext();
    try {
      const page=await account.newPage(); page.setDefaultTimeout(TIMEOUT); page.setDefaultNavigationTimeout(TIMEOUT);
      const r=await test('ebay_login',()=>login(page),'LIVE_EBAY_AUTHENTICATION');
      if(r.status==='AUTHENTICATED') await listingBatch(page,test,'authenticated');
      else for(const id of ITEMS) await test(`ebay_authenticated_${id}`,async()=>({status:'NOT_RUN',listing_id:id,reason:`Login not confirmed: ${r.status}`}),'LIVE_EBAY_AUTHENTICATED');
    } finally { await account.close(); }
  } finally { await browser.close().catch(()=>{}); }
}
async function dnsTest(family) {
  let timer;
  try {
    const addresses=await Promise.race([family===4?dns.resolve4('www.ebay.com'):dns.resolve6('www.ebay.com'),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Object.assign(new Error('timeout'),{code:'ETIMEDOUT'})),5000);})]);
    return {status:'OBSERVED',family,records:addresses.length};
  } catch(e) { if(['ENODATA','ENOTFOUND'].includes(e.code))return {status:'NO_RECORDS',family,code:e.code};throw e; } finally {clearTimeout(timer);}
}
function tlsTest() {
  return new Promise((resolve,reject)=>{
    const socket=tls.connect({host:'www.ebay.com',port:443,servername:'www.ebay.com',rejectUnauthorized:true});
    const timer=setTimeout(()=>socket.destroy(Object.assign(new Error('TLS timeout'),{code:'ETIMEDOUT'})),5000);
    socket.once('error',reject);socket.once('close',()=>clearTimeout(timer));
    socket.once('secureConnect',()=>{resolve({status:'PASS',protocol:socket.getProtocol(),certificate_valid:socket.authorized});socket.end();});
  });
}
async function run(trigger) {
  if(running) return null;
  running=true; const id=randomUUID(),started=Date.now(),results=[];
  log('test_started',{id,trigger,version:VERSION});
  async function test(name,fn,mode) {const t=Date.now();let result;try{result=await fn();}catch(e){result=safeError(e);}const entry={name,mode,duration_ms:Date.now()-t,...result};results.push(entry);log('test_result',{id,...entry});return entry;}
  try {
    await Promise.all([
      test('control_https',async()=>{const r=await fetch('https://example.com/',{redirect:'manual',signal:AbortSignal.timeout(TIMEOUT)});await r.body?.cancel();return {status:'OBSERVED',http_status:r.status};},'LIVE_CONTROL'),
      test('ebay_dns_a',()=>dnsTest(4),'NETWORK_DIAGNOSTIC'),test('ebay_dns_aaaa',()=>dnsTest(6),'NETWORK_DIAGNOSTIC'),test('ebay_tls',tlsTest,'NETWORK_DIAGNOSTIC'),
      test('zinc_ebay_us_support',zincCheck,'LIVE_PROVIDER_API')
    ]);
    await browserTests(test).catch(e=>test('browser_test_setup',async()=>safeError(e),'BROWSER_RUNTIME'));
    latest={version:VERSION,id,trigger,finished_at:new Date().toISOString(),duration_ms:Date.now()-started,results};log('test_finished',latest);return latest;
  } finally { running=false; }
}
function reportText() {
  const lines=['OLDSCOINS - BROWSER AND AUTHENTICATION LAB','==========================================',`Version: ${VERSION}`,`Run ID: ${latest.id}`,`Finished (UTC): ${latest.finished_at}`,`Trigger: ${latest.trigger}`,`Total duration: ${latest.duration_ms} ms`,`Listings: ${ITEMS.join(', ')}`,`Credentials configured: ${!!EMAIL&&!!PASSWORD}`, '', 'COMPARISON (observed, not proof of availability)'];
  const find=name=>latest.results.find(r=>r.name===name);
  for(const id of ITEMS) lines.push(`${id}: guest=${find('ebay_guest_'+id)?.status||'NOT_RUN'} / authenticated=${find('ebay_authenticated_'+id)?.status||'NOT_RUN'}`);
  lines.push(`Login: ${find('ebay_login')?.status||'NOT_RUN'}`,'');
  for(const r of latest.results){lines.push(`[${r.status}] ${r.name} (${r.mode})`);for(const [k,v] of Object.entries(r))if(!['name','status','mode'].includes(k))lines.push(`  ${k}: ${JSON.stringify(v)}`);lines.push('');}
  if(snapshots.size) {
    lines.push('MANUAL HTML SNAPSHOTS (separate from live browser results)');
    for(const [key,value] of snapshots) lines.push(`${key}: ${JSON.stringify(value)}`);
    lines.push('');
  }
  lines.push('No passwords, emails, cookies, full page bodies or screenshots are exported.','No payment, checkout, CAPTCHA bypass, OTP automation, proxies or IP rotation.','Explicit access restrictions stop listing navigation within that session.','Real automated access is intended only with eBay permission. Metadata alone does not establish buyability.');
  return lines.join('\n')+'\n';
}
const PAGE='<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Oldscoins Test</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#faf7ef;font:16px system-ui}a{background:#172821;color:#faf7ef;padding:16px 28px;border-radius:4px;text-decoration:none}</style><a href="/report.txt" download>Download test results (.txt)</a>';
const server=http.createServer(async(req,res)=>{
  const path=req.url;
  if(req.method==='GET'&&path==='/')return send(res,200,PAGE,'text/html; charset=utf-8');
  if(req.method==='GET'&&path==='/health')return send(res,200,{ok:true,version:VERSION,running,report_ready:!!latest});
  if(req.method==='GET'&&path==='/report.txt'){if(!latest)return send(res,503,{error:'Initial tests running'});return send(res,200,reportText(),'text/plain; charset=utf-8',{'Content-Disposition':'attachment; filename="oldscoins-test-results.txt"'});}
  if(req.method==='POST'&&path==='/inspect'){
    if(!auth(req))return send(res,401,{error:'Unauthorized'});
    const id=String(req.headers['x-listing-id']||''),mode=String(req.headers['x-snapshot-mode']||'');
    if(!ITEMS.includes(id)||!['guest','authenticated'].includes(mode))return send(res,400,{error:'Use a configured X-Listing-ID and X-Snapshot-Mode: guest or authenticated'});
    if(!/^text\/html(?:;|$)/i.test(req.headers['content-type']||''))return send(res,415,{error:'Send sanitized text/html only'});
    let bytes=0; const chunks=[];
    try {for await(const chunk of req){bytes+=chunk.length;if(bytes>MAX_HTML){return send(res,413,{error:'Maximum HTML size: 6 MiB'});}chunks.push(chunk);}
      const data=inspect(Buffer.concat(chunks).toString('utf8'),id);snapshots.set(`${id}:${mode}`,data);return send(res,200,data);
    }catch{return send(res,400,{error:'Snapshot read failed'});}
  }
  if(req.method==='POST'&&path==='/test'){
    if(!auth(req))return send(res,401,{error:'Unauthorized'});
    if(running)return send(res,409,{error:'Test already running'});
    try{return send(res,200,await run('curl'));}catch{return send(res,500,{error:'Test failed'});}
  }
  return send(res,404,{error:'Not found'});
});
server.requestTimeout=180000;
if(require.main===module)server.listen(PORT,'0.0.0.0',()=>{log('service_started',{version:VERSION,port:PORT,credentials_configured:!!EMAIL&&!!PASSWORD});run('startup').catch(e=>log('test_error',safeError(e)));});
module.exports={classify,inspect,allowedHost,isLoginOrigin,hardStop,login,listingBatch,listing,server,run,reportText};
