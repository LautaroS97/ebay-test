const http = require('node:http');
const dns = require('node:dns').promises;
const tls = require('node:tls');
const { randomUUID, timingSafeEqual } = require('node:crypto');

const PORT = Number(process.env.PORT || 3000);
const TOKEN = process.env.LAB_TOKEN || '';
const HOST = 'www.ebay.com';
const ITEM = (process.env.LAB_EBAY_LISTING_ID || '').trim();
const LIVE = process.env.LAB_ENABLE_EBAY_LIVE === 'true';
const TIMEOUT = 8000;
let running = false;

function log(event, data = {}) {
  console.log(JSON.stringify({ time: new Date().toISOString(), event, ...data }));
}

function bounded(promise) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('Timeout')), TIMEOUT);
  })]).finally(() => clearTimeout(timer));
}

function tlsCheck() {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: HOST, port: 443, servername: HOST, rejectUnauthorized: true });
    const timer = setTimeout(() => socket.destroy(new Error('TLS timeout')), TIMEOUT);
    socket.once('error', reject);
    socket.once('close', () => clearTimeout(timer));
    socket.once('secureConnect', () => {
      resolve({ status: 'PASS', protocol: socket.getProtocol(), certificate_valid: socket.authorized });
      socket.end();
    });
  });
}

async function probe(url, listing = false) {
  const response = await fetch(url, {
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT),
    headers: { 'User-Agent': 'OldscoinsConnectivityLab/0.1' }
  });
  const result = {
    status: 'OBSERVED', http_status: response.status,
    content_type: response.headers.get('content-type'),
    redirect: null
  };
  const location = response.headers.get('location');
  if (location) {
    const target = new URL(location, url);
    result.redirect = target.origin + target.pathname;
  }
  if (!listing || !response.ok || !result.content_type?.includes('html')) {
    await response.body?.cancel();
    return result;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let bytes = 0;
  const limit = 1024 * 1024;
  try {
    while (bytes < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      const part = value.subarray(0, limit - bytes);
      chunks.push(Buffer.from(part));
      bytes += part.length;
    }
  } finally { await reader.cancel(); }
  const html = Buffer.concat(chunks).toString('utf8');
  result.bytes_inspected = bytes;
  result.inspection_limit_reached = bytes === limit;
  result.html_title = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i)?.[1].trim().slice(0, 250) || null;
  result.json_ld_present = /application\/ld\+json/i.test(html);
  result.open_graph_present = /property\s*=\s*["']og:/i.test(html);
  result.product_metadata_present = /["']@type["']\s*:\s*["']Product["']/i.test(html);
  result.availability_metadata_present = /["']availability["']\s*:/i.test(html);
  // A successful HTTP response is not proof that the item is available.
  return result;
}

async function run(trigger) {
  if (running) return null;
  running = true;
  const id = randomUUID();
  const started = Date.now();
  const results = [];
  log('test_started', { id, trigger });
  async function test(name, fn) {
    const start = Date.now();
    let result;
    try { result = await fn(); }
    catch (error) {
      result = { status: 'ERROR', error: error.message, code: error.cause?.code || error.code || null };
    }
    const entry = { name, duration_ms: Date.now() - start, ...result };
    results.push(entry);
    log('test_result', { id, ...entry });
  }
  try {
    await Promise.all([
      test('control_https', () => probe('https://example.com/')),
      test('ebay_dns', async () => ({ status: 'PASS', addresses: await bounded(dns.lookup(HOST, { all: true })) })),
      test('ebay_tls', tlsCheck)
    ]);
    await test('ebay_public_listing_http', async () => {
      if (!LIVE) return { status: 'SKIPPED', reason: 'Automated listing access requires eBay permission; live test disabled.' };
      if (!/^\d{9,15}$/.test(ITEM)) return { status: 'SKIPPED', reason: 'Set LAB_EBAY_LISTING_ID to a valid numeric listing ID.' };
      return probe(`https://${HOST}/itm/${ITEM}`, true);
    });
    const summary = { id, trigger, duration_ms: Date.now() - started, results };
    log('test_finished', summary);
    return summary;
  } finally { running = false; }
}

function authorized(req) {
  if (!TOKEN) return false;
  const actual = Buffer.from(req.headers.authorization || '');
  const expected = Buffer.from(`Bearer ${TOKEN}`);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body, null, 2));
}

http.createServer(async (req, res) => {
  if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
    return send(res, 200, { ok: true, running });
  }
  if (req.method !== 'POST' || req.url !== '/test') return send(res, 404, { error: 'Not found' });
  if (!TOKEN) return send(res, 503, { error: 'Set LAB_TOKEN to enable manual tests' });
  if (!authorized(req)) return send(res, 401, { error: 'Unauthorized' });
  if (running) return send(res, 409, { error: 'Test already running' });
  try { send(res, 200, await run('curl')); }
  catch (error) { log('test_error', { error: error.message }); send(res, 500, { error: 'Test failed; see deploy logs' }); }
}).listen(PORT, '0.0.0.0', () => {
  log('service_started', { port: PORT, live_listing_enabled: LIVE });
  run('startup').catch(error => log('test_error', { error: error.message }));
});
