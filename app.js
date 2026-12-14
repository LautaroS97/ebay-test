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
let latestReport = null;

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
    const summary = { id, trigger, finished_at: new Date().toISOString(), duration_ms: Date.now() - started, live_listing_enabled: LIVE, listing_id_valid: /^\d{9,15}$/.test(ITEM), results };
    latestReport = summary;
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

function reportText(report) {
  const lines = [
    'OLDSCOINS - EBAY CONNECTIVITY TEST',
    '==================================',
    `Run ID: ${report.id}`,
    `Finished (UTC): ${report.finished_at}`,
    `Trigger: ${report.trigger}`,
    `Total duration: ${report.duration_ms} ms`,
    `Live listing enabled: ${report.live_listing_enabled}`,
    `Valid numeric listing ID configured: ${report.listing_id_valid}`,
    ''
  ];
  const order = ['control_https', 'ebay_dns', 'ebay_tls', 'ebay_public_listing_http'];
  for (const name of order) {
    const result = report.results.find(item => item.name === name);
    if (!result) continue;
    lines.push(`[${result.status}] ${name}`);
    for (const [key, value] of Object.entries(result)) {
      if (key === 'name' || key === 'status') continue;
      lines.push(`  ${key}: ${typeof value === 'string' ? value.replace(/[\r\n]/g, ' ') : JSON.stringify(value)}`);
    }
    lines.push('');
  }
  lines.push('Notes:',
    '- SKIPPED means the test did not execute.',
    '- DNS and TLS success do not establish HTTP access to listings.',
    '- HTTP 200 and metadata indicators do not prove item availability.',
    '- No login or purchase is attempted.');
  return lines.join('\n') + '\n';
}

const PAGE = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Oldscoins Test</title>
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #faf7ef; font: 16px system-ui, sans-serif; }
    button { background: #172821; color: #faf7ef; border: 0; padding: 16px 28px; border-radius: 4px; font: inherit; cursor: pointer; }
    button:disabled { opacity: .6; cursor: wait; }
  </style>
</head>
<body>
  <button id="download" type="button">Download test results (.txt)</button>
  <script>
    const button = document.getElementById('download');
    button.addEventListener('click', async () => {
      const token = prompt('Enter LAB_TOKEN');
      if (!token) return;
      button.disabled = true;
      try {
        const response = await fetch('/report.txt', {
          headers: { Authorization: 'Bearer ' + token }, cache: 'no-store'
        });
        if (!response.ok) {
          const error = await response.json();
          throw new Error(error.error || ('HTTP ' + response.status));
        }
        const url = URL.createObjectURL(await response.blob());
        const link = document.createElement('a');
        link.href = url;
        link.download = 'oldscoins-test-results.txt';
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (error) { alert(error.message); }
      finally { button.disabled = false; }
    });
  </script>
</body>
</html>`;

http.createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end(PAGE);
  }
  if (req.method === 'GET' && req.url === '/health') {
    return send(res, 200, { ok: true, running });
  }
  if (req.method === 'GET' && req.url === '/report.txt') {
    if (!TOKEN) return send(res, 503, { error: 'Set LAB_TOKEN to enable report downloads' });
    if (!authorized(req)) return send(res, 401, { error: 'Unauthorized' });
    if (!latestReport) return send(res, 503, { error: 'No completed test yet. Try again shortly.' });
    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Content-Disposition': 'attachment; filename="oldscoins-test-results.txt"',
      'Cache-Control': 'no-store'
    });
    return res.end(reportText(latestReport));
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
