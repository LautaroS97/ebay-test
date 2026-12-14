const http = require('node:http');
const dns = require('node:dns').promises;
const tls = require('node:tls');
const { randomUUID, timingSafeEqual } = require('node:crypto');

const PORT = Number(process.env.PORT || 3000);
const TOKEN = process.env.LAB_TOKEN || '';
const HOST = 'www.ebay.com';
const ITEMS = ['326200884907', '126789113092', '324069969733'];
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
    headers: { 'User-Agent': 'OldscoinsConnectivityLab/0.3' }
  });
  const result = {
    status: 'OBSERVED', http_status: response.status,
    content_type: response.headers.get('content-type'),
    redirect: null
  };
  if (response.status === 403 || response.status === 401) result.status = 'ACCESS_DENIED';
  if (response.status === 429) result.status = 'RATE_LIMITED';
  const location = response.headers.get('location');
  if (location) {
    const target = new URL(location, url);
    result.redirect = target.origin + target.pathname;
    if (/(?:^|\.)signin\.ebay\.com$/i.test(target.hostname) || /(?:^|\/)(?:signin|login|captcha|challenge|splashui)(?:\/|$)/i.test(target.pathname)) {
      result.status = 'ACCESS_RESTRICTED';
    }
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
  if (/access denied|verify (?:that )?you are human|pardon our interruption|security (?:check|measure)|robot check|just a moment/i.test(result.html_title || '')) {
    result.status = 'ACCESS_RESTRICTED';
  }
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
  async function test(name, fn, details = {}) {
    const start = Date.now();
    let result;
    try { result = await fn(); }
    catch (error) {
      result = { status: 'ERROR', error: error.message, code: error.cause?.code || error.code || null };
    }
    const entry = { name, ...details, duration_ms: Date.now() - start, ...result };
    results.push(entry);
    log('test_result', { id, ...entry });
    return entry;
  }
  try {
    await Promise.all([
      test('control_https', () => probe('https://example.com/')),
      test('ebay_dns', async () => ({ status: 'PASS', addresses: await bounded(dns.lookup(HOST, { all: true })) })),
      test('ebay_tls', tlsCheck)
    ]);
    let stopReason = null;
    for (const listing_id of ITEMS) {
      const url = `https://${HOST}/itm/${listing_id}`;
      const entry = await test('ebay_public_listing_http', async () => {
        if (!LIVE) return { status: 'SKIPPED', reason: 'Automated listing access requires eBay permission; live test disabled.' };
        if (stopReason) return { status: 'SKIPPED', reason: stopReason };
        return probe(url, true);
      }, { listing_id, url });
      if (['ACCESS_DENIED', 'ACCESS_RESTRICTED', 'RATE_LIMITED'].includes(entry.status)) {
        stopReason = `Stopped after ${entry.status} on listing ${listing_id}; no retry or bypass.`;
      }
    }
    const summary = { id, trigger, finished_at: new Date().toISOString(), duration_ms: Date.now() - started, live_listing_enabled: LIVE, configured_listing_ids: ITEMS, results };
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
    `Configured listings (${report.configured_listing_ids.length}): ${report.configured_listing_ids.join(', ')}`,
    ''
  ];
  for (const result of report.results) {
    lines.push(`[${result.status}] ${result.name}${result.listing_id ? ' - ' + result.listing_id : ''}`);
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
    '- Explicit access restrictions stop further listing requests in the current run.',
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
    a { background: #172821; color: #faf7ef; padding: 16px 28px; border-radius: 4px; text-decoration: none; }
    a:focus-visible { outline: 2px solid #b79a61; outline-offset: 4px; }
  </style>
</head>
<body>
  <a href="/report.txt" download="oldscoins-test-results.txt">Download test results (.txt)</a>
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
  log('service_started', { port: PORT, live_listing_enabled: LIVE, configured_listing_ids: ITEMS });
  run('startup').catch(error => log('test_error', { error: error.message }));
});
