const http = require('node:http');
const dns = require('node:dns').promises;
const tls = require('node:tls');
const { randomUUID, timingSafeEqual } = require('node:crypto');

const VERSION = '0.5.0';
const PORT = Number(process.env.PORT || 3000);
const TOKEN = process.env.LAB_TOKEN || '';
const HOST = 'www.ebay.com';
const ITEMS = ['326200884907', '126789113092', '324069969733'];
const TIMEOUT = 8000;
const MAX_HTML = 1024 * 1024;
// Each distinct public listing is checked once, using the same HTTP client.
// A provider-wide rate limit or authentication/challenge ends the live checks.
function shouldStop(result) {
  return result.status === 'RATE_LIMITED' || result.status === 'ACCESS_RESTRICTED' ||
    result.http_status === 401 || result.http_status === 451 ||
    (result.status === 'UPSTREAM_ERROR' && Boolean(result.response_headers?.['retry-after']));
}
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

function plain(value, max = 250) {
  return typeof value === 'string' ? value.replace(/<[^>]*>/g, ' ').replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : null;
}

function inspectHtml(html) {
  const title = plain(html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i)?.[1]);
  const products = [];
  let jsonBlocks = 0;
  let invalidBlocks = 0;
  function visit(node, depth = 0) {
    if (!node || typeof node !== 'object' || depth > 16) return;
    if ([node['@type']].flat().some(t => typeof t === 'string' && /(?:^|\/)Product$/i.test(t))) products.push(node);
    for (const value of Object.values(node)) if (value && typeof value === 'object') visit(value, depth + 1);
  }
  for (const match of html.matchAll(/<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    jsonBlocks++;
    try { visit(JSON.parse(match[1])); } catch { invalidBlocks++; }
  }
  const p = products[0] || {};
  const offers = Array.isArray(p.offers) ? p.offers : p.offers ? [p.offers] : [];
  const first = offers.length === 1 ? offers[0] || {} : {};
  const price = ['string', 'number'].includes(typeof first.price) ? String(first.price).slice(0, 64) : null;
  const currency = typeof first.priceCurrency === 'string' && /^[A-Z]{3}$/.test(first.priceCurrency) ? first.priceCurrency : null;
  const signals = [...new Set(offers.map(o => o?.availability).filter(v => typeof v === 'string').map(v => plain(v, 160)))];
  const images = [p.image].flat().map(v => typeof v === 'string' ? v : v?.url || v?.contentUrl).filter(v => typeof v === 'string' && /^https?:\/\//i.test(v));
  const description = typeof p.description === 'string' ? p.description : '';
  const normalized = signals.map(s => s.split('/').pop().toLowerCase());
  let availability = 'UNKNOWN';
  if (normalized.length === 1) {
    availability = ({ instock: 'IN_STOCK_SIGNAL', outofstock: 'OUT_OF_STOCK_SIGNAL', soldout: 'SOLD_OUT_SIGNAL', discontinued: 'DISCONTINUED_SIGNAL' })[normalized[0]] || 'UNKNOWN';
  }
  if (products.length !== 1 || offers.length !== 1) availability = 'UNKNOWN';
  const challenge = /access denied|verify (?:that )?you are human|pardon our interruption|security (?:check|measure)|robot check|just a moment|sign in to continue/i;
  return {
    html_title: title,
    json_ld_blocks: jsonBlocks,
    invalid_json_ld_blocks: invalidBlocks,
    open_graph_present: /(?:property|name)\s*=\s*["']og:/i.test(html),
    product_nodes: products.length,
    product_title: plain(p.name),
    price_signal: price,
    currency_signal: currency,
    image_count: new Set(images).size,
    description_length: description.length,
    availability_signals: signals,
    availability_classification: availability,
    challenge_title: challenge.test(title || ''),
    challenge_text: products.length === 0 && html.length < 32768 && challenge.test(html),
    verified_available: false
  };
}

async function readLimited(response) {
  if (!response.body) return { html: '', bytes: 0, limit_reached: false };
  const reader = response.body.getReader();
  const chunks = [];
  let bytes = 0;
  try {
    while (bytes < MAX_HTML) {
      const { done, value } = await reader.read();
      if (done) break;
      const part = value.subarray(0, MAX_HTML - bytes);
      chunks.push(Buffer.from(part));
      bytes += part.length;
    }
  } finally { await reader.cancel().catch(() => {}); }
  return { html: Buffer.concat(chunks).toString('utf8'), bytes, limit_reached: bytes === MAX_HTML };
}

async function analyzeResponse(response, url, listing = false) {
  const headers = {};
  for (const key of ['server', 'content-type', 'content-length', 'retry-after', 'cache-control', 'via']) {
    if (response.headers.has(key)) headers[key] = plain(response.headers.get(key), 200);
  }
  const result = { status: 'OBSERVED', http_status: response.status, content_type: headers['content-type'] || null, response_headers: headers, redirect: null };
  if ([401, 403, 451].includes(response.status)) result.status = 'ACCESS_DENIED';
  else if (response.status === 429) result.status = 'RATE_LIMITED';
  else if ([404, 410].includes(response.status)) result.status = 'NOT_FOUND';
  else if (response.status >= 500) result.status = 'UPSTREAM_ERROR';
  const location = response.headers.get('location');
  if (location) {
    try {
      const target = new URL(location, url);
      result.redirect = { origin: target.origin, authentication_or_challenge: /signin|login|captcha|challenge|splashui/i.test(target.hostname + target.pathname) };
      if (result.redirect.authentication_or_challenge) result.status = 'ACCESS_RESTRICTED';
      else if (result.status === 'OBSERVED') result.status = 'REDIRECT';
    } catch { result.redirect = { invalid: true }; }
  }
  if (!listing || !/html/i.test(result.content_type || '')) {
    await response.body?.cancel();
    return result;
  }
  const { html, bytes, limit_reached } = await readLimited(response);
  const parsed = inspectHtml(html);
  result.bytes_inspected = bytes;
  result.inspection_limit_reached = limit_reached;
  result.html_title = parsed.html_title;
  result.challenge_title = parsed.challenge_title;
  result.challenge_text = parsed.challenge_text;
  const explicitChallenge = /verify (?:that )?you are human|pardon our interruption|security (?:check|measure)|robot check|captcha|sign in to continue/i;
  if ([200, 403].includes(response.status) && explicitChallenge.test(parsed.html_title || '')) result.status = 'ACCESS_RESTRICTED';
  else if ((parsed.challenge_title || parsed.challenge_text) && result.status === 'OBSERVED') result.status = 'ACCESS_RESTRICTED';
  if (result.status === 'OBSERVED' && response.ok) {
    result.metadata = parsed;
    result.status = parsed.product_nodes ? 'PRODUCT_METADATA_OBSERVED' : 'HTML_WITHOUT_PRODUCT_METADATA';
  }
  return result;
}

async function probe(url, listing = false) {
  const response = await fetch(url, {
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT),
    headers: { 'User-Agent': `OldscoinsConnectivityLab/${VERSION}` }
  });
  return analyzeResponse(response, url, listing);
}

const productFixture = (availability = 'InStock') => `<!doctype html><title>Test silver coin</title><meta property="og:title" content="Test silver coin"><script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', '@type': 'Product', name: 'Test silver coin', description: 'Synthetic coin description', image: ['https://example.com/front.jpg', 'https://example.com/back.jpg'], offers: { '@type': 'Offer', price: '85.00', priceCurrency: 'USD', availability: `https://schema.org/${availability}` } })}</script>`;

const cases = [
  ['200_product', 200, productFixture(), {}, 'PRODUCT_METADATA_OBSERVED', 'IN_STOCK_SIGNAL'],
  ['200_sold', 200, productFixture('SoldOut'), {}, 'PRODUCT_METADATA_OBSERVED', 'SOLD_OUT_SIGNAL'],
  ['200_no_metadata', 200, '<title>Test page</title>', {}, 'HTML_WITHOUT_PRODUCT_METADATA'],
  ['200_challenge', 200, '<title>Verify you are human</title>', {}, 'ACCESS_RESTRICTED'],
  ['403_denied', 403, '<title>Access denied</title>', { server: 'fixture' }, 'ACCESS_DENIED'],
  ['429_limit', 429, '<title>Too many requests</title>', { 'retry-after': '60' }, 'RATE_LIMITED'],
  ['302_login', 302, '', { location: 'https://signin.ebay.com/login' }, 'ACCESS_RESTRICTED'],
  ['404_missing', 404, '<title>Not found</title>', {}, 'NOT_FOUND'],
  ['503_upstream', 503, '<title>Unavailable</title>', {}, 'UPSTREAM_ERROR'],
  ['200_invalid_json', 200, '<script type="application/ld+json">{broken}</script>', {}, 'HTML_WITHOUT_PRODUCT_METADATA'],
  ['200_unknown_availability', 200, productFixture('PreOrder'), {}, 'PRODUCT_METADATA_OBSERVED', 'UNKNOWN']
];

async function fixtureCheck([name, status, body, headers, expected, expectedAvailability]) {
  const response = new Response(body, { status, headers: { 'content-type': 'text/html', ...headers } });
  const result = await analyzeResponse(response, 'https://example.com/fixture', true);
  let ok = result.status === expected;
  if (expectedAvailability) ok &&= result.metadata?.availability_classification === expectedAvailability && result.metadata.verified_available === false;
  if (name === '200_product') ok &&= result.metadata?.price_signal === '85.00' && result.metadata.currency_signal === 'USD' && result.metadata.image_count === 2 && result.metadata.description_length > 0;
  if (name === '200_invalid_json') ok &&= result.metadata?.invalid_json_ld_blocks === 1;
  return { status: ok ? 'PASS' : 'FAIL', mode: 'SIMULATED', expected, observed: result.status, details: result };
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
    for (const scenario of cases) await test(`fixture_${scenario[0]}`, () => fixtureCheck(scenario));
    await test('fixture_stop_policy', async () => {
      const scenarios = [
        [{ status: 'NOT_FOUND', http_status: 404 }, false],
        [{ status: 'PRODUCT_METADATA_OBSERVED', http_status: 200 }, false],
        [{ status: 'ACCESS_DENIED', http_status: 403 }, false],
        [{ status: 'RATE_LIMITED', http_status: 429 }, true],
        [{ status: 'ACCESS_RESTRICTED', http_status: 302 }, true],
        [{ status: 'ACCESS_DENIED', http_status: 401 }, true],
        [{ status: 'ACCESS_DENIED', http_status: 451 }, true],
        [{ status: 'UPSTREAM_ERROR', http_status: 503 }, false],
        [{ status: 'UPSTREAM_ERROR', http_status: 503, response_headers: { 'retry-after': '60' } }, true],
        [{ status: 'ERROR' }, false]
      ];
      const observed = scenarios.map(([result, expected]) => ({ ...result, expected_stop: expected, stop: shouldStop(result) }));
      return { status: observed.every(item => item.stop === item.expected_stop) ? 'PASS' : 'FAIL', mode: 'SIMULATED', observed };
    });
    let stopReason = null;
    for (const listing_id of ITEMS) {
      const url = `https://${HOST}/itm/${listing_id}`;
      const entry = await test('ebay_public_listing_http', async () => {
        if (stopReason) return { status: 'SKIPPED', attempted: false, reason: stopReason };
        return { ...await probe(url, true), attempted: true };
      }, { listing_id, url, mode: 'LIVE', attempted: !stopReason });
      if (shouldStop(entry)) {
        stopReason = `Provider restriction ${entry.status} (HTTP ${entry.http_status ?? 'unknown'}) on listing ${listing_id}; no retry or bypass.`;
      }
    }
    const live = results.filter(x => x.mode === 'LIVE');
    const summary = { version: VERSION, id, trigger, finished_at: new Date().toISOString(), duration_ms: Date.now() - started, configured_listing_ids: ITEMS, real_listing_attempts: live.filter(x => x.attempted).length, real_listing_results: live.map(x => ({ listing_id: x.listing_id, attempted: x.attempted, http_status: x.http_status ?? null, status: x.status })), results };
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
    `Version: ${report.version}`,
    `Run ID: ${report.id}`,
    `Simulated tests: ${report.results.filter(x => x.mode === 'SIMULATED').length}`,
    `Simulated tests passed: ${report.results.filter(x => x.mode === 'SIMULATED' && x.status === 'PASS').length}`,
    `Finished (UTC): ${report.finished_at}`,
    `Trigger: ${report.trigger}`,
    `Total duration: ${report.duration_ms} ms`,
    `Real listing requests attempted: ${report.real_listing_attempts}/${report.configured_listing_ids.length}`,
    `Listing HTTP results: ${report.real_listing_results.map(x => `${x.listing_id} = ${x.http_status ?? x.status}`).join('; ')}`,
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
    '- Each distinct listing is requested at most once per run, using the same client. No retry, proxy rotation or challenge bypass.',
    '- Rate limits, authentication requirements, challenges or explicit Retry-After on upstream errors stop the remaining live requests.',
    '- SIMULATED results exercise local classification, not real eBay access.',
    '- No cookies, credentials or full response bodies are included in reports.',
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
    return send(res, 200, { ok: true, version: VERSION, running });
  }
  if (req.method === 'GET' && req.url === '/report.txt') {
    if (running || !latestReport) return send(res, 503, { error: 'Tests still running. Download again after completion.' });
    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Content-Disposition': 'attachment; filename="oldscoins-test-results.txt"',
      'Cache-Control': 'no-store'
    });
    return res.end(reportText(latestReport));
  }
  if (req.method === 'POST' && req.url === '/inspect') {
    if (!TOKEN || !authorized(req)) return send(res, 401, { error: 'Unauthorized' });
    if (!/^text\/html(?:;|$)/i.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'Send text/html' });
    const chunks = [];
    let bytes = 0;
    let tooLarge = false;
    try {
      for await (const chunk of req) {
        bytes += chunk.length;
        if (bytes > MAX_HTML) { tooLarge = true; continue; }
        chunks.push(chunk);
      }
      if (tooLarge) return send(res, 413, { error: 'Maximum HTML size: 1 MiB' });
      return send(res, 200, { mode: 'OFFLINE_SNAPSHOT', bytes, ...inspectHtml(Buffer.concat(chunks).toString('utf8')) });
    } catch { return send(res, 400, { error: 'Could not read snapshot' }); }
  }
  if (req.method !== 'POST' || req.url !== '/test') return send(res, 404, { error: 'Not found' });
  if (!TOKEN) return send(res, 503, { error: 'Set LAB_TOKEN to enable manual tests' });
  if (!authorized(req)) return send(res, 401, { error: 'Unauthorized' });
  if (running) return send(res, 409, { error: 'Test already running' });
  try { send(res, 200, await run('curl')); }
  catch (error) { log('test_error', { error: error.message }); send(res, 500, { error: 'Test failed; see deploy logs' }); }
}).listen(PORT, '0.0.0.0', () => {
  log('service_started', { version: VERSION, port: PORT, configured_listing_ids: ITEMS });
  run('startup').catch(error => log('test_error', { error: error.message }));
});
