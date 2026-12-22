const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const { existsSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const https = require('node:https');
const { dirname, resolve } = require('node:path');
const { performance } = require('node:perf_hooks');
const { setTimeout: pause } = require('node:timers/promises');
const { compose, checkPublishedPorts, project } = require('./verify-nopcommerce.cjs');

const host = 'nopcommerce.localhost';
const runId = 'sgsession-' + randomUUID();
const [outputArg, mode = '--abc'] = process.argv.slice(2);
assert.ok(['--abc', '--context', '--context-challenge', '--context-timing', '--context-progress'].includes(mode), 'Unknown benchmark mode');
const contextComparison = mode !== '--abc';
const challenge = mode === '--context-challenge';
const timing = mode === '--context-timing';
const progress = mode === '--context-progress';
const datasetPath = 'datasets/nopcommerce/' + (progress ? 'labeled-sessions-progress.json'
  : timing ? 'labeled-sessions-timing.json'
  : challenge ? 'labeled-sessions-challenge.json' : 'labeled-sessions-v1.json');
const pauseMs = 450;
const variants = progress ? {
  timed: { ml: 'shadow', context: true, model: 'timed' },
  progress: { ml: 'shadow', context: true, model: 'progress' },
} : timing ? {
  sequence: { ml: 'shadow', context: true, model: 'sequence' },
  timed: { ml: 'shadow', context: true, model: 'timed' },
} : contextComparison ? {
  count: { ml: 'shadow', context: true, model: 'count' },
  sequence: { ml: 'shadow', context: true, model: 'sequence' },
} : {
  A: { ml: 'disabled', context: false, model: 'count' },
  B: { ml: 'shadow', context: false, model: 'count' },
  C: { ml: 'shadow', context: true, model: 'count' },
};
const blocks = progress
  ? [['timed', 'x'], ['progress', 'x'], ['progress', 'y'], ['timed', 'y']]
  : timing
  ? [['sequence', 'x'], ['timed', 'x'], ['timed', 'y'], ['sequence', 'y']]
  : contextComparison
  ? [['count', 'x'], ['sequence', 'x'], ['sequence', 'y'], ['count', 'y']]
  : [['A', 'x'], ['B', 'x'], ['C', 'x'], ['C', 'y'], ['B', 'y'], ['A', 'y']];
let interrupted = false;
process.on('SIGINT', () => { interrupted = true; process.exitCode = 130; });

const engineProbe = [
  '(async () => {',
  '  const expected = process.argv[1];',
  '  for (let attempt = 0; attempt < 32; attempt++) {',
  '    try {',
  '      const response = await fetch("http://detection-engine:5000/health", {signal: AbortSignal.timeout(1000)});',
  '      if (response.ok) {',
  '        const health = await response.json();',
  '        if (!expected || health.ml_mode === expected) { console.log(JSON.stringify(health)); return; }',
  '      }',
  '    } catch {}',
  '    await new Promise(resolve => setTimeout(resolve, 500));',
  '  }',
  '  throw new Error("Detection Engine readiness timed out");',
  '})().catch(error => { console.error(error.message); process.exitCode = 1; });',
].join('\n');

function engineHealth(expected = '') {
  return JSON.parse(compose(['exec', '-T', 'web-app', 'node', '-e', engineProbe, expected], undefined, { timeout: 55000 }));
}

function contextEnabled() {
  return compose(['exec', '-T', 'web-app', 'node', '-p',
    'String(process.env.NOPCOMMERCE_SESSION_ALERTS !== "false")']) === 'true';
}

function contextModel() {
  const value = compose(["exec", "-T", "web-app", "node", "-p", "process.env.NOPCOMMERCE_SESSION_MODEL || 'progress'"]);
  assert.ok(["count", "sequence", "timed", "progress"].includes(value), "Invalid session model");
  return value;
}

function applyVariant(variant) {
  // Start each block with a fresh per-IP traffic-rule history.
  compose(['up', '-d', '--no-deps', '--force-recreate', '--wait', '--wait-timeout', '35', 'detection-engine', 'web-app'],
    undefined, { env: { ...process.env, DETECTION_ML_MODE: variant.ml,
      NOPCOMMERCE_SESSION_ALERTS: String(variant.context), NOPCOMMERCE_SESSION_MODEL: variant.model }, timeout: 65000 });
  const status = engineHealth(variant.ml);
  assert.equal(contextEnabled(), variant.context, 'Unexpected session mode');
  assert.equal(contextModel(), variant.model, 'Unexpected session model');
  return status;
}

function visit(agent, path, id, cookie) {
  if (interrupted) throw new Error('Benchmark interrupted');
  const start = performance.now();
  return new Promise((accept, reject) => {
    const req = https.get({
      hostname: '127.0.0.1', servername: host, path, agent, timeout: 10000,
      headers: { Host: host, 'X-Request-Id': id, ...(cookie && { Cookie: cookie }) },
    }, response => {
      const authorized = response.socket.authorized;
      response.once('error', reject);
      response.once('end', () => {
        const latencyMs = performance.now() - start;
        try {
          assert.equal(authorized, true, 'Untrusted HTTPS response');
          assert.equal(response.statusCode, 200, path + ' returned HTTP ' + response.statusCode);
          assert.equal(response.headers['x-security-guard-monitored'], 'ACTIVE', 'Gateway did not monitor ' + path);
          assert.equal(response.headers['x-request-id'], id);
          const setCookie = (response.headers['set-cookie'] || []).find(value => value.startsWith('__Host-sg-nop-session='));
          assert.ok(setCookie || cookie, 'Missing session cookie');
          accept({ cookie: setCookie?.split(';')[0] || cookie, latencyMs });
        } catch (error) { reject(error); }
      });
      response.resume();
    });
    req.once('error', reject);
    req.once('timeout', () => req.destroy(new Error('Gateway timed out for ' + path)));
  });
}

async function warmup(agent, product, block) {
  for (let attempt = 0; attempt < 12; attempt++) {
    if (interrupted) throw new Error('Benchmark interrupted');
    try {
      const prefix = ['warm', runId, block, attempt].join('-');
      const { cookie } = await visit(agent, '/search?q=computer', prefix + '-1');
      await visit(agent, product, prefix + '-2', cookie);
      return;
    } catch (error) {
      if (attempt === 11) throw error;
      await pause(1000);
    }
  }
}

async function measureBlock(dataset, traces, variant, block, ca) {
  const agent = new https.Agent({ ca, keepAlive: true, maxSockets: 1 });
  try {
    await warmup(agent, dataset.href, block);
    const sessions = [];
    for (const trace of traces) {
      let cookie;
      const requests = [];
      for (const [index, term] of trace.steps.entries()) {
        const waitMs = trace.waitMs?.[index] ?? pauseMs;
        await pause(waitMs);
        const isProduct = term === null || term.startsWith('/');
        const kind = isProduct ? 'product_view' : 'search';
        const path = isProduct ? term ?? dataset.href : '/search?q=' + encodeURIComponent(term);
        const requestId = [runId, variant, trace.id, index + 1].join('-');
        const result = await visit(agent, path, requestId, cookie);
        cookie = result.cookie;
        requests.push({ requestId, kind, path, waitMs, latencyMs: result.latencyMs });
      }
      sessions.push({ ...trace, variant, block, requests });
    }
    return sessions;
  } finally {
    agent.destroy();
  }
}

function queryEvidence(owner, database) {
  const sql = [
    'SELECT row_to_json(result) FROM (',
    '  SELECT request_id, session_id, operation_type, decision, risk_score, rule_matches, decision_reason,',
    '    ml_mode, ml_anomaly_score, processing_time_ms,',
    "    evidence ? 'catalogProductId' AS has_product_id,",
    "    evidence -> 'sessionBehavior' AS behavior, evidence #>> '{mlInference,isAnomaly}' = 'true' AS ml_flagged",
    '  FROM detection_evidence',
    "  WHERE website_id = 'nopcommerce_benchmark' AND request_id LIKE :'run' || '-%'",
    ') AS result;',
  ].join('\n');
  const output = compose(['exec', '-T', 'database', 'psql', '-X', '-Aqt', '-v', 'ON_ERROR_STOP=1',
    '-U', owner, '-d', database, '-v', 'run=' + runId], sql);
  const rows = output.split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
  const index = new Map(rows.map(row => [row.request_id, row]));
  assert.equal(index.size, rows.length, 'Duplicate evidence rows');
  return index;
}

async function attachEvidence(sessions, owner, database) {
  const requests = sessions.flatMap(row => row.requests);
  let evidence;
  for (let attempt = 0; attempt < 16; attempt++) {
    evidence = queryEvidence(owner, database);
    if (requests.every(row => evidence.get(row.requestId)?.operation_type === row.kind)) break;
    await pause(400);
  }
  assert.equal(evidence.size, requests.length, 'Unexpected evidence count');
  const seen = new Set();
  for (const session of sessions) {
    const variant = variants[session.variant];
    let previousSearches = 0;
    let sessionId;
    for (const request of session.requests) {
      const row = evidence.get(request.requestId);
      assert.ok(row, 'Missing evidence for ' + request.requestId);
      assert.equal(row.operation_type, request.kind, 'Missing confirmed step for ' + request.requestId);
      assert.equal(row.ml_mode, variant.ml);
      if (contextComparison) assert.ok(!row.rule_matches.includes('RULE-TRAFFIC-001'), 'Traffic-rate rule contaminated this context benchmark');
      assert.ok(['ALLOW', 'MONITOR'].includes(row.decision), 'Unexpected MONITOR_ONLY decision');
      sessionId ??= row.session_id;
      assert.match(sessionId, /^[a-f0-9]{64}$/);
      assert.equal(row.session_id, sessionId, 'Split session');
      if (request.kind === 'product_view') {
        assert.equal(row.behavior.enabled, variant.context);
        assert.equal(row.behavior.model, variant.model);
        if (progress) assert.equal(row.has_product_id, true, 'Missing product identity in Gateway evidence');
        if (variant.model !== "count" && row.behavior.alerted) assert.ok(row.behavior.pattern);
        assert.equal(row.behavior.searches, previousSearches, 'A measured session exceeded the context window');
        if (!variant.context) assert.equal(row.behavior.alerted, false);
      } else {
        previousSearches++;
      }
      if (variant.ml !== 'disabled') assert.ok(row.ml_anomaly_score > 0, 'Missing Isolation Forest score');
      const { session_id, ...scoring } = row;
      request.scoring = scoring;
    }
    assert.ok(!seen.has(sessionId), 'Reused session');
    seen.add(sessionId);
    session.alert = session.requests.some(row => row.scoring.decision === 'MONITOR');
    session.mlFlagged = session.requests.some(row => row.scoring.ml_flagged === true);
  }
}

function p95(values) {
  const ordered = [...values].sort((a, b) => a - b);
  return Number(ordered[Math.ceil(0.95 * ordered.length) - 1].toFixed(2));
}

function summarize(sessions) {
  const positives = sessions.filter(row => row.label === 'anomaly');
  const benign = sessions.filter(row => row.label === 'benign');
  const requests = sessions.flatMap(row => row.requests);
  const tp = positives.filter(row => row.alert).length;
  const fp = benign.filter(row => row.alert).length;
  return {
    sessions: sessions.length, requests: requests.length,
    tp, fn: positives.length - tp, fp, tn: benign.length - fp,
    recallPct: 100 * tp / positives.length,
    falseAlertRatePct: 100 * fp / benign.length,
    mlFlaggedPositives: positives.filter(row => row.mlFlagged).length,
    mlFlaggedBenign: benign.filter(row => row.mlFlagged).length,
    clientP95Ms: p95(requests.map(row => row.latencyMs)),
    requestDecisionP95Ms: p95(requests.map(row => row.scoring.processing_time_ms)),
  };
}

async function main() {
  const output = resolve(outputArg || 'reports/benchmark/' + runId + '.json');
  assert.ok(!existsSync(output), 'Output exists: ' + output);
  mkdirSync(dirname(output), { recursive: true });
  const datasetBytes = readFileSync(resolve(project, datasetPath));
  const dataset = JSON.parse(datasetBytes.toString('utf8').replace(/^\uFEFF/, ''));
  assert.equal(dataset.href, '/build-your-own-computer');
  const products = dataset.productPaths || [];
  assert.ok(products.every(path => ['/build-your-own-computer', '/apple-macbook-pro', '/asus-laptop'].includes(path)));
  assert.equal(dataset.traces.length, challenge ? 8 : 16);
  assert.equal(new Set(dataset.traces.map(row => row.id)).size, dataset.traces.length);
  for (const trace of dataset.traces) {
    assert.match(trace.id, /^[xy][1-8]$/);
    assert.ok(['benign', 'anomaly'].includes(trace.label));
    const isProduct = step => step === null || products.includes(step);
    assert.ok(!isProduct(trace.steps[0]) && isProduct(trace.steps.at(-1)));
    assert.ok(trace.steps.every(step => isProduct(step) || /^[a-zA-Z ]{1,32}$/.test(step)));
    if (trace.waitMs !== undefined) {
      assert.equal(trace.waitMs.length, trace.steps.length);
      assert.ok(trace.waitMs.every(ms => Number.isInteger(ms) && ms >= 250 && ms <= (progress ? 8000 : 4000)));
    }
  }
  const perLabel = challenge ? 2 : 4;
  for (const profile of ['x', 'y']) {
    assert.equal(dataset.traces.filter(row => row.id.startsWith(profile) && row.label === 'anomaly').length, perLabel);
    assert.equal(dataset.traces.filter(row => row.id.startsWith(profile) && row.label === 'benign').length, perLabel);
  }
  const ca = readFileSync(resolve(project, 'config/secrets/caddy-root.crt'));
  checkPublishedPorts();
  const owner = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_USER']);
  const database = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_DB']);
  const initial = engineHealth();
  const original = { ml: initial.ml_mode, context: contextEnabled(), model: contextModel() };
  if (contextComparison) assert.equal(original.ml, 'shadow', 'Context comparison requires the running Isolation Forest shadow mode');
  assert.ok(initial.ml_model_loaded, 'Isolation Forest model unavailable');
  const startedAt = new Date().toISOString();
  const sessions = [];
  let changed = false;
  try {
    for (const [index, [name, profile]] of blocks.entries()) {
      if (interrupted) throw new Error('Benchmark interrupted');
      console.log('Block ' + (index + 1) + '/' + blocks.length + ' ' + name + ' / ' + profile);
      changed = true;
      const health = applyVariant(variants[name]);
      assert.equal(health.ml_model_version, initial.ml_model_version);
      assert.ok(health.ml_model_loaded);
      const traces = dataset.traces.filter(row => row.id.startsWith(profile));
      sessions.push(...await measureBlock(dataset, traces, name, index + 1, ca));
    }
    await attachEvidence(sessions, owner, database);
  } finally {
    if (changed) {
      applyVariant(original);
      console.log('Restored ' + JSON.stringify(original));
    }
  }
  checkPublishedPorts();
  const summary = Object.fromEntries(Object.keys(variants).map(name => {
    const group = sessions.filter(row => row.variant === name);
    assert.deepEqual(group.map(row => row.id), dataset.traces.map(row => row.id), 'Workloads differ by mode');
    return [name, summarize(group)];
  }));
  const report = {
    runId, startedAt, finishedAt: new Date().toISOString(), websiteId: 'nopcommerce_benchmark',
    publishedPort: '127.0.0.1:443/tcp', monitoringMode: 'MONITOR_ONLY',
    dataset: { path: datasetPath, sha256: createHash('sha256').update(datasetBytes).digest('hex') },
    isolationForestVersion: initial.ml_model_version, variants, restored: original,
    protocol: { blocks, pauseMs, freshDetectionEnginePerBlock: true, classification: 'Any MONITOR decision in a labeled session.',
      latency: 'Nearest-rank p95 for complete HTTPS responses. The decision timer covers request scoring; session evidence is updated after the upstream response.',
      transport: 'Local HTTPS with CA verification; one keep-alive connection pool per block; no browser resources.',
      warmup: 'One search and one product response before each block, outside metrics.' },
    summary, sessions,
  };
  writeFileSync(output, JSON.stringify(report, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
  console.log(JSON.stringify(summary, null, 2));
  console.log('Saved: ' + output);
}

main().catch(error => {
  console.error(error.stack);
  process.exitCode ||= 1;
});

