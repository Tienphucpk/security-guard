const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const { existsSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const https = require('node:https');
const { dirname, resolve } = require('node:path');
const { performance } = require('node:perf_hooks');
const { setTimeout: delay } = require('node:timers/promises');
const { compose, checkPublishedPorts, project } = require('./verify-nopcommerce.cjs');

const host = 'nopcommerce.localhost';
const routes = ['/', '/computers', '/electronics', '/books', '/search?q=computer', '/search?q=camera'];
const rounds = 6;
const pauseMs = 300;
const blocks = ['disabled', 'shadow', 'shadow', 'disabled'];
const blockProfiles = ['A', 'A', 'B', 'B'];
const datasetPath = 'datasets/nopcommerce/labeled-search-v1.jsonl';
const runId = `sglive-${randomUUID()}`;
let interrupted = false;
process.on('SIGINT', () => { interrupted = true; process.exitCode = 130; });

function loadLabeledDataset() {
  const bytes = readFileSync(resolve(project, datasetPath));
  const records = bytes.toString('utf8').trim().split(/\r?\n/).map(line => JSON.parse(line));
  assert.equal(records.length, 72, 'Expected 72 labeled requests');
  assert.equal(new Set(records.map(row => row.sample_id)).size, records.length, 'Duplicate sample ID');
  assert.equal(new Set(records.map(row => row.route)).size, records.length, 'Duplicate labeled request');

  for (const row of records) {
    assert.match(row.sample_id, /^[AB]-[BP][0-9]{2}$/, 'Invalid sample ID');
    assert.equal(row.sample_id[0], row.profile, 'Invalid sample profile');
    const target = new URL(row.route, `https://${host}`);
    assert.equal(row.route, target.pathname + target.search, 'Dataset must use a relative path');
    const search = target.searchParams.get('q');
    const searchOnly = target.pathname === '/search' &&
      target.searchParams.size === 1 && /^[A-Za-z0-9 ]{1,230}$/.test(search || '');
    if (row.label === 'benign') {
      assert.ok(row.scenario === 'navigation'
        ? routes.slice(0, 4).includes(row.route)
        : row.scenario === 'product_search' && searchOnly && search.length <= 50,
      'Invalid benign request');
      continue;
    }
    assert.equal(row.label, 'anomaly');
    assert.ok(searchOnly, 'Synthetic anomalies must be read-only product queries');
    const words = search.split(' ');
    const rules = {
      long_query: search.length >= 120,
      repeated_keyword: words.length >= 12 && new Set(words).size === 1,
      synthetic_token: /^[a-z0-9]{42,52}$/.test(search)
    };
    assert.equal(rules[row.scenario], true, 'Unexpected labeled anomaly');
  }

  const profiles = Object.fromEntries(['A', 'B'].map(id => [id, records.filter(row => row.profile === id)]));
  for (const profile of Object.values(profiles)) {
    assert.equal(profile.length, 36);
    assert.equal(profile.filter(row => row.label === 'anomaly').length, 18);
  }
  return { profiles, sha256: createHash('sha256').update(bytes).digest('hex') };
}

function waitForEngine(expectedMode) {
  const check = `
    (async () => {
      const expected = process.argv[1];
      for (let attempt = 0; attempt < 25; attempt++) {
        try {
          const r = await fetch('http://detection-engine:5000/health', {signal: AbortSignal.timeout(1000)});
          if (r.ok) {
            const data = await r.json();
            if (!expected || data.ml_mode === expected) {
              console.log(JSON.stringify(data));
              return;
            }
          }
        } catch {}
        await new Promise(resolve => setTimeout(resolve, 500));
      }
      throw new Error('Detection Engine health check timed out');
    })().catch(e => { console.error(e.message); process.exitCode = 1; });
  `;
  const status = JSON.parse(compose(['exec', '-T', 'web-app', 'node', '-e', check, expectedMode || ''], undefined, { timeout: 45000 }));
  assert.ok(['disabled', 'shadow', 'active'].includes(status.ml_mode), 'Unsupported current ML mode');
  return status;
}

function setMode(mode) {
  compose(['up', '-d', '--no-deps', '--force-recreate', 'detection-engine'], undefined, {
    env: { ...process.env, DETECTION_ML_MODE: mode }, timeout: 120000
  });
  return waitForEngine(mode);
}

function request(agent, path, requestId) {
  if (interrupted) throw new Error('Benchmark interrupted');
  const start = performance.now();
  return new Promise((resolveRequest, reject) => {
    const call = https.get({
      hostname: '127.0.0.1', servername: host, port: 443, path, agent,
      headers: { Host: host, 'X-Request-Id': requestId }, timeout: 10000
    }, response => {
      const { authorized } = response.socket;
      response.resume();
      response.once('error', reject);
      response.once('end', () => {
        const latencyMs = performance.now() - start;
        try {
          assert.equal(authorized, true, 'Untrusted HTTPS connection');
          assert.equal(response.statusCode, 200, `${path} returned HTTP ${response.statusCode}`);
          assert.equal(response.headers['x-security-guard-monitored'], 'ACTIVE', 'Request missed the Gateway');
          assert.equal(response.headers['x-request-id'], requestId, 'Unexpected request ID');
          resolveRequest(latencyMs);
        } catch (error) { reject(error); }
      });
    });
    call.once('error', reject);
    call.on('timeout', () => call.destroy(new Error(`Request timed out: ${path}`)));
  });
}

async function measureBlock(mode, block, ca, dataset) {
  const agent = new https.Agent({ ca, keepAlive: true, maxSockets: 1 });
  const records = [];
  try {
    for (const [index, route] of routes.entries()) {
      await request(agent, route, `warm-${runId}-${block}-${index}`);
      await delay(pauseMs);
    }
    const workload = dataset
      ? dataset.profiles[blockProfiles[block - 1]]
      : Array.from({ length: rounds }, (_, round) =>
        routes.map(route => ({ round, route, label: 'benign' }))).flat();
    for (const [index, row] of workload.entries()) {
      const requestId = `${runId}-${block}-${index}`;
      const latencyMs = await request(agent, row.route, requestId);
      records.push({ ...row, requestId, mode, block, latencyMs });
      await delay(pauseMs);
    }
  } finally { agent.destroy(); }
  return records;
}

function evidenceRows() {
  const owner = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_USER']);
  const database = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_DB']);
  const sql = `
    SELECT row_to_json(result)
    FROM (
      SELECT request_id, risk_score, rule_matches, decision, ml_mode, ml_anomaly_score,
             processing_time_ms,
             COALESCE((evidence -> 'mlInference' ->> 'isAnomaly')::boolean, false) AS ml_flagged
      FROM detection_evidence
      WHERE website_id = 'nopcommerce_benchmark' AND request_id LIKE :'run_id' || '-%'
    ) AS result;
  `;
  return compose(['exec', '-T', 'database', 'psql', '-X', '-Aqt', '-v', 'ON_ERROR_STOP=1',
    '-U', owner, '-d', database, '-v', `run_id=${runId}`], sql)
    .split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
}

function collectEvidence(samples) {
  const rows = evidenceRows();
  const evidence = new Map(rows.map(row => [row.request_id, row]));
  assert.equal(rows.length, samples.length, 'Unexpected number of scoring records');
  assert.equal(evidence.size, samples.length, 'Duplicate request IDs in scoring records');
  return samples.map(sample => {
    const match = evidence.get(sample.requestId);
    assert.ok(match, `Missing scoring record for ${sample.requestId}`);
    assert.equal(match.ml_mode, sample.mode, `Mode mismatch for ${sample.requestId}`);
    assert.ok(['ALLOW', 'MONITOR'].includes(match.decision), 'Unexpected decision for MONITOR_ONLY');
    if (sample.mode === 'shadow') {
      assert.ok(match.ml_anomaly_score > 0, `Missing ML score for ${sample.requestId}`);
    }
    return { ...sample, scoring: match };
  });
}

function p95(values) {
  assert.ok(values.length > 0, 'Cannot measure an empty sample');
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(0.95 * sorted.length) - 1];
}

function summarize(samples) {
  const positives = samples.filter(row => row.label === 'anomaly');
  const benign = samples.filter(row => row.label === 'benign');
  const alerted = row => row.scoring.decision === 'MONITOR';
  const truePositives = positives.filter(alerted).length;
  const falseAlerts = benign.filter(alerted).length;
  return {
    requests: samples.length,
    positives: positives.length,
    benign: benign.length,
    truePositives,
    falseNegatives: positives.length - truePositives,
    recallPct: positives.length ? 100 * truePositives / positives.length : null,
    falseAlerts,
    trueNegatives: benign.length - falseAlerts,
    falseAlertRatePct: benign.length ? 100 * falseAlerts / benign.length : null,
    mlFlaggedPositives: positives.filter(row => row.scoring.ml_flagged === true).length,
    clientP95Ms: Number(p95(samples.map(row => row.latencyMs)).toFixed(2)),
    decisionP95Ms: Number(p95(samples.map(row => row.scoring.processing_time_ms)).toFixed(2))
  };
}

async function main() {
  const args = process.argv.slice(2);
  const dataset = args.includes('--labeled') ? loadLabeledDataset() : null;
  const output = resolve(args.find(arg => arg !== '--labeled') || `reports/benchmark/${runId}.json`);
  if (existsSync(output)) throw new Error(`Output file already exists: ${output}`);
  mkdirSync(dirname(output), { recursive: true });
  const ca = readFileSync(resolve(project, 'config/secrets/caddy-root.crt'));
  checkPublishedPorts();
  const original = waitForEngine();
  assert.ok(original.ml_model_loaded, 'Isolation Forest model is unavailable');
  const startedAt = new Date().toISOString();
  const samples = [];
  const blockStats = [];
  let currentMode;
  let records;
  try {
    for (const [index, mode] of blocks.entries()) {
      if (interrupted) throw new Error('Benchmark interrupted');
      console.log(`Block ${index + 1}/${blocks.length}: ${mode}`);
      currentMode = mode;
      const status = setMode(mode);
      assert.equal(status.ml_model_loaded, true, 'Isolation Forest failed to load');
      assert.equal(status.ml_model_version, original.ml_model_version, 'Unexpected model version change');
      samples.push(...await measureBlock(mode, index + 1, ca, dataset));
    }
    records = collectEvidence(samples);
    for (const [index, mode] of blocks.entries()) {
      blockStats.push({ block: index + 1, mode, ...summarize(records.filter(row => row.block === index + 1)) });
    }
  } finally {
    if (currentMode !== undefined) {
      const restored = setMode(original.ml_mode);
      assert.equal(restored.ml_mode, original.ml_mode, 'Failed to restore original ML mode');
      console.log(`Restored ${original.ml_mode} mode`);
    }
  }
  checkPublishedPorts();
  const disabled = summarize(records.filter(row => row.mode === 'disabled'));
  const shadow = summarize(records.filter(row => row.mode === 'shadow'));
  const report = {
    runId, startedAt, finishedAt: new Date().toISOString(), websiteId: 'nopcommerce_benchmark',
    routing: 'trusted TLS through Security Guard Gateway', publishedPort: '127.0.0.1:443/tcp',
    label: dataset ? 'benign and synthetic search anomalies' : 'benign',
    monitoringMode: 'MONITOR_ONLY', modelVersion: original.ml_model_version,
    ...(dataset && { dataset: { path: datasetPath, sha256: dataset.sha256, blockProfiles } }),
    restoredMode: original.ml_mode,
    protocol: { blocks, routes, roundsPerBlock: dataset ? 1 : rounds, warmupRequestsPerBlock: routes.length, pauseMs,
      clientLatency: 'HTTPS GET until full response body is read', percentile: 'nearest rank' },
    summary: {
      disabled, shadow,
      ...(dataset && { byScenario: Object.fromEntries(['long_query', 'repeated_keyword', 'synthetic_token'].map(scenario =>
        [scenario, Object.fromEntries(['disabled', 'shadow'].map(mode =>
          [mode, summarize(records.filter(row => row.scenario === scenario && row.mode === mode))]))])) }),
      shadowMinusDisabled: {
        ...(dataset && { recallPercentagePoints: Number((shadow.recallPct - disabled.recallPct).toFixed(2)) }),
        falseAlertRatePercentagePoints: Number((shadow.falseAlertRatePct - disabled.falseAlertRatePct).toFixed(2)),
        clientP95Ms: Number((shadow.clientP95Ms - disabled.clientP95Ms).toFixed(2)),
        decisionP95Ms: Number((shadow.decisionP95Ms - disabled.decisionP95Ms).toFixed(2))
      }
    },
    blockStats,
    records
  };
  writeFileSync(output, JSON.stringify(report, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
  console.log(JSON.stringify(report.summary, null, 2));
  console.log(`Saved: ${output}`);
}

main().catch(error => {
  console.error(error.message);
  process.exitCode ||= 1;
});
