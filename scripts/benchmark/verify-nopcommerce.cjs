const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const https = require('node:https');
const { resolve } = require('node:path');

const project = resolve(__dirname, '../..');
const composeFiles = ['compose', '-f', 'docker-compose.yml', '-f', 'docker-compose.nopcommerce.yml'];
const host = 'nopcommerce.localhost';
const site = 'nopcommerce_benchmark';

function compose(args, input, options = {}) {
  const result = spawnSync('docker', [...composeFiles, ...args], {
    cwd: project, encoding: 'utf8', input, timeout: 20000, windowsHide: true, ...options
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(result.stderr.trim() || 'Docker Compose command failed');
  return result.stdout.trim();
}

function checkPublishedPorts() {
  const output = compose(['ps', '--format', 'json']);
  const rows = output.startsWith('[') ? JSON.parse(output) : output.split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
  const required = ['edge', 'gateway', 'web-app', 'detection-engine', 'database', 'dashboard', 'nopcommerce', 'nopcommerce-database'];
  for (const service of required) {
    assert.ok(rows.some(row => row.Service === service && row.State === 'running'), `Missing running service: ${service}`);
  }
  const published = rows.flatMap(row => (row.Publishers || [])
    .filter(port => Number(port.PublishedPort) > 0)
    .map(port => [row.Service, port.URL, Number(port.PublishedPort), Number(port.TargetPort), port.Protocol]));
  assert.deepEqual(published, [['edge', '127.0.0.1', 443, 443, 'tcp']], 'Unexpected published ports');
}

function search(requestId) {
  const ca = readFileSync(resolve(project, 'config/secrets/caddy-root.crt'));
  return new Promise((resolveSearch, reject) => {
    const req = https.get({
      hostname: '127.0.0.1',
      servername: host,
      port: 443,
      path: '/search?q=computer',
      headers: { Host: host, 'X-Request-Id': requestId },
      ca,
      timeout: 10000
    }, res => {
      let html = '';
      res.setEncoding('utf8');
      res.on('error', reject);
      res.on('data', chunk => { if (html.length < 262144) html += chunk; });
      res.on('end', () => {
        try {
          assert.equal(res.statusCode, 200, `Search returned HTTP ${res.statusCode}. Check first-run installation.`);
          assert.equal(res.headers['x-request-id'], requestId);
          assert.equal(res.headers['x-security-guard-monitored'], 'ACTIVE');
          assert.match(html, /search-page/i, 'Response does not contain the nopCommerce search page');
          resolveSearch();
        } catch (error) {
          reject(error);
        }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Search request timed out')));
  });
}

function getEvidence(requestId) {
  const owner = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_USER']);
  const database = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_DB']);
  const sql = `
    SELECT row_to_json(row)
    FROM (
      SELECT request_id, website_id, timestamp, ml_mode, ml_anomaly_score,
             rule_matches, risk_score, decision, processing_time_ms
      FROM detection_evidence
      WHERE website_id = 'nopcommerce_benchmark'
        AND request_id = :'request_id'
      ORDER BY id DESC LIMIT 1
    ) AS row;
  `;
  const data = compose([
    'exec', '-T', 'database', 'psql', '-X', '-Aqt', '-v', 'ON_ERROR_STOP=1',
    '-U', owner, '-d', database, '-v', `request_id=${requestId}`
  ], sql);
  assert.ok(data, `No Gateway scoring record for ${requestId}`);
  return JSON.parse(data);
}

async function main() {
  checkPublishedPorts();
  const existingRequestId = process.argv[2];
  if (existingRequestId) {
    assert.match(existingRequestId, /^nopbench-[0-9a-f-]{36}$/i, 'Use the request ID from the nopCommerce check');
  }
  const requestId = existingRequestId || `nopbench-${randomUUID()}`;
  if (!existingRequestId) await search(requestId);
  const evidence = getEvidence(requestId);
  assert.equal(evidence.website_id, site);
  assert.ok(['ALLOW', 'MONITOR'].includes(evidence.decision), 'Unexpected result in monitor-only mode');
  const response = existingRequestId ? {} : { http_status: 200, monitored: true };
  console.log(JSON.stringify({ ...response, published_port: '127.0.0.1:443/tcp', evidence }, null, 2));
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { compose, checkPublishedPorts, project };
