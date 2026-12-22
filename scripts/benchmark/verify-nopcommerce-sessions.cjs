const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const https = require('node:https');
const { resolve } = require('node:path');
const { setTimeout: wait } = require('node:timers/promises');
const { compose, checkPublishedPorts, project } = require('./verify-nopcommerce.cjs');

const host = 'nopcommerce.localhost';
const ca = readFileSync(resolve(project, 'config/secrets/caddy-root.crt'));
const product = '/build-your-own-computer';
const runId = `catalog-demo-${randomUUID()}`;

function request(path, requestId, cookie) {
  return new Promise((resolveRequest, reject) => {
    const req = https.get({
      hostname: '127.0.0.1', servername: host, port: 443, path, ca, timeout: 10000,
      headers: { Host: host, 'X-Request-Id': requestId, ...(cookie && { Cookie: cookie }) }
    }, res => {
      res.resume();
      res.once('error', reject);
      res.once('end', () => {
        try {
          assert.equal(res.statusCode, 200, `Unexpected upstream status for ${path}`);
          assert.equal(res.headers['x-security-guard-monitored'], 'ACTIVE');
          assert.equal(res.headers['x-request-id'], requestId);
          const marker = (res.headers['set-cookie'] || []).find(value => value.startsWith('__Host-sg-nop-session='));
          if (marker) assert.match(marker, /; Secure; HttpOnly; SameSite=Lax/);
          resolveRequest(marker?.split(';')[0] || cookie);
        } catch (error) { reject(error); }
      });
    });
    req.once('error', reject);
    req.on('timeout', () => req.destroy(new Error('Gateway request timed out')));
  });
}

async function visit(name, terms) {
  let cookie;
  const paths = [...terms.map(term => `/search?q=${encodeURIComponent(term)}`), product];
  for (const [index, path] of paths.entries()) {
    cookie = await request(path, `${runId}-${name}-${index + 1}`, cookie);
    assert.ok(cookie, 'Gateway session cookie is missing');
  }
  return paths.length;
}

async function main() {
  checkPublishedPorts();
  const owner = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_USER']);
  const database = compose(['exec', '-T', 'database', 'printenv', 'POSTGRES_DB']);
  const sql = `
    SELECT row_to_json(result)
    FROM (
      SELECT request_id, session_id, operation_type, decision,
             evidence -> 'sessionBehavior' AS behavior
      FROM detection_evidence
      WHERE website_id = 'nopcommerce_benchmark' AND request_id LIKE :'run' || '-%'
      ORDER BY id
    ) AS result;
  `;
  const normalCount = await visit('normal', ['computer']);
  const anomalyCount = await visit('anomaly', ['computer', 'Desktop', ' COMPUTER ', 'desktop']);
  let records = [];
  for (let attempt = 0; attempt < 10; attempt++) {
    const output = compose(['exec', '-T', 'database', 'psql', '-X', '-Aqt',
      '-v', 'ON_ERROR_STOP=1', '-U', owner, '-d', database, '-v', `run=${runId}`], sql);
    records = output.split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
    if (records.filter(event => event.operation_type === 'product_view').length === 2) break;
    await wait(500);
  }

  const summarize = (name, count, decision) => {
    const timeline = records.filter(event => event.request_id.startsWith(`${runId}-${name}-`));
    assert.equal(timeline.length, count);
    const session = timeline[0].session_id;
    assert.match(session, /^[0-9a-f]{64}$/);
    assert.ok(timeline.every(event => event.session_id === session), 'Requests split across sessions');
    assert.ok(timeline.slice(0, -1).every(event => event.operation_type === 'search' && event.decision === 'ALLOW'));
    const last = timeline.at(-1);
    assert.equal(last.operation_type, 'product_view');
    assert.equal(last.decision, decision);
    assert.equal(last.behavior.searches, count - 1);
    assert.equal(last.behavior.alerted, decision === 'MONITOR');
    return { session, steps: timeline.map(event => event.operation_type), decision, reason: last.behavior.reason };
  };

  const normal = summarize('normal', normalCount, 'ALLOW');
  const anomaly = summarize('anomaly', anomalyCount, 'MONITOR');
  assert.notEqual(normal.session, anomaly.session);
  console.log(JSON.stringify({ runId, normal, anomaly, publishedPort: '127.0.0.1:443/tcp' }, null, 2));
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
