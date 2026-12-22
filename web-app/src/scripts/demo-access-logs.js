// Run inside web-app. All samples go to the local log ingestion API.
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const db = require('../services/database');
const { readSecret } = require('../utils/readSecret');

const site = 'research_access_logs';
const cases = {
  brute: { type: 'BRUTE_FORCE', rule: 'RULE-BF-001', count: 5, method: 'POST', status: 401, path: '/login' },
  sql: { type: 'SQL_INJECTION', rule: 'RULE-SQLI-001', path: '/search?q=information_schema.' },
  xss: { type: 'XSS', rule: 'RULE-XSS-001', path: '/search?q=%3C%2Fscript%3E' },
  traffic: { type: 'ABNORMAL_TRAFFIC', rule: 'RULE-TRAFFIC-001', count: 101, path: '/catalog' }
};

async function run(name) {
  const sample = cases[name];
  const runId = 'log-' + name + '-' + randomUUID().slice(0, 8);
  const ip = '2001:db8::' + randomBytes(6).toString('hex').match(/.{4}/g).join(':');
  const count = sample.count || 1;
  const start = Date.now() - count * 200;
  // Traffic uses records 1..100 as its below-threshold control.
  const logs = Array.from({ length: count + (name === 'traffic' ? 0 : 1) }, (_, i) => {
    const control = i === 0 && name !== 'traffic';
    return { request_id: runId + '-' + (i + 1), ip, timestamp: new Date(start + i * 200).toISOString(),
      method: sample.method || 'GET', statusCode: control ? 200 : sample.status || 200,
      url: control && !sample.method ? '/search?q=computer' : sample.path,
      userAgent: 'SecurityGuard-Log-Replay/' + runId };
  });
  const response = await fetch('http://127.0.0.1:3000/api/ingest/logs', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Website-Id': site,
      'X-Gateway-Secret': readSecret('GATEWAY_SHARED_SECRET') }, body: JSON.stringify({ logs })
  });
  assert.equal(response.status, 200, 'Local log import failed');
  assert.equal((await response.json()).insertedCount, logs.length);
  const { rows } = await db.pool.query(
    'SELECT a.id, a.severity, a.risk_score, a.details, l.request_id FROM security_alerts a JOIN request_logs l ON l.id=a.request_log_id WHERE a.website_id=$1 AND l.user_agent=$2',
    [site, logs[0].userAgent]);
  const hits = rows.filter(row => row.details.detections.some(d => d.rule_id === sample.rule));
  assert.equal(hits.length, 1, 'Expected one matching rule alert including controls: ' + runId);
  assert.equal(hits[0].request_id, logs.at(-1).request_id);
  console.log(name, sample.rule, 'Alert #' + hits[0].id, hits[0].request_id, hits[0].severity, hits[0].risk_score);
}

async function main() {
  const name = process.argv[2] || 'all';
  assert.ok(name === 'all' || Object.hasOwn(cases, name), 'Choose brute, sql, xss, traffic or all');
  const health = await fetch(process.env.DETECTION_ENGINE_URL + '/health');
  assert.ok(health.ok, 'Detection engine must be available');
  await db.pool.query(`INSERT INTO monitored_websites (website_id,name,integration_method,monitoring_mode)
    VALUES ($1,'Research · Synthetic access logs','LOG_INGESTION','MONITOR_ONLY')
    ON CONFLICT (website_id) DO NOTHING`, [site]);
  const source = await db.getWebsiteById(site);
  assert.ok(source?.isActive && source.integrationMethod === 'LOG_INGESTION' && source.monitoringMode === 'MONITOR_ONLY');
  for (const group of name === 'all' ? Object.keys(cases) : [name]) await run(group);
}

main().catch(err => { console.error(err.message); process.exitCode = 1; }).finally(() => db.pool.end());
