const { v4: uuidv4 } = require('crypto');
const http = require('http');
const https = require('https');
const db = require('../services/database');
const registry = require('../services/websiteRegistry');
const policyEngine = require('../services/policyEngine');
const detectionClient = require('../services/detectionClient');
const alertStream = require('../services/alertStream');
const { parseIngestionLogs } = require('../services/logParser');
const { validateExternalUrl } = require('../services/ssrfValidator');

const SENSITIVE_KEYS = new Set([
  'password', 'pass', 'pwd', 'token', 'access_token', 'refresh_token',
  'secret', 'api_key', 'apikey', 'authorization', 'cookie', 'credit_card',
  'card_number', 'cvv', 'cvc', 'ssn'
]);

/**
 * Redacts sensitive fields from objects or query strings
 */
function redactObject(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  const cleaned = Array.isArray(obj) ? [] : {};
  for (const [k, v] of Object.entries(obj)) {
    if (SENSITIVE_KEYS.has(k.toLowerCase())) {
      cleaned[k] = '[REDACTED]';
    } else if (typeof v === 'object' && v !== null) {
      cleaned[k] = redactObject(v);
    } else {
      cleaned[k] = v;
    }
  }
  return cleaned;
}

/**
 * Redacts sensitive query parameters from a URL path
 */
function redactUrlQuery(urlPath) {
  if (!urlPath || typeof urlPath !== 'string') return '/';
  try {
    const parts = urlPath.split('?');
    if (parts.length < 2) return urlPath;
    const [pathPart, queryPart] = parts;
    const params = new URLSearchParams(queryPart);
    for (const key of params.keys()) {
      if (SENSITIVE_KEYS.has(key.toLowerCase())) {
        params.set(key, '[REDACTED]');
      }
    }
    return `${pathPart}?${decodeURIComponent(params.toString())}`;
  } catch {
    return urlPath;
  }
}

// In-memory deduplication cache for event IDs to prevent duplicate processing
const eventDedupCache = new Map();
const EVENT_DEDUP_WINDOW_MS = 60000;

class MonitoringController {
  /**
   * Evaluates an enforcement decision for a pending request
   * POST /api/monitoring/decision
   */
  async makeDecision(req, res) {
    const { website_id, websiteId, request_id, requestId, ip, method, path, headers, query, body } = req.body || {};
    const targetWebsiteId = websiteId || website_id;

    if (!targetWebsiteId) {
      return res.status(400).json({
        status: 'error',
        error: 'Bad Request',
        message: 'Missing required field: website_id'
      });
    }

    const sessionId = req.agent?.type === 'GATEWAY_CORE' && targetWebsiteId === 'nopcommerce_benchmark' &&
      typeof req.body?.session_id === 'string' && /^[a-f0-9]{64}$/.test(req.body.session_id)
      ? req.body.session_id : null;
    try {
      const decision = await policyEngine.evaluateDecision({
        sessionId,
        operationType: sessionId && req.body.operation_type === 'search' ? 'search' : null,
        catalogKeywordId: sessionId && req.body.operation_type === 'search' &&
          typeof req.body.catalog_keyword_id === 'string' && /^[a-f0-9]{64}$/.test(req.body.catalog_keyword_id)
          ? req.body.catalog_keyword_id : null,
        websiteId: targetWebsiteId,
        requestId: requestId || request_id,
        ip: ip || req.ip || '127.0.0.1',
        method: (method || 'GET').toUpperCase(),
        path: path || '/',
        headers: redactObject(headers || {}),
        query: query || {},
        body: redactObject(body)
      });

      return res.status(200).json({
        status: 'success',
        decision: decision
      });
    } catch (err) {
      console.error('[DECISION ERROR]', err.message);
      // Fail-open for demo if decision crashes
      return res.status(200).json({
        status: 'success',
        decision: {
          action: 'ALLOW',
          statusCode: 200,
          reason: 'Emergency fail-open on decision error: ' + err.message,
          mode: 'MONITOR_ONLY',
          degraded: true
        }
      });
    }
  }

  /**
   * Ingests telemetry event from Monitoring Gateway or authorized agents
   * POST /api/ingest/events
   */
  async ingestEvents(req, res) {
    const body = req.body;
    if (!body || typeof body !== 'object') {
      return res.status(400).json({
        status: 'error',
        error: 'Bad Request',
        message: 'Payload must be a valid JSON object'
      });
    }

    // Required fields validation
    const eventId = body.event_id || body.eventId;
    const sourceId = body.source_id || body.sourceId || body.website_id || body.websiteId;
    const method = body.method;
    const path = body.path || body.url;

    if (!eventId || typeof eventId !== 'string') {
      return res.status(400).json({ status: 'error', error: 'Bad Request', message: 'Missing or invalid event_id' });
    }
    if (!sourceId || typeof sourceId !== 'string') {
      return res.status(400).json({ status: 'error', error: 'Bad Request', message: 'Missing or invalid source_id' });
    }
    if (!method || typeof method !== 'string') {
      return res.status(400).json({ status: 'error', error: 'Bad Request', message: 'Missing or invalid method' });
    }
    if (!path || typeof path !== 'string') {
      return res.status(400).json({ status: 'error', error: 'Bad Request', message: 'Missing or invalid path' });
    }

    // Deduplication check
    const now = Date.now();
    if (eventDedupCache.has(eventId)) {
      return res.status(409).json({
        status: 'error',
        error: 'Conflict',
        message: `Duplicate event submission rejected: ${eventId}`
      });
    }
    eventDedupCache.set(eventId, now);

    // Clean old dedup entries periodically
    if (eventDedupCache.size > 2000) {
      for (const [k, v] of eventDedupCache.entries()) {
        if (now - v > EVENT_DEDUP_WINDOW_MS) eventDedupCache.delete(k);
      }
    }

    // Verify website is registered
    const website = await registry.getWebsite(sourceId);
    if (!website) {
      return res.status(404).json({
        status: 'error',
        error: 'Not Found',
        message: `Unregistered website source_id: '${sourceId}'`
      });
    }

    const safeUrl = redactUrlQuery(path);
    const sourceIp = body.source_ip || body.ip || '127.0.0.1';
    const statusCode = parseInt(body.status_code || body.statusCode || 200, 10);
    const responseTime = parseFloat(body.response_time_ms || body.responseTime || 0);
    const userAgent = String(body.user_agent || body.userAgent || 'unknown').slice(0, 500);
    const isBlocked = body.blocked === true;
    const blockReason = body.block_reason || body.reason || null;

    // 1. Insert into PostgreSQL request_logs with website attribution
    const logEntry = {
      requestId: typeof body.request_id === 'string' ? body.request_id.slice(0, 128) : null,
      timestamp: body.timestamp || new Date().toISOString(),
      ip: sourceIp,
      method: method.toUpperCase(),
      url: safeUrl,
      statusCode: statusCode,
      userAgent: userAgent,
      responseTime: responseTime,
      websiteId: website.websiteId,
      blocked: isBlocked,
      blockReason: blockReason
    };

    let logId = null;
    try {
      const dbResult = await db.insertRequestLog(logEntry);
      if (dbResult && dbResult.id) logId = dbResult.id;
    } catch (err) {
      console.warn('[INGEST DB WARN]', err.message);
    }

    if (req.agent?.type === 'GATEWAY_CORE' && website.websiteId === 'nopcommerce_benchmark' &&
        body.operation_type === 'product_view' && statusCode === 200 &&
        typeof body.session_id === 'string' && /^[a-f0-9]{64}$/.test(body.session_id) &&
        typeof body.request_id === 'string' && website.monitoringMode === 'MONITOR_ONLY') {
      try {
        const productId = typeof body.catalog_product_id === 'string' && /^[a-f0-9]{64}$/.test(body.catalog_product_id)
          ? body.catalog_product_id : null;
        await db.recordCatalogProductView(website.websiteId, body.session_id, body.request_id, logId, productId);
      } catch (error) {
        console.warn('[SESSION EVIDENCE]', error.message);
      }
    }

    // 2. Update website telemetry and health status in background
    const nativeDvwaEvent = website.websiteId === 'dvwa_kali_lab' && logId && logEntry.requestId &&
      req.agent?.type === 'GATEWAY_CORE' && /^\/vulnerabilities\/brute(?:\/index\.php|\/)?$/.test(safeUrl);
    if (nativeDvwaEvent && (body.dvwa_fifth_failure === true && !isBlocked ||
        isBlocked && typeof body.dvwa_trigger_id === 'string' && /^gw-[\w-]{1,100}$/.test(body.dvwa_trigger_id))) {
      const trigger = isBlocked ? body.dvwa_trigger_id : logEntry.requestId;
      const reason = isBlocked ? blockReason : 'DVWA High xác nhận 5 lần xác thực thất bại từ cùng nguồn trong 5 phút.';
      const event = { triggerRequestId: trigger, failureCount: 5, windowSeconds: 300,
        ruleDetections: [{ type: 'BRUTE_FORCE', ruleId: 'RULE-BF-001', severity: 'HIGH', score: 70, reason }] };
      if (isBlocked) {
        await db.insertDetectionEvidence({ ...logEntry, requestLogId: logId, ruleMatches: ['RULE-BF-001'],
          ruleSeverity: 'HIGH', riskScore: 70, decision: 'BLOCK', decisionReason: reason, evidence: event });
        await db.insertEnforcementAudit({ websiteId: website.websiteId, requestId: logEntry.requestId,
          action: 'BLOCKED', reason, clientIp: sourceIp, targetPath: safeUrl, matchedRule: 'RULE-BF-001' });
      } else {
        await db.attachDvwaFailure(logEntry.requestId, logId, reason, event);
        const alert = { websiteId: website.websiteId, requestLogId: logId, sourceIp,
          targetUrl: safeUrl, method: logEntry.method, description: reason, alertType: 'BRUTE_FORCE',
          severity: 'HIGH', riskScore: 70, details: { requestId: trigger, statusCode, ...event } };
        const saved = await db.insertSecurityAlert(alert);
        if (saved.success) alertStream.broadcast('alert_created', { ...alert, id: saved.id });
      }
    }
    db.updateWebsiteLastEvent(website.websiteId).catch(() => {});
    db.updateWebsiteHealth(website.websiteId, 'HEALTHY', 'Active agent telemetry received').catch(() => {});

    // 3. Forward to Detection Pipeline if request was forwarded (not blocked)
    if (isBlocked && logId && logEntry.requestId && req.agent?.type === 'GATEWAY_CORE' &&
        ['juice_kali_lab', 'dvwa_kali_lab'].includes(website.websiteId)) {
      const [proof] = await db.getRecentDetectionEvidence({ websiteId: website.websiteId,
        requestId: logEntry.requestId, decision: 'BLOCK', limit: 1 });
      if (proof) {
        const alert = { timestamp: logEntry.timestamp, websiteId: website.websiteId,
          requestLogId: logId, alertType: proof.evidence?.ruleDetections?.[0]?.type || 'GATEWAY_BLOCK',
          method: logEntry.method, sourceIp, targetUrl: safeUrl, severity: proof.ruleSeverity,
          riskScore: proof.riskScore, description: proof.decisionReason,
          details: { requestId: logEntry.requestId, rules: proof.ruleMatches, statusCode } };
        const saved = await db.insertSecurityAlert(alert);
        if (saved.success) alertStream.broadcast('alert_created', { ...alert, id: saved.id });
      }
    }
    if (!isBlocked) {
      detectionClient.forwardLog({
        ...logEntry,
        id: logId,
        websiteId: website.websiteId
      }).catch(() => {});
    }

    // 4. Broadcast real-time SSE event for dashboard
    alertStream.broadcast('website_event', {
      eventId,
      requestId: body.request_id || body.requestId,
      websiteId: website.websiteId,
      websiteName: website.name,
      method: logEntry.method,
      url: safeUrl,
      statusCode: statusCode,
      sourceIp: sourceIp,
      blocked: isBlocked,
      blockReason: blockReason,
      timestamp: logEntry.timestamp
    });

    return res.status(201).json({
      status: 'success',
      message: 'Event ingested successfully',
      event_id: eventId,
      log_id: logId
    });
  }

  /**
   * Passive log ingestion (Combined / Common / JSON lines)
   * POST /api/ingest/logs
   */
  async ingestLogs(req, res) {
    const websiteId = req.headers['x-website-id'] || req.query.website_id || req.body?.websiteId;
    if (!websiteId) {
      return res.status(400).json({
        status: 'error',
        error: 'Bad Request',
        message: 'Missing required header X-Website-Id or parameter website_id'
      });
    }

    const website = await registry.getWebsite(websiteId);
    if (!website) {
      return res.status(404).json({
        status: 'error',
        error: 'Not Found',
        message: `Website '${websiteId}' is not registered`
      });
    }

    const rawData = typeof req.body === 'string' ? req.body : (req.body?.logs || req.body);
    const parsedResult = parseIngestionLogs(rawData, website.websiteId, { maxEntries: 1000 });

    if (parsedResult.parsedCount === 0 && parsedResult.totalReceived > 0) {
      return res.status(400).json({
        status: 'error',
        error: 'Unparseable logs',
        message: 'Could not parse any log lines. Ensure format is Nginx Combined, Apache Common, or JSON Lines.',
        details: parsedResult.errors
      });
    }

    // Insert entries into request_logs & forward to detection engine
    let insertedCount = 0;
    for (const entry of parsedResult.entries) {
      try {
        const dbRes = await db.insertRequestLog(entry);
        if (!dbRes?.success) continue;
        insertedCount++;
        // Preserve the order of observations within each imported batch.
        await detectionClient.forwardLog({
          ...entry,
          id: dbRes?.id,
          websiteId: website.websiteId
        }).catch(() => {});
      } catch (err) {
        console.warn('[LOG INGEST DB WARN]', err.message);
      }
    }

    // Update telemetry timestamp & health
    await db.updateWebsiteLastEvent(website.websiteId);
    await db.updateWebsiteHealth(website.websiteId, 'HEALTHY', `Ingested ${insertedCount} log entries passively`);

    // Broadcast SSE update for dashboard
    alertStream.broadcast('website_logs_ingested', {
      websiteId: website.websiteId,
      websiteName: website.name,
      ingestedCount: insertedCount,
      timestamp: new Date().toISOString()
    });

    return res.status(200).json({
      status: 'success',
      websiteId: website.websiteId,
      totalReceived: parsedResult.totalReceived,
      parsedCount: parsedResult.parsedCount,
      insertedCount,
      duplicatesSkipped: parsedResult.duplicatesSkipped,
      errorCount: parsedResult.errorCount,
      errors: parsedResult.errors
    });
  }

  /**
   * Lists registered websites (ANALYST / ADMIN)
   * GET /api/websites
   */
  async listWebsites(req, res) {
    try {
      const websites = await registry.getWebsites(true);
      return res.status(200).json({ status: 'success', websites });
    } catch (err) {
      return res.status(500).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Registers an external website with instructions & credentials (ADMIN only)
   * POST /api/websites/external
   */
  async registerExternalWebsite(req, res) {
    const { 
      websiteId, 
      name, 
      domain, 
      integrationMethod = 'REVERSE_PROXY', 
      upstreamUrl, 
      monitoringMode = 'MONITOR_ONLY', 
      description 
    } = req.body || {};

    try {
      const result = await registry.registerExternalWebsite({
        websiteId,
        name,
        domain,
        integrationMethod,
        upstreamUrl,
        monitoringMode,
        description
      });

      alertStream.broadcast('website_registered', result.website);

      return res.status(201).json({
        status: 'success',
        message: 'External website registered successfully',
        website: result.website,
        plaintextSecret: result.plaintextSecret,
        instructions: result.instructions
      });
    } catch (err) {
      return res.status(400).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Rotates credentials for a website (ADMIN only)
   * POST /api/websites/:id/rotate-secret
   */
  async rotateSecret(req, res) {
    const { id } = req.params;
    try {
      const result = await registry.rotateAgentSecret(id);
      return res.status(200).json({
        status: 'success',
        message: 'Agent credentials rotated successfully',
        websiteId: result.websiteId,
        plaintextSecret: result.plaintextSecret,
        instructions: result.instructions
      });
    } catch (err) {
      return res.status(400).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Verifies connectivity and health diagnostics for a website
   * POST /api/websites/:id/verify
   */
  async verifyWebsiteHealth(req, res) {
    const { id } = req.params;
    try {
      const site = await db.getWebsiteById(id);
      if (!site) {
        return res.status(404).json({ status: 'error', error: `Website '${id}' not found` });
      }

      let healthStatus = 'UNKNOWN';
      let diagnostic = '';

      if (site.integrationMethod === 'REVERSE_PROXY') {
        if (!site.upstreamUrl) {
          healthStatus = 'UNHEALTHY';
          diagnostic = 'Missing upstream URL configuration';
        } else {
          // SSRF validation
          const allowPrivate = !site.isExternal || process.env.ALLOW_PRIVATE_UPSTREAMS === 'true';
          const ssrf = await validateExternalUrl(site.upstreamUrl, { allowPrivate });
          if (!ssrf.valid) {
            healthStatus = 'UNHEALTHY';
            diagnostic = `SSRF Check Blocked: ${ssrf.error}`;
          } else {
            // Probe reachability with HEAD / GET with 3s timeout
            const startTime = Date.now();
            try {
              const probeResult = await new Promise((resolve, reject) => {
                const parsed = new URL(site.upstreamUrl);
                const client = parsed.protocol === 'https:' ? https : http;
                const reqProbe = client.request(parsed, {
                  method: 'HEAD',
                  timeout: 3000,
                  headers: { 'User-Agent': 'SecurityGuard-HealthCheck/1.0' }
                }, (resp) => {
                  resolve({ statusCode: resp.statusCode, elapsedMs: Date.now() - startTime });
                });
                reqProbe.on('timeout', () => {
                  reqProbe.destroy();
                  reject(new Error('Connection timed out after 3000ms'));
                });
                reqProbe.on('error', (err) => reject(err));
                reqProbe.end();
              });

              healthStatus = 'HEALTHY';
              diagnostic = `Reachable: HTTP ${probeResult.statusCode} received in ${probeResult.elapsedMs}ms (${ssrf.resolvedIps.join(', ')})`;
            } catch (probeErr) {
              healthStatus = 'UNHEALTHY';
              diagnostic = `Connection failed: ${probeErr.message}`;
            }
          }
        }
      } else {
        // APPLICATION_AGENT or LOG_INGESTION
        if (site.lastEventAt) {
          const lastEventTime = new Date(site.lastEventAt).getTime();
          const ageMinutes = Math.round((Date.now() - lastEventTime) / 60000);
          if (ageMinutes <= 15) {
            healthStatus = 'HEALTHY';
            diagnostic = `Active telemetry stream. Last event received ${ageMinutes}m ago.`;
          } else {
            healthStatus = 'DEGRADED';
            diagnostic = `Stale telemetry stream. Last event received ${ageMinutes}m ago (${site.lastEventAt}).`;
          }
        } else {
          healthStatus = 'UNKNOWN';
          diagnostic = `No telemetry events or logs received yet. Follow integration instructions to configure agent or log shipper.`;
        }
      }

      await db.updateWebsiteHealth(site.websiteId, healthStatus, diagnostic);
      const updatedSite = await db.getWebsiteById(id);

      return res.status(200).json({
        status: 'success',
        websiteId: site.websiteId,
        healthStatus,
        diagnostic,
        lastHealthCheck: updatedSite?.lastHealthCheck || new Date().toISOString()
      });
    } catch (err) {
      return res.status(500).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Registers a new website (ADMIN only - legacy / internal)
   * POST /api/websites
   */
  async registerWebsite(req, res) {
    const { websiteId, name, upstreamUrl, monitoringMode, description } = req.body || {};
    try {
      const created = await registry.registerWebsite({
        websiteId,
        name,
        upstreamUrl,
        monitoringMode,
        description
      });
      return res.status(201).json({ status: 'success', website: created });
    } catch (err) {
      return res.status(400).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Updates website mode or upstream (ADMIN only)
   * PATCH /api/websites/:id
   */
  async updateWebsite(req, res) {
    const { id } = req.params;
    const { monitoringMode, upstreamUrl, isActive, domain } = req.body || {};
    try {
      let updated = null;
      if (monitoringMode) {
        updated = await registry.setMonitoringMode(id, monitoringMode);
      }
      if (upstreamUrl) {
        updated = await registry.setUpstreamUrl(id, upstreamUrl);
      }
      if (isActive !== undefined) {
        updated = await db.updateWebsiteStatus(id, isActive);
      }

      if (!updated) {
        return res.status(404).json({ status: 'error', error: `Website '${id}' not found` });
      }

      alertStream.broadcast('website_updated', updated);
      return res.status(200).json({ status: 'success', website: updated });
    } catch (err) {
      return res.status(400).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Lists policies for a website
   * GET /api/websites/:id/policies
   */
  async listPolicies(req, res) {
    const { id } = req.params;
    try {
      const policies = await db.getPoliciesByWebsite(id);
      return res.status(200).json({ status: 'success', websiteId: id, policies });
    } catch (err) {
      return res.status(500).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Creates an enforcement policy (ADMIN only)
   * POST /api/websites/:id/policies
   */
  async createPolicy(req, res) {
    const { id } = req.params;
    const { policyType, matchCriteria, action, reason, expiresAt } = req.body || {};

    if (!policyType || !matchCriteria || !reason) {
      return res.status(400).json({
        status: 'error',
        error: 'Missing required policy fields: policyType, matchCriteria, reason'
      });
    }

    try {
      const policy = await db.createPolicy({
        websiteId: id,
        policyType,
        matchCriteria,
        action: action || 'BLOCK',
        reason,
        expiresAt
      });
      alertStream.broadcast('policy_created', policy);
      return res.status(201).json({ status: 'success', policy });
    } catch (err) {
      return res.status(400).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Deletes an enforcement policy (ADMIN only)
   * DELETE /api/websites/:id/policies/:policyId
   */
  async deletePolicy(req, res) {
    const { policyId } = req.params;
    try {
      const deleted = await db.deletePolicy(policyId);
      if (!deleted) {
        return res.status(404).json({ status: 'error', error: 'Policy not found' });
      }
      alertStream.broadcast('policy_deleted', { policyId });
      return res.status(200).json({ status: 'success', message: `Policy #${policyId} deleted` });
    } catch (err) {
      return res.status(500).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Lists enforcement audit logs (ANALYST / ADMIN)
   * GET /api/websites/audit
   */
  async listAudit(req, res) {
    const { websiteId, limit } = req.query;
    try {
      const audits = await db.getRecentEnforcementAudits({
        limit: parseInt(limit, 10) || 50,
        websiteId: websiteId || null
      });
      return res.status(200).json({ status: 'success', count: audits.length, audits });
    } catch (err) {
      return res.status(500).json({ status: 'error', error: err.message });
    }
  }

  /**
   * Lists adaptive detection evidence logs (ANALYST / ADMIN)
   * GET /api/monitoring/evidence
   */
  async listEvidence(req, res) {
    const { websiteId, decision, limit, flow, sessionId, requestId } = req.query;
    if (requestId !== undefined && (typeof requestId !== 'string' || requestId.length > 128)) {
      return res.status(400).json({ status: 'error', message: 'Invalid request ID' });
    }
    const catalogFlow = flow === 'nopcommerce';
    if (sessionId !== undefined && (!catalogFlow || typeof sessionId !== 'string' || !/^[a-f0-9]{64}$/.test(sessionId))) {
      return res.status(400).json({ status: 'error', message: 'Invalid catalog session ID' });
    }
    try {
      const records = await db.getRecentDetectionEvidence({
        limit: parseInt(limit, 10) || 50,
        websiteId: catalogFlow ? 'nopcommerce_benchmark' : websiteId || null,
        decision: decision || null,
        catalogFlow,
        requestId,
        sessionId
      });
      return res.status(200).json({ status: 'success', count: records.length, evidence: records });
    } catch (err) {
      return res.status(500).json({ status: 'error', error: err.message });
    }
  }
}

module.exports = new MonitoringController();
