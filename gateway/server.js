/**
 * SECURITY GUARD - Monitoring & Active Enforcement Gateway
 * Technology-Independent Reverse-Proxy Gateway
 * Default Port: 8080
 */

const http = require('http');
const https = require('https');
const { URL } = require('url');
const crypto = require('crypto');
const dvwaFailures = require('./dvwaFailures');
const path = require('path');

const { validateExternalUrl } = require('../web-app/src/services/ssrfValidator');
const { readSecret } = require('../web-app/src/utils/readSecret');

const PORT = parseInt(process.env.GATEWAY_PORT || '8080', 10);
const HOST = process.env.GATEWAY_HOST || '0.0.0.0';
function getWebAppUrl() { return process.env.WEB_APP_URL || 'http://127.0.0.1:3000'; }
const GATEWAY_SECRET = readSecret('GATEWAY_SHARED_SECRET');
const production = process.env.NODE_ENV === 'production';
if (production && (!GATEWAY_SECRET || GATEWAY_SECRET.length < 32)) {
  throw new Error('Configure a GATEWAY_SHARED_SECRET of at least 32 characters');
}

// Pre-approved Docker security labs (SSRF Boundary)
const APPROVED_UPSTREAMS = production ? {} : {
  'owasp_juice_shop': 'http://127.0.0.1:4101',
  'dvwa': 'http://127.0.0.1:4102'
};

const enforceLabs = new Map([
  ['juice.test', { id: 'juice_kali_lab', origin: 'http://juice-origin:3000' }],
  ['dvwa.test', { id: 'dvwa_kali_lab', origin: 'http://dvwa-origin:80' }]
]);
const reservedLabs = new Map([...enforceLabs].map(([host, lab]) => [lab.id, {host, ...lab}]));

// In-memory cache for dynamic website registry
const dynamicRegistryCache = new Map();
const domainToIdMap = new Map();
let lastRegistryFetch = 0;
const REGISTRY_CACHE_TTL_MS = 10000;

/**
 * Fetches and updates dynamic registry cache from Web App
 */
async function refreshRegistry() {
  const now = Date.now();
  if (now - lastRegistryFetch <= REGISTRY_CACHE_TTL_MS && dynamicRegistryCache.size > 0) {
    return;
  }

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 1500);
    const res = await fetch(`${getWebAppUrl()}/api/websites`, {
      headers: { 'X-Gateway-Secret': GATEWAY_SECRET || '' },
      signal: controller.signal
    }).catch(() => null);
    clearTimeout(timeoutId);

    if (res && res.ok) {
      const data = await res.json();
      if (Array.isArray(data.websites)) {
        dynamicRegistryCache.clear();
        domainToIdMap.clear();

        for (const site of data.websites) {
          dynamicRegistryCache.set(site.websiteId, site);
          if (site.domain) {
            domainToIdMap.set(site.domain.toLowerCase(), site.websiteId);
            const hostNoPort = site.domain.toLowerCase().split(':')[0];
            domainToIdMap.set(hostNoPort, site.websiteId);
          }
        }
        lastRegistryFetch = now;
      }
    }
  } catch {}
}

/**
 * Resolves upstream configuration for a website ID
 */
async function resolveUpstream(websiteId) {
  if (!websiteId) return null;
  const cleanId = String(websiteId).trim();

  // 1. Check hardcoded approved demo upstreams first
  if (APPROVED_UPSTREAMS[cleanId]) {
    return {
      websiteId: cleanId,
      upstreamUrl: APPROVED_UPSTREAMS[cleanId],
      isExternal: false,
      integrationMethod: 'REVERSE_PROXY'
    };
  }

  // 2. Check dynamic registry cache
  await refreshRegistry();
  const site = dynamicRegistryCache.get(cleanId);
  const lab = reservedLabs.get(cleanId);
  if (lab && (!site?.isActive || site.domain !== lab.host ||
      !['ENFORCE', 'MONITOR_ONLY'].includes(site.monitoringMode) || site.upstreamUrl !== lab.origin ||
      site.isExternal || site.integrationMethod !== 'REVERSE_PROXY')) return null;
  if (site && site.upstreamUrl) {
    return {
      websiteId: site.websiteId,
      upstreamUrl: site.upstreamUrl,
      isExternal: Boolean(site.isExternal),
      integrationMethod: site.integrationMethod || 'REVERSE_PROXY',
      monitoringMode: site.monitoringMode || 'MONITOR_ONLY'
    };
  }

  return null;
}

/**
 * Resolves website ID from Host header domain
 */
async function resolveWebsiteIdFromHost(hostHeader) {
  if (!hostHeader) return null;
  await refreshRegistry();
  const cleanHost = hostHeader.toLowerCase().trim();
  const siteId = domainToIdMap.get(cleanHost) || domainToIdMap.get(cleanHost.split(':')[0]);
  return siteId || null;
}

/**
 * Sends asynchronous ingestion event to Web App
 */
function sendIngestionEvent(eventData) {
  const payload = JSON.stringify(eventData);
  const options = {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(payload),
      'X-Gateway-Secret': GATEWAY_SECRET || ''
    },
    timeout: 1500
  };

  const req = http.request(`${getWebAppUrl()}/api/ingest/events`, options, (res) => {
    res.resume(); // Discard response body
  });

  req.on('error', (err) => {
    // Non-blocking telemetry warning
    console.warn('[GATEWAY TELEMETRY WARN] Failed to post event:', err.message);
  });

  req.write(payload);
  req.end();
}

/**
 * Requests an enforcement decision from Web App
 */
async function evaluateDecision(decisionData) {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 1000);

    const res = await fetch(`${getWebAppUrl()}/api/monitoring/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Gateway-Secret': GATEWAY_SECRET || ''
      },
      body: JSON.stringify(decisionData),
      signal: controller.signal
    });

    clearTimeout(timeoutId);

    if (res.ok) {
      const data = await res.json();
      return data.decision || { action: 'ALLOW', mode: 'MONITOR_ONLY' };
    }
  } catch (err) {
    console.warn('[GATEWAY DECISION TIMEOUT/ERROR]', err.message);
  }

  // Default fail-open for demo if decision service is down
  return { action: 'ALLOW', reason: 'Fail-open fallback on decision timeout', degraded: true };
}

/**
 * Main HTTP Server Request Handler
 */
const server = http.createServer(async (req, res) => {
  const startTime = Date.now();
  const requestId = req.headers['x-request-id'] || `gw-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const forwardedIp = process.env.TRUST_EDGE_PROXY === 'true' ? req.headers['x-forwarded-for'] : undefined;
  const clientIp = forwardedIp?.split(',').at(-1).trim() || req.socket.remoteAddress || '127.0.0.1';

  // 1. Gateway Health Check Endpoint
  if (req.url === '/health' || req.url === '/gateway/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({
      status: 'ONLINE',
      service: 'Security Guard Monitoring Gateway',
      port: PORT,
      approvedUpstreams: APPROVED_UPSTREAMS,
      timestamp: new Date().toISOString()
    }));
  }

  // 2. Identify Target Website & Upstream URL
  const enforceLabRequest = enforceLabs.get(req.headers.host);
  let websiteId = enforceLabRequest?.id || req.headers['x-website-id'];
  let targetPath = req.url;
  let isPathPrefixRouting = false;

  // Path Prefix Routing: /site/:website_id/*
  const prefixMatch = req.url.match(/^\/site\/([a-zA-Z0-9_-]+)(\/.*|\?.*|$)/);
  if (prefixMatch && !enforceLabRequest) {
    websiteId = prefixMatch[1];
    targetPath = prefixMatch[2] || '/';
    if (!targetPath.startsWith('/')) targetPath = '/' + targetPath;
    isPathPrefixRouting = true;
  }

  // Host Header Routing fallback
  if (!websiteId && req.headers.host) {
    websiteId = await resolveWebsiteIdFromHost(req.headers.host);
  }

  // Cookie fallback: secguard_site cookie (supports SPA static assets & AJAX requests)
  if (!websiteId && req.headers.cookie) {
    const cookieMatch = req.headers.cookie.match(/(?:^|;\s*)secguard_site=([a-zA-Z0-9_-]+)/);
    if (cookieMatch) {
      websiteId = cookieMatch[1];
      targetPath = req.url;
    }
  }

  // Referer fallback (e.g. assets or API calls loaded from /site/:website_id/)
  if (!websiteId && req.headers.referer) {
    const refMatch = req.headers.referer.match(/\/site\/([a-zA-Z0-9_-]+)/);
    if (refMatch) {
      websiteId = refMatch[1];
      targetPath = req.url;
    }
  }

  if (!websiteId) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({
      error: 'Bad Request',
      message: 'Missing website identifier. Provide header X-Website-Id, Host domain, or use path prefix /site/:website_id/*',
      hint: 'Available sites: owasp_juice_shop, dvwa'
    }));
  }

  const upstreamInfo = (reservedLabs.has(websiteId) && !enforceLabRequest)
    ? null
    : await resolveUpstream(websiteId);
  if (!upstreamInfo || !upstreamInfo.upstreamUrl) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({
      error: 'Not Found',
      message: `Unknown or unapproved website identifier '${websiteId}'`,
      hint: 'Approved sites: owasp_juice_shop, dvwa'
    }));
  }

  // Check integration method: only REVERSE_PROXY can be proxied
  if (upstreamInfo.integrationMethod && upstreamInfo.integrationMethod !== 'REVERSE_PROXY') {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({
      error: 'Integration Method Mismatch',
      message: `Website '${websiteId}' is configured for ${upstreamInfo.integrationMethod}, not REVERSE_PROXY. Proxy routing is disabled for this website.`
    }));
  }

  // SSRF Protection for external upstreams
  if (upstreamInfo.isExternal && validateExternalUrl) {
    const allowPrivate = process.env.ALLOW_PRIVATE_UPSTREAMS === 'true';
    const ssrfCheck = await validateExternalUrl(upstreamInfo.upstreamUrl, { allowPrivate });
    if (!ssrfCheck.valid) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        error: 'Bad Gateway (SSRF Violation)',
        message: `Upstream destination is blocked: ${ssrfCheck.error}`
      }));
    }
  }

  const upstreamBase = new URL(upstreamInfo.upstreamUrl);
  const basePath = upstreamBase.pathname.replace(/\/+$/, '');
  const finalPath = basePath && !targetPath.startsWith(basePath)
    ? basePath + (targetPath.startsWith('/') ? targetPath : '/' + targetPath)
    : targetPath;
  let upstreamUrl;
  try {
    upstreamUrl = new URL(finalPath, upstreamBase.origin);
  } catch {
    res.writeHead(400);
    return res.end('Invalid request path');
  }
  if (upstreamUrl.origin !== upstreamBase.origin) {
    res.writeHead(400);
    return res.end('Invalid request path');
  }

  const browserNavigation = !req.headers['sec-fetch-dest'] || req.headers['sec-fetch-dest'] === 'document';
  const dvwaForm = websiteId === 'dvwa_kali_lab' &&
    /^\/vulnerabilities\/brute(?:\/index\.php|\/)?$/.test(upstreamUrl.pathname);
  const dvwaAttempt = dvwaForm && (upstreamUrl.searchParams.has('Login') || req.method === 'POST');
  // Keep credentials and form tokens out of telemetry, redirects' referers and block responses.
  const auditPath = dvwaForm ? upstreamUrl.pathname : targetPath;
  const telemetryHeaders = { ...req.headers };
  if (enforceLabRequest) {
    delete telemetryHeaders.cookie;
    delete telemetryHeaders.authorization;
    delete telemetryHeaders.referer;
  }

  // 3. Buffer Request Body (up to 1MB limit)
  const chunks = [];
  let bodyLength = 0;
  const MAX_PAYLOAD_SIZE = 1024 * 1024; // 1MB

  req.on('data', (chunk) => {
    bodyLength += chunk.length;
    if (bodyLength <= MAX_PAYLOAD_SIZE) {
      chunks.push(chunk);
    }
  });

  req.on('end', async () => {
    if (bodyLength > MAX_PAYLOAD_SIZE) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Payload Too Large', limit: '1MB' }));
    }

    const bodyBuffer = Buffer.concat(chunks);
    let bodySnippet = null;
    if (bodyBuffer.length > 0 && bodyBuffer.length < 4096) {
      try {
        bodySnippet = JSON.parse(bodyBuffer.toString('utf-8'));
      } catch {
        bodySnippet = bodyBuffer.toString('utf-8');
      }
    }

    // 4. Request Enforcement Decision from Policy Engine
    const dvwaSqlInput = websiteId === 'dvwa_kali_lab' && req.method === 'POST' &&
      upstreamUrl.pathname === '/vulnerabilities/sqli/session-input.php' &&
      req.headers['content-type']?.split(';')[0].trim() === 'application/x-www-form-urlencoded';
    const inspectionBody = dvwaSqlInput
      ? { id: new URLSearchParams(bodyBuffer.toString('utf8')).getAll('id').at(-1) || '' }
      : enforceLabRequest ? null : bodySnippet;
    const triggerId = dvwaAttempt && upstreamInfo.monitoringMode === 'ENFORCE' && dvwaFailures.activeTrigger(clientIp);
    const decision = triggerId ? {
      action: 'BLOCK', mode: 'ENFORCE', matchedRule: 'RULE-BF-001', riskScore: 70,
      reason: 'Tạm chặn xác thực trong 5 phút sau lần thất bại thứ 5 · Request ID: ' + triggerId
    } : await evaluateDecision({
      website_id: websiteId,
      request_id: requestId,
      ip: clientIp,
      method: req.method,
      path: auditPath,
      headers: telemetryHeaders,
      body: inspectionBody
    });

    const isBlocked = decision.action === 'BLOCK';
    if (enforceLabRequest && decision.mode === 'ENFORCE' && decision.degraded && !isBlocked) {
      res.writeHead(503, { 'X-Request-Id': requestId });
      return res.end('Enforcement unavailable');
    }

    // 5. Active Enforcement: If BLOCKED, reject request with 403 Forbidden
    if (isBlocked) {
      const blockReason = decision.reason || 'Blocked by Security Guard Enforcement Policy';
      const responseTime = Date.now() - startTime;

      // Submit blocked ingestion event
      sendIngestionEvent({
        event_id: `evt-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        request_id: requestId,
        source_id: websiteId,
        timestamp: new Date().toISOString(),
        method: req.method,
        path: auditPath,
        dvwa_trigger_id: triggerId || undefined,
        source_ip: clientIp,
        status_code: 403,
        response_time_ms: responseTime,
        user_agent: req.headers['user-agent'] || 'unknown',
        blocked: true,
        block_reason: blockReason
      });

      res.writeHead(403, {
        'Content-Type': 'application/json',
        'X-Security-Guard-Enforced': 'BLOCK',
        'X-Request-Id': requestId
      });

      return res.end(JSON.stringify({
        status: 'blocked',
        error: 'Forbidden by Security Guard',
        website_id: websiteId,
        request_id: requestId,
        client_ip: clientIp,
        target_path: auditPath,
        trigger_request_id: triggerId || undefined,
        reason: blockReason,
        mode: decision.mode || 'ENFORCE',
        matched_rule: decision.matchedRule || null,
        risk_score: decision.riskScore,
        timestamp: new Date().toISOString()
      }, null, 2));
    }

    // 6. Forward Permitted Request to Approved Upstream
    const upstreamOptions = {
      protocol: upstreamUrl.protocol,
      hostname: upstreamUrl.hostname,
      port: upstreamUrl.port,
      path: upstreamUrl.pathname + upstreamUrl.search,
      method: req.method,
      headers: {
        ...req.headers,
        host: enforceLabRequest ? req.headers.host : upstreamUrl.host,
        'x-forwarded-for': clientIp,
        'x-forwarded-proto': enforceLabRequest ? 'https' : 'http',
        'x-request-id': requestId,
        'x-security-guard-monitored': 'true'
      },
      timeout: dvwaForm ? 15000 : 5000
    };

    const clientLib = upstreamUrl.protocol === 'https:' ? https : http;

    const proxyReq = clientLib.request(upstreamOptions, (upstreamRes) => {
      const responseTime = Date.now() - startTime;

      // Copy and adjust upstream headers for client response
      const resHeaders = { ...upstreamRes.headers };
      const fifthFailure = dvwaForm && upstreamRes.statusCode === 200 &&
        resHeaders['x-sg-dvwa-high-auth'] === 'failure' &&
        dvwaFailures.observeFailure(clientIp, requestId);
      delete resHeaders['x-sg-dvwa-high-auth'];
      if (dvwaForm) resHeaders['referrer-policy'] = 'no-referrer';
      if (fifthFailure) resHeaders['x-security-guard-alert'] = 'RULE-BF-001';

      // Rewrite Location header for redirects (301, 302, 303, 307, 308)
      if (resHeaders.location && isPathPrefixRouting) {
        let loc = resHeaders.location;
        const originStr = upstreamUrl.origin;
        if (loc.startsWith(originStr)) {
          loc = loc.slice(originStr.length);
        }
        if (loc.startsWith('/')) {
          resHeaders.location = `/site/${websiteId}${loc}`;
        } else if (!loc.startsWith('http://') && !loc.startsWith('https://')) {
          resHeaders.location = `/site/${websiteId}/${loc}`;
        }
      }

      // Sanitize upstream Set-Cookie headers for reverse proxy compatibility
      if (resHeaders['set-cookie']) {
        const rawCookies = Array.isArray(resHeaders['set-cookie'])
          ? resHeaders['set-cookie']
          : [resHeaders['set-cookie']];

        const sanitized = rawCookies.map(cookieStr => {
          // Remove domain attribute so cookie binds to whatever host client uses (localhost or 127.0.0.1)
          let c = cookieStr.replace(/;\s*domain=[^;]+/gi, '');
          // Relax SameSite=Strict to SameSite=Lax so cross-subpath /site/:id redirects maintain session
          c = c.replace(/;\s*SameSite=Strict/gi, '; SameSite=Lax');
          return c;
        });

        if (isPathPrefixRouting) {
          sanitized.push(`secguard_site=${websiteId}; Path=/; SameSite=Lax`);
        }
        resHeaders['set-cookie'] = sanitized;
      } else if (isPathPrefixRouting) {
        resHeaders['set-cookie'] = `secguard_site=${websiteId}; Path=/; SameSite=Lax`;
      }

      res.writeHead(upstreamRes.statusCode, {
        ...resHeaders,
        'X-Request-Id': requestId,
        'X-Security-Guard-Monitored': 'ACTIVE'
      });

      sendIngestionEvent({
        event_id: `evt-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
        request_id: requestId,
        source_id: websiteId,
        timestamp: new Date().toISOString(),
        method: req.method,
        path: auditPath,
        dvwa_fifth_failure: fifthFailure || undefined,
        source_ip: clientIp,
        status_code: upstreamRes.statusCode,
        response_time_ms: responseTime,
        user_agent: req.headers['user-agent'] || 'unknown',
        blocked: false,
        headers: telemetryHeaders,
        body: enforceLabRequest ? null : bodySnippet
      });
      upstreamRes.on('error', error => res.destroy(error));
      res.once('close', () => { if (!res.writableFinished) upstreamRes.destroy(); });
      upstreamRes.pipe(res);
    });

    proxyReq.on('timeout', () => {
      proxyReq.destroy();
      if (!res.headersSent) {
        res.writeHead(504, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Gateway Timeout', message: `Upstream '${websiteId}' did not respond in time` }));
      }
    });

    proxyReq.on('error', (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          error: 'Bad Gateway',
          message: `Unable to connect to upstream for '${websiteId}': ${err.message}`,
          upstream: upstreamBase
        }));
      }
    });

    if (bodyBuffer.length > 0) {
      proxyReq.write(bodyBuffer);
    }
    proxyReq.end();
  });
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log('===================================================');
    console.log(`  SECURITY GUARD - Monitoring Gateway`);
    console.log(`  Listening on http://${HOST}:${PORT}`);
    console.log(`  Target Web App: ${getWebAppUrl()}`);
    console.log(`  Docker Web Security Labs:`);
    console.log(`    - owasp_juice_shop -> http://127.0.0.1:4101`);
    console.log(`    - dvwa             -> http://127.0.0.1:4102`);
    console.log('===================================================');
  });
}

module.exports = { server, resolveUpstream, evaluateDecision, APPROVED_UPSTREAMS };
