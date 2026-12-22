const { logRequest } = require('../utils/logger');
const { normalizeIp } = require('../utils/ip.util');

/**
 * Middleware capturing HTTP request metadata, normalizing client IP, and logging metrics
 */
function requestLogger(req, res, next) {
  const startTime = Date.now();

  // Capture client IP and normalize IPv4-mapped IPv6 / proxies
  const clientIp = normalizeIp(req.ip || req.socket.remoteAddress || '127.0.0.1');


  // Attach listener on response finish event
  res.on('finish', () => {
    const responseTime = Date.now() - startTime;

    const logEntry = {
      timestamp: new Date().toISOString(),
      ip: clientIp,
      method: req.method,
      url: req.originalUrl || req.url,
      statusCode: res.statusCode,
      userAgent: req.headers['user-agent'] || 'unknown',
      responseTime: responseTime
    };

    logRequest(logEntry);
  });

  next();
}

module.exports = requestLogger;
