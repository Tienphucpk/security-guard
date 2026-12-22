// Only High's server-side authentication failure branch emits the outcome header.
const windowMs = 5 * 60 * 1000;
const states = new Map();
const timer = setInterval(() => {
  const now = Date.now();
  for (const [ip, state] of states) if (state.expires <= now) states.delete(ip);
}, windowMs);
timer.unref();

function activeTrigger(ip, now = Date.now()) {
  const state = states.get(ip);
  return state && state.expires > now ? state.trigger : null;
}

function observeFailure(ip, requestId, now = Date.now()) {
  if (activeTrigger(ip, now)) return false;
  const failures = (states.get(ip)?.failures || []).filter(t => now - t < windowMs);
  failures.push(now);
  const trigger = failures.length >= 5 ? requestId : null;
  states.set(ip, { failures, trigger, expires: now + windowMs });
  return Boolean(trigger);
}

module.exports = { activeTrigger, observeFailure };
