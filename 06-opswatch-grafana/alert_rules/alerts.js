function evaluateAlertRule(metrics, { maxP99Ms = 250, maxErrorRatePct = 1.0 } = {}) {
  const breaches = [];
  if (metrics.p99Ms > maxP99Ms) breaches.push(`Latency p99 ${metrics.p99Ms}ms > ${maxP99Ms}ms`);
  if (metrics.errorRatePct > maxErrorRatePct) breaches.push(`Error rate ${metrics.errorRatePct}% > ${maxErrorRatePct}%`);
  return {
    state: breaches.length ? 'FIRING' : 'OK',
    breaches
  };
}

module.exports = { evaluateAlertRule };
