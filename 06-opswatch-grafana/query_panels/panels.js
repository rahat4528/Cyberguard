function computePercentile(values, percentile) {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.ceil((percentile / 100) * sorted.length) - 1;
  return sorted[Math.max(0, idx)];
}

function queryMetricsPanel(latenciesMs, errorCount, totalRequests) {
  return {
    p95Ms: computePercentile(latenciesMs, 95),
    p99Ms: computePercentile(latenciesMs, 99),
    errorRatePct: Number(((errorCount / (totalRequests || 1)) * 100).toFixed(2))
  };
}

module.exports = { computePercentile, queryMetricsPanel };
