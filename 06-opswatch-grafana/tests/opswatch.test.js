const test = require('node:test');
const assert = require('node:assert/strict');
const { getDataSource } = require('../provisioning_datasources/datasources');
const { buildDashboardJSON } = require('../dashboard_json/dashboard');
const { queryMetricsPanel } = require('../query_panels/panels');
const { evaluateAlertRule } = require('../alert_rules/alerts');

test('OpsWatch Grafana Telemetry Test Suite', () => {
  const prom = getDataSource('Prometheus-Prod');
  assert.equal(prom.type, 'prometheus');

  const metrics = queryMetricsPanel([12, 18, 25, 40, 55, 80, 120, 150, 210, 340], 2, 100);
  assert.equal(metrics.p99Ms, 340);
  assert.equal(metrics.errorRatePct, 2);

  const dash = buildDashboardJSON({ title: 'Prod SLA Overview', panels: [{ title: 'Latency', metrics }] });
  assert.equal(dash.templating.list.length, 2);

  const alert = evaluateAlertRule(metrics, { maxP99Ms: 250, maxErrorRatePct: 1.0 });
  assert.equal(alert.state, 'FIRING');
  assert.equal(alert.breaches.length, 2);
});
