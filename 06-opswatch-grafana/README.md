# OpsWatch Grafana: Unified Infrastructure Telemetry & Alerting Dashboard

**Project Blueprint #99**  
**Strict Reference & Stack:** `Grafana` (`github.com/grafana/grafana`)  
**Pipeline:** Metric & Log Data Sources ➔ PromQL/SQL Panel Queries ➔ Real-Time Dashboards ➔ Threshold Alert Rules

---

## 1. System Overview

OpsWatch Grafana is an infrastructure telemetry and alerting dashboard platform modeled after Grafana. It provides provisioning-as-code for time-series metric/log data sources, multi-panel telemetry dashboards tracking CPU, memory, latency (p95/p99), and error rates, dynamic template variables (`environment`, `service`, `host`), and multi-condition SLA breach alert evaluation.

---

## 2. Architecture & Modules

- **`provisioning_datasources/`**: Declarative Prometheus & Loki data source provisioning registry.
- **`dashboard_json/`**: Declarative dashboard JSON generator with template variable interpolation.
- **`query_panels/`**: PromQL/metric aggregation engine computing p95/p99 latency, CPU utilization, and error rates.
- **`alert_rules/`**: Multi-condition threshold alert evaluator firing SLA breach notifications.
- **`tests/`**: Automated test suite verifying data source provisioning, p95/p99 calculations, template slicing, and alert firing.

---

## 3. Verification & Testing

```bash
npm test
```
