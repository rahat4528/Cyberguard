const datasources = [
  { name: 'Prometheus-Prod', type: 'prometheus', url: 'http://prometheus:9090', isDefault: true },
  { name: 'Loki-Logs', type: 'loki', url: 'http://loki:3100', isDefault: false }
];

function getDataSource(name) {
  return datasources.find(d => d.name === name);
}

module.exports = { datasources, getDataSource };
