function buildDashboardJSON({ title, variables = { env: 'production', service: 'api-gateway' }, panels = [] }) {
  return {
    uid: `dash_${Date.now()}`,
    title,
    templating: { list: Object.entries(variables).map(([name, current]) => ({ name, current })) },
    panels
  };
}

module.exports = { buildDashboardJSON };
