const auditLogs = [];

function logAuditEvent(userId, action, meta = {}) {
  const entry = { id: `aud_${Date.now()}`, userId, action, meta, timestamp: new Date().toISOString() };
  auditLogs.push(entry);
  return entry;
}

module.exports = { auditLogs, logAuditEvent };
