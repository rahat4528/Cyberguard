const { logAuditEvent } = require('../audit_logs/audit');
const vaultStore = new Map(); // userId -> [{ id, revision, cipherBlob }]

function storeCipherItem(userId, itemId, cipherBlob) {
  if (!vaultStore.has(userId)) vaultStore.set(userId, []);
  const items = vaultStore.get(userId);
  const revision = items.length + 1;
  items.push({ id: itemId, revision, cipherBlob });
  logAuditEvent(userId, 'VAULT_ITEM_STORED', { itemId, revision });
  return revision;
}

function syncVault(userId, sinceRevision = 0) {
  const items = vaultStore.get(userId) || [];
  logAuditEvent(userId, 'VAULT_SYNC', { sinceRevision });
  return items.filter(i => i.revision > sinceRevision);
}

module.exports = { storeCipherItem, syncVault };
