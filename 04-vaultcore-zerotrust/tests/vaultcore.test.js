const test = require('node:test');
const assert = require('node:assert/strict');
const { deriveMasterKey } = require('../identity_auth/kdf');
const { encryptClientSide, decryptClientSide } = require('../vault_cipher_api/cipher');
const { storeCipherItem, syncVault } = require('../sync_service/sync');
const { auditLogs } = require('../audit_logs/audit');

test('VaultCore ZeroTrust Encrypted Vault Test Suite', () => {
  const key = deriveMasterKey('SuperSecretMaster!2026', 'rahat@vaultcore.io');
  const secretLogin = { site: 'github.com', username: 'rahat4528', password: 'gh_password_999' };

  const blob = encryptClientSide(secretLogin, key);
  assert.ok(!blob.ciphertext.includes('gh_password_999')); // Zero-knowledge verified

  storeCipherItem('usr_1', 'item_gh', blob);
  const synced = syncVault('usr_1', 0);
  assert.equal(synced.length, 1);

  const decrypted = decryptClientSide(synced[0].cipherBlob, key);
  assert.equal(decrypted.password, 'gh_password_999');
  assert.ok(auditLogs.length >= 2);
});
