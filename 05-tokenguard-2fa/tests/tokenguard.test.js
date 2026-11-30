const test = require('node:test');
const assert = require('node:assert/strict');
const { generateBase32Secret } = require('../secret_generator/secret');
const { generateProvisioningUri } = require('../qr_provisioning/uri');
const { generateTOTP, verifyTOTP } = require('../totp_verifier/totp');
const { generateRecoveryCodes, consumeRecoveryCode } = require('../recovery_codes/recovery');

test('TokenGuard 2FA TOTP Test Suite', () => {
  const secret = generateBase32Secret(20);
  assert.equal(secret.length, 20);

  const uri = generateProvisioningUri({ issuer: 'Cyberguard', accountName: 'rahat@sec.io', secret });
  assert.ok(uri.startsWith('otpauth://totp/'));

  const now = Date.now();
  const code = generateTOTP(secret, now);
  assert.equal(code.length, 6);

  // Verify within drift window
  assert.equal(verifyTOTP('usr_1', secret, code, now + 15000), true);
  // Replay attack prevention
  assert.equal(verifyTOTP('usr_1', secret, code, now + 15000), false);

  const backupCodes = generateRecoveryCodes(5);
  assert.equal(backupCodes.length, 5);
  assert.equal(consumeRecoveryCode(backupCodes, backupCodes[0]), true);
  assert.equal(backupCodes.length, 4);
});
