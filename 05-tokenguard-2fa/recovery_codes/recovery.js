const crypto = require('crypto');

function generateRecoveryCodes(count = 5) {
  return Array.from({ length: count }, () => crypto.randomBytes(4).toString('hex').toUpperCase());
}

function consumeRecoveryCode(userCodes, inputCode) {
  const idx = userCodes.indexOf(inputCode.toUpperCase());
  if (idx === -1) return false;
  userCodes.splice(idx, 1);
  return true;
}

module.exports = { generateRecoveryCodes, consumeRecoveryCode };
