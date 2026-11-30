const crypto = require('crypto');
const { base32ToBuffer } = require('../secret_generator/secret');

const usedCodes = new Set();

function generateTOTP(secret, timeMs = Date.now(), stepSec = 30) {
  const counter = Math.floor(timeMs / 1000 / stepSec);
  const buf = Buffer.alloc(8);
  buf.writeBigInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', base32ToBuffer(secret)).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) |
               ((hmac[offset + 1] & 0xff) << 16) |
               ((hmac[offset + 2] & 0xff) << 8) |
               (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

function verifyTOTP(userId, secret, token, timeMs = Date.now()) {
  const replayKey = `${userId}:${token}`;
  if (usedCodes.has(replayKey)) return false;

  for (let window = -1; window <= 1; window++) {
    const candidate = generateTOTP(secret, timeMs + (window * 30000));
    if (candidate === token) {
      usedCodes.add(replayKey);
      return true;
    }
  }
  return false;
}

module.exports = { generateTOTP, verifyTOTP };
