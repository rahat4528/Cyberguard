const crypto = require('crypto');

function encryptClientSide(plaintextObj, keyBuffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(plaintextObj), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    ciphertext: encrypted.toString('hex')
  };
}

function decryptClientSide(blob, keyBuffer) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuffer, Buffer.from(blob.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(blob.tag, 'hex'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(blob.ciphertext, 'hex')), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

module.exports = { encryptClientSide, decryptClientSide };
