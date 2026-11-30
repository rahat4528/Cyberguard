const crypto = require('crypto');

function deriveMasterKey(masterPassword, emailSalt) {
  return crypto.pbkdf2Sync(masterPassword, emailSalt.toLowerCase(), 10000, 32, 'sha256');
}

module.exports = { deriveMasterKey };
