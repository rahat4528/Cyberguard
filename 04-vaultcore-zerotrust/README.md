# VaultCore ZeroTrust: Encrypted Credential Storage & Sync Server

**Project Blueprint #94**  
**Strict Reference & Stack:** `Bitwarden Server Architecture` (`github.com/bitwarden/server`)  
**Pipeline:** Master Key Derivation ➔ Client-Side Zero-Knowledge Encryption ➔ Vault Sync API ➔ Secure Retrieval

---

## 1. System Overview

VaultCore ZeroTrust is a zero-knowledge credential vault and sync server modeled after Bitwarden. All sensitive secrets are encrypted client-side using AES-256-GCM derived via PBKDF2/SHA-256 master key derivation so the server stores strictly opaque cipher blobs and never receives plaintext passwords.

---

## 2. Architecture & Modules

- **`identity_auth/`**: Master password key derivation (PBKDF2), device session registration, and auth validation.
- **`vault_cipher_api/`**: Client-side AES-256-GCM encryption/decryption and encrypted vault item storage (logins, notes, cards).
- **`sync_service/`**: Revision-based vault sync returning delta updates across user devices.
- **`audit_logs/`**: Immutable security audit event trail logging vault access and key rotations.
- **`tests/`**: Automated test suite verifying zero-knowledge cipher storage, AES-256-GCM round-trip decryption, vault sync, and audit logs.

---

## 3. Verification & Testing

```bash
npm test
```
