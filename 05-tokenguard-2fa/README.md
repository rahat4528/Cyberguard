# TokenGuard 2FA: Time-Based One-Time Password (TOTP) Auth Module

**Project Blueprint #95**  
**Strict Reference & Stack:** `Google Authenticator / TOTP Standard` (`github.com/google/google-authenticator`)  
**Pipeline:** Cryptographic Secret Generation ➔ QR Provisioning URI ➔ 30-Second TOTP Verification ➔ Backup Recovery Codes

---

## 1. System Overview

TokenGuard 2FA is a standards-compliant RFC 6238 Time-Based One-Time Password (TOTP) authentication module. It generates cryptographic Base32 shared secrets, formats `otpauth://` provisioning URIs for authenticator app QR enrollment, verifies 6-digit HMAC-SHA1 TOTP codes across 30-second steps with $\pm 1$ window clock-drift tolerance, and enforces single-use recovery backup codes with replay-attack prevention.

---

## 2. Architecture & Modules

- **`secret_generator/`**: Cryptographic Base32 shared secret generation.
- **`qr_provisioning/`**: Standard `otpauth://totp/{issuer}:{account}?secret=...` provisioning URI builder.
- **`totp_verifier/`**: RFC 6238 HMAC-SHA1 TOTP code generator/verifier with $\pm 1$ time-step drift tolerance and replay protection.
- **`recovery_codes/`**: Single-use backup recovery code generator and consumption tracker.
- **`tests/`**: Automated test suite verifying Base32 secrets, `otpauth://` URIs, TOTP verification, replay rejection, and recovery codes.

---

## 3. Verification & Testing

```bash
npm test
```
