# Scale Cryptography for Security - Day 14 Senior

A small CommonJS Node.js toolkit that demonstrates security-focused building blocks for backend applications:

- Password policy validation
- User registration and login
- JWT generation and verification
- AES-256-GCM encryption and decryption
- HMAC-SHA256 signing and verification
- In-memory encryption key rotation
- Safe input validation
- A crypto audit checklist
- A full `solve()` workflow that ties everything together

## Installation

```bash
npm install
```

## Usage

Run the test suite:

```bash
npm test
```

Use the workflow directly:

```js
const { solve } = require("./src/solve");

const result = solve();
console.log(result);
```

## Project Structure

- `src/auth.js` - registration and login service
- `src/users.js` - in-memory user repository
- `src/token.js` - JWT helpers
- `src/passwordPolicy.js` - strong password validation
- `src/encryption.js` - AES-256-GCM encryption helpers
- `src/hmac.js` - HMAC signing and verification
- `src/keyManager.js` - in-memory key rotation
- `src/validation.js` - input validation utilities
- `src/cryptoAudit.js` - security checklist report
- `src/solve.js` - end-to-end demo workflow

## Design Decisions

- The project uses CommonJS modules to stay compatible with older Node.js backend codebases.
- User storage is in memory because the challenge focuses on cryptographic workflows rather than persistence.
- AES-256-GCM is used for authenticated encryption so tampering is detected during decryption.
- JWT verification is always performed through the shared token module so the same rules apply across the app.
- The key manager tracks key versions in memory so encrypted payloads can be decrypted after rotation.
- Input validation is intentionally strict to reject empty, oversized, script-tag, and SQL-injection-style payloads early.

## Tests

The project includes Jest tests for:

- Registration and login
- Duplicate email rejection
- Weak password rejection
- JWT verification and invalid token rejection
- AES encryption/decryption and tamper detection
- HMAC signing/verification and modified message rejection
- Key rotation
- Safe and unsafe input validation
- The full `solve()` workflow
