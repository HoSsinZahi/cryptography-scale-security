function generateCryptoAudit(controls = {}) {
  const checklist = [
    {
      name: "password hashing",
      enabled: Boolean(controls.passwordHashing),
      expected: "bcryptjs hashing with policy checks",
    },
    {
      name: "AES-GCM encryption",
      enabled: Boolean(controls.aesGcmEncryption),
      expected: "AES-256-GCM with IV and auth tag handling",
    },
    {
      name: "HMAC integrity",
      enabled: Boolean(controls.hmacIntegrity),
      expected: "HMAC-SHA256 with constant-time verification",
    },
    {
      name: "JWT verification",
      enabled: Boolean(controls.jwtVerification),
      expected: "JWT signature verification with a shared secret",
    },
    {
      name: "key rotation",
      enabled: Boolean(controls.keyRotation),
      expected: "Versioned key rotation in memory",
    },
    {
      name: "input validation",
      enabled: Boolean(controls.inputValidation),
      expected: "Email, length, script-tag, and SQLi checks",
    },
  ];

  const enabledControls = checklist.filter((item) => item.enabled).map((item) => item.name);
  const missingControls = checklist.filter((item) => !item.enabled).map((item) => item.name);

  return {
    checklist,
    enabledControls,
    missingControls,
    score: `${enabledControls.length}/${checklist.length}`,
  };
}

module.exports = {
  generateCryptoAudit,
};
