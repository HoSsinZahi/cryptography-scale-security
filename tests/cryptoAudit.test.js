const { generateCryptoAudit } = require("../src/cryptoAudit");

describe("cryptoAudit", () => {
  test("returns enabled and missing controls", () => {
    const report = generateCryptoAudit({
      passwordHashing: true,
      aesGcmEncryption: true,
      hmacIntegrity: false,
      jwtVerification: true,
      keyRotation: false,
      inputValidation: true,
    });

    expect(report.enabledControls).toEqual([
      "password hashing",
      "AES-GCM encryption",
      "JWT verification",
      "input validation",
    ]);
    expect(report.missingControls).toEqual([
      "HMAC integrity",
      "key rotation",
    ]);
  });
});
