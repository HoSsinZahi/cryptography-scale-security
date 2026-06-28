const { solve } = require("../src/solve");

describe("solve workflow", () => {
  test("returns a structured crypto security report", async () => {
    const result = await solve();

    expect(result.registration.user.email).toBe("alice@example.com");
    expect(result.login.verified).toBe(true);
    expect(result.tokenVerification.email).toBe("alice@example.com");
    expect(result.encryption.decryptedText).toBe("Top secret data");
    expect(result.hmac.verified).toBe(true);
    expect(result.keyRotation.activeVersion).toBeGreaterThan(result.keyRotation.previousVersion);
    expect(result.validation.safeValidation).toBe(true);
    expect(result.validation.unsafeInputError.code).toBe("SCRIPT_TAG_REJECTED");
    expect(result.audit.enabledControls).toHaveLength(6);
  });
});
