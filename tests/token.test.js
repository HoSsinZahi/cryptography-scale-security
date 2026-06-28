const { generateToken, verifyToken } = require("../src/token");

describe("token module", () => {
  test("generates and verifies JWT tokens", () => {
    const token = generateToken(
      { userId: "1", email: "user@example.com", role: "user" },
      "secret",
    );

    const payload = verifyToken(token, "secret");
    expect(payload.userId).toBe("1");
    expect(payload.email).toBe("user@example.com");
    expect(payload.role).toBe("user");
  });

  test("rejects tampered tokens", () => {
    const token = generateToken(
      { userId: "1", email: "user@example.com", role: "user" },
      "secret",
    );
    const tampered = `${token.slice(0, -1)}x`;
    expect(() => verifyToken(tampered, "secret")).toThrow(/invalid token/i);
  });
});
