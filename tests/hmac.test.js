const { signMessage, verifyMessage } = require("../src/hmac");

describe("hmac", () => {
  test("signs and verifies messages", () => {
    const secret = "secret";
    const signature = signMessage("message", secret);
    expect(verifyMessage("message", signature, secret)).toBe(true);
  });

  test("rejects modified messages", () => {
    const secret = "secret";
    const signature = signMessage("message", secret);
    expect(verifyMessage("message!", signature, secret)).toBe(false);
  });
});
