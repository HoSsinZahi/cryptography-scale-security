const crypto = require("crypto");
const { KeyManager } = require("../src/keyManager");
const { encrypt, decrypt } = require("../src/encryption");

describe("encryption", () => {
  test("encrypts and decrypts text", () => {
    const keyManager = new KeyManager(crypto.randomBytes(32));
    const payload = encrypt("hello world", keyManager);

    expect(payload).toMatchObject({
      algorithm: "aes-256-gcm",
      version: 1,
    });

    const plaintext = decrypt(payload, keyManager);
    expect(plaintext).toBe("hello world");
  });

  test("rejects tampered ciphertext", () => {
    const keyManager = new KeyManager(crypto.randomBytes(32));
    const payload = encrypt("hello world", keyManager);
    payload.ciphertext = `${payload.ciphertext.slice(0, -1)}${payload.ciphertext.slice(-1) === "A" ? "B" : "A"}`;

    expect(() => decrypt(payload, keyManager)).toThrow(/failed to decrypt payload/i);
  });

  test("rejects invalid payloads", () => {
    const keyManager = new KeyManager(crypto.randomBytes(32));
    expect(() => decrypt(null, keyManager)).toThrow(/invalid payload/i);
  });
});
