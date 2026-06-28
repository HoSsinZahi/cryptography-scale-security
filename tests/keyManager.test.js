const crypto = require("crypto");
const { KeyManager } = require("../src/keyManager");

describe("KeyManager", () => {
  test("returns the active key version and rotates keys", () => {
    const keyManager = new KeyManager(crypto.randomBytes(32));
    const firstVersion = keyManager.getActiveVersion();
    const secondVersion = keyManager.rotateKey();

    expect(firstVersion).toBe(1);
    expect(secondVersion).toBe(2);
    expect(keyManager.getActiveVersion()).toBe(2);
    expect(keyManager.getKey(1)).toBeInstanceOf(Buffer);
  });

  test("rejects invalid keys", () => {
    expect(() => new KeyManager("short")).toThrow(/invalid key/i);
  });
});
