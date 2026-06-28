const crypto = require("crypto");
const { AppError } = require("./errors");
const { validateNonEmpty } = require("./validation");

const ALGORITHM = "aes-256-gcm";

function encrypt(text, keyManager) {
  validateNonEmpty(text, "text");
  if (!keyManager || typeof keyManager.getActiveKey !== "function") {
    throw new AppError("key manager is required", "INVALID_KEY_MANAGER");
  }

  const key = keyManager.getActiveKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    algorithm: ALGORITHM,
    version: keyManager.getActiveVersion(),
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

function decrypt(payload, keyManager) {
  if (!payload || typeof payload !== "object") {
    throw new AppError("invalid payload", "INVALID_PAYLOAD");
  }
  if (!keyManager || typeof keyManager.getKey !== "function") {
    throw new AppError("key manager is required", "INVALID_KEY_MANAGER");
  }

  const { algorithm, version, iv, authTag, ciphertext } = payload;
  if (algorithm !== ALGORITHM) {
    throw new AppError("invalid payload", "INVALID_PAYLOAD");
  }
  if (!Number.isInteger(version)) {
    throw new AppError("invalid payload", "INVALID_PAYLOAD");
  }
  if (typeof iv !== "string" || typeof authTag !== "string" || typeof ciphertext !== "string") {
    throw new AppError("invalid payload", "INVALID_PAYLOAD");
  }

  try {
    const key = keyManager.getKey(version);
    const decipher = crypto.createDecipheriv(ALGORITHM, key, Buffer.from(iv, "base64"));
    decipher.setAuthTag(Buffer.from(authTag, "base64"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(ciphertext, "base64")),
      decipher.final(),
    ]);
    return decrypted.toString("utf8");
  } catch (error) {
    throw new AppError("failed to decrypt payload", "DECRYPTION_FAILED");
  }
}

module.exports = {
  encrypt,
  decrypt,
  ALGORITHM,
};
