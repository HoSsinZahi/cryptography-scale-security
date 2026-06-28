const crypto = require("crypto");
const { AppError } = require("./errors");

function normalizeKey(key) {
  if (Buffer.isBuffer(key)) {
    return Buffer.from(key);
  }
  if (typeof key === "string") {
    const trimmed = key.trim();
    if (!trimmed) {
      throw new AppError("encryption key cannot be empty", "INVALID_KEY");
    }
    const base64Pattern = /^[A-Za-z0-9+/]+={0,2}$/;
    if (trimmed.length >= 32 && base64Pattern.test(trimmed) && trimmed.length % 4 === 0) {
      const decoded = Buffer.from(trimmed, "base64");
      if (decoded.length === 32) {
        return decoded;
      }
    }
    const utf8 = Buffer.from(trimmed, "utf8");
    if (utf8.length === 32) {
      return utf8;
    }
  }
  throw new AppError("invalid key: expected a 32-byte buffer or string", "INVALID_KEY");
}

class KeyManager {
  constructor(initialKey) {
    this.keys = new Map();
    this.activeVersion = null;
    if (initialKey !== undefined) {
      this.setActiveKey(initialKey);
    } else {
      this.rotateKey();
    }
  }

  setActiveKey(key) {
    const normalized = normalizeKey(key);
    const version = this.activeVersion === null ? 1 : this.activeVersion + 1;
    this.keys.set(version, {
      version,
      key: normalized,
      createdAt: new Date().toISOString(),
    });
    this.activeVersion = version;
    return version;
  }

  rotateKey(newKey) {
    if (newKey === undefined) {
      return this.setActiveKey(crypto.randomBytes(32));
    }
    return this.setActiveKey(newKey);
  }

  getActiveVersion() {
    if (this.activeVersion === null) {
      throw new AppError("no active key available", "MISSING_KEY");
    }
    return this.activeVersion;
  }

  getActiveKey() {
    return this.getKey(this.getActiveVersion());
  }

  getKey(version) {
    if (!Number.isInteger(version) || version <= 0) {
      throw new AppError("key version is invalid", "INVALID_KEY_VERSION");
    }
    const entry = this.keys.get(version);
    if (!entry || !Buffer.isBuffer(entry.key) || entry.key.length !== 32) {
      throw new AppError("key is missing or invalid", "MISSING_KEY");
    }
    return Buffer.from(entry.key);
  }

  getKeyMetadata(version = this.getActiveVersion()) {
    const entry = this.keys.get(version);
    if (!entry) {
      throw new AppError("key metadata is missing", "MISSING_KEY");
    }
    return {
      version: entry.version,
      createdAt: entry.createdAt,
      activeVersion: this.activeVersion,
    };
  }
}

module.exports = {
  KeyManager,
  normalizeKey,
};
