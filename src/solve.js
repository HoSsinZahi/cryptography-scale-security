const crypto = require("crypto");
const { UserStore } = require("./users");
const { AuthService } = require("./auth");
const { KeyManager } = require("./keyManager");
const { encrypt, decrypt } = require("./encryption");
const { signMessage, verifyMessage } = require("./hmac");
const { validateSafeInput } = require("./validation");
const { generateCryptoAudit } = require("./cryptoAudit");
const { verifyToken } = require("./token");

async function solve() {
  const jwtSecret = crypto.randomBytes(32).toString("hex");
  const hmacSecret = crypto.randomBytes(32).toString("hex");
  const userStore = new UserStore();
  const authService = new AuthService(userStore, { jwtSecret, saltRounds: 10 });
  const keyManager = new KeyManager(crypto.randomBytes(32));

  const registration = await authService.register({
    email: "alice@example.com",
    password: "Str0ng!Password#2026",
    role: "security-admin",
  });

  const login = await authService.login({
    email: "alice@example.com",
    password: "Str0ng!Password#2026",
  });

  const tokenVerification = verifyToken(login.token, jwtSecret);

  const encryptedPayload = encrypt("Top secret data", keyManager);
  const decryptedText = decrypt(encryptedPayload, keyManager);

  const message = "security-critical message";
  const signature = signMessage(message, hmacSecret);
  const hmacVerified = verifyMessage(message, signature, hmacSecret);

  const previousVersion = keyManager.getActiveVersion();
  const rotatedVersion = keyManager.rotateKey();

  const safeValidation = validateSafeInput("welcome-back-user", { fieldName: "profileNote" });
  let unsafeInputError = null;
  try {
    validateSafeInput("<script>alert(1)</script>", { fieldName: "bio" });
  } catch (error) {
    unsafeInputError = {
      message: error.message,
      code: error.code,
    };
  }

  const audit = generateCryptoAudit({
    passwordHashing: true,
    aesGcmEncryption: true,
    hmacIntegrity: true,
    jwtVerification: true,
    keyRotation: true,
    inputValidation: true,
  });

  return {
    registration,
    login: {
      user: login.user,
      token: login.token,
      verified: Boolean(tokenVerification.userId),
    },
    tokenVerification,
    encryption: {
      encryptedPayload,
      decryptedText,
    },
    hmac: {
      message,
      signature,
      verified: hmacVerified,
    },
    keyRotation: {
      previousVersion,
      activeVersion: rotatedVersion,
    },
    validation: {
      safeValidation,
      unsafeInputError,
    },
    audit,
  };
}

module.exports = {
  solve,
};
