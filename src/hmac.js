const crypto = require("crypto");
const { AppError } = require("./errors");
const { validateNonEmpty } = require("./validation");

function signMessage(message, secret) {
  validateNonEmpty(message, "message");
  validateNonEmpty(secret, "secret");
  return crypto.createHmac("sha256", secret).update(message, "utf8").digest("hex");
}

function verifyMessage(message, signature, secret) {
  validateNonEmpty(message, "message");
  validateNonEmpty(signature, "signature");
  validateNonEmpty(secret, "secret");

  const expected = Buffer.from(signMessage(message, secret), "hex");
  const provided = Buffer.from(signature, "hex");

  if (provided.length !== expected.length) {
    return false;
  }

  return crypto.timingSafeEqual(expected, provided);
}

module.exports = {
  signMessage,
  verifyMessage,
};
