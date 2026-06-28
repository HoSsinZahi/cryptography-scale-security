const jwt = require("jsonwebtoken");
const { AppError } = require("./errors");
const { validateNonEmpty } = require("./validation");

function generateToken(payload, secret, options = {}) {
  validateNonEmpty(secret, "secret");
  if (!payload || typeof payload !== "object") {
    throw new AppError("payload must be an object", "INVALID_PAYLOAD");
  }
  const tokenPayload = {
    userId: payload.userId,
    email: payload.email,
    role: payload.role,
  };
  return jwt.sign(tokenPayload, secret, {
    algorithm: "HS256",
    expiresIn: options.expiresIn || "1h",
    issuer: options.issuer || "cryptography-scale-security",
    audience: options.audience || "backend",
  });
}

function verifyToken(token, secret, options = {}) {
  validateNonEmpty(token, "token");
  validateNonEmpty(secret, "secret");
  try {
    return jwt.verify(token, secret, {
      algorithms: ["HS256"],
      issuer: options.issuer || "cryptography-scale-security",
      audience: options.audience || "backend",
    });
  } catch (error) {
    throw new AppError("invalid token", "INVALID_TOKEN");
  }
}

module.exports = {
  generateToken,
  verifyToken,
};
