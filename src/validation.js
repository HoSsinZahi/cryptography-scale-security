const { AppError } = require("./errors");

const SCRIPT_TAG_REGEX = /<\s*script\b[^>]*>[\s\S]*?<\s*\/\s*script\s*>|<\s*script\b[^>]*\/?>/i;
const SQL_INJECTION_REGEX = /\b(union\s+select|select\s+.*\s+from|drop\s+table|insert\s+into|delete\s+from|update\s+.*\s+set|or\s+1=1|and\s+1=1)\b|--|;|\/\*|\*\//i;

function assertString(value, fieldName) {
  if (typeof value !== "string") {
    throw new AppError(`${fieldName} must be a string`, "INVALID_TYPE");
  }
}

function validateNonEmpty(value, fieldName) {
  assertString(value, fieldName);
  if (value.trim().length === 0) {
    throw new AppError(`${fieldName} cannot be empty`, "EMPTY_INPUT");
  }
  return true;
}

function validateEmail(email) {
  validateNonEmpty(email, "email");
  const normalized = email.trim().toLowerCase();
  if (normalized.length > 254) {
    throw new AppError("email is too long", "OVERSIZED_INPUT");
  }
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(normalized)) {
    throw new AppError("email format is invalid", "INVALID_EMAIL");
  }
  if (SCRIPT_TAG_REGEX.test(normalized) || SQL_INJECTION_REGEX.test(normalized)) {
    throw new AppError("email contains unsafe content", "UNSAFE_INPUT");
  }
  return normalized;
}

function validateSafeInput(value, options = {}) {
  const { fieldName = "input", maxLength = 2000 } = options;
  validateNonEmpty(value, fieldName);
  if (value.length > maxLength) {
    throw new AppError(`${fieldName} exceeds maximum length`, "OVERSIZED_INPUT");
  }
  if (SCRIPT_TAG_REGEX.test(value)) {
    throw new AppError(`${fieldName} contains script-tag content`, "SCRIPT_TAG_REJECTED");
  }
  if (SQL_INJECTION_REGEX.test(value)) {
    throw new AppError(`${fieldName} contains SQL-injection-style content`, "SQLI_REJECTED");
  }
  return true;
}

module.exports = {
  validateEmail,
  validateNonEmpty,
  validateSafeInput,
};
