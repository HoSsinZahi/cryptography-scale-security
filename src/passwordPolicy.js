const { AppError } = require("./errors");
const { validateNonEmpty } = require("./validation");

function validatePassword(password, options = {}) {
  const minLength = options.minLength || 12;
  validateNonEmpty(password, "password");

  const errors = [];
  if (password.length < minLength) {
    errors.push(`password must be at least ${minLength} characters`);
  }
  if (!/[A-Z]/.test(password)) {
    errors.push("password must include an uppercase letter");
  }
  if (!/[a-z]/.test(password)) {
    errors.push("password must include a lowercase letter");
  }
  if (!/[0-9]/.test(password)) {
    errors.push("password must include a number");
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    errors.push("password must include a special character");
  }

  if (errors.length > 0) {
    throw new AppError(errors.join("; "), "WEAK_PASSWORD", { minLength });
  }

  return { valid: true, minLength };
}

module.exports = {
  validatePassword,
};
