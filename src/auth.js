const bcrypt = require("bcryptjs");
const { AppError } = require("./errors");
const { validateEmail, validateNonEmpty } = require("./validation");
const { validatePassword } = require("./passwordPolicy");
const { generateToken } = require("./token");

class AuthService {
  constructor(userStore, options = {}) {
    if (!userStore || typeof userStore.createUser !== "function") {
      throw new AppError("user store is required", "INVALID_USER_STORE");
    }
    this.userStore = userStore;
    this.jwtSecret = options.jwtSecret || "dev-secret-change-me";
    this.saltRounds = options.saltRounds || 10;
  }

  async register({ email, password, role = "user" }) {
    const normalizedEmail = validateEmail(email);
    validatePassword(password);
    validateNonEmpty(role, "role");

    if (this.userStore.findByEmail(normalizedEmail)) {
      throw new AppError("duplicate email", "DUPLICATE_EMAIL");
    }

    const passwordHash = await bcrypt.hash(password, this.saltRounds);
    const user = this.userStore.createUser({
      email: normalizedEmail,
      passwordHash,
      role,
    });

    return {
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
      },
    };
  }

  async login({ email, password }) {
    const normalizedEmail = validateEmail(email);
    validateNonEmpty(password, "password");

    const user = this.userStore.findByEmail(normalizedEmail);
    if (!user) {
      throw new AppError("invalid credentials", "INVALID_CREDENTIALS");
    }

    const matches = await bcrypt.compare(password, user.passwordHash);
    if (!matches) {
      throw new AppError("invalid credentials", "INVALID_CREDENTIALS");
    }

    const token = generateToken(
      { userId: user.id, email: user.email, role: user.role },
      this.jwtSecret,
    );

    return {
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
      },
      token,
    };
  }
}

module.exports = {
  AuthService,
};
