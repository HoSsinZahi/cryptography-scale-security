const crypto = require("crypto");
const { AppError } = require("./errors");

class UserStore {
  constructor() {
    this.reset();
  }

  reset() {
    this.usersByEmail = new Map();
    this.usersById = new Map();
  }

  createUser({ email, passwordHash, role = "user" }) {
    if (!email || !passwordHash) {
      throw new AppError("email and passwordHash are required", "INVALID_USER");
    }

    const normalizedEmail = email.toLowerCase();
    if (this.usersByEmail.has(normalizedEmail)) {
      throw new AppError("duplicate email", "DUPLICATE_EMAIL");
    }

    const user = {
      id: crypto.randomUUID(),
      email: normalizedEmail,
      passwordHash,
      role,
      createdAt: new Date().toISOString(),
    };

    this.usersByEmail.set(normalizedEmail, user);
    this.usersById.set(user.id, user);
    return { ...user };
  }

  findByEmail(email) {
    if (!email) {
      return null;
    }
    const user = this.usersByEmail.get(email.toLowerCase());
    return user ? { ...user } : null;
  }

  findById(id) {
    const user = this.usersById.get(id);
    return user ? { ...user } : null;
  }

  updatePasswordHash(email, passwordHash) {
    const key = email.toLowerCase();
    const user = this.usersByEmail.get(key);
    if (!user) {
      throw new AppError("user not found", "USER_NOT_FOUND");
    }
    user.passwordHash = passwordHash;
    return { ...user };
  }
}

module.exports = {
  UserStore,
};
