const { UserStore } = require("../src/users");
const { AuthService } = require("../src/auth");
const { verifyToken } = require("../src/token");

describe("AuthService", () => {
  test("registers and logs in a user", async () => {
    const userStore = new UserStore();
    const auth = new AuthService(userStore, { jwtSecret: "test-secret" });

    const registration = await auth.register({
      email: "user@example.com",
      password: "Str0ng!Password#2026",
      role: "admin",
    });

    expect(registration.user.email).toBe("user@example.com");

    const login = await auth.login({
      email: "user@example.com",
      password: "Str0ng!Password#2026",
    });

    expect(login.user.email).toBe("user@example.com");
    expect(login.token).toEqual(expect.any(String));

    const verified = verifyToken(login.token, "test-secret");
    expect(verified.email).toBe("user@example.com");
    expect(verified.role).toBe("admin");
  });

  test("rejects duplicate emails", async () => {
    const userStore = new UserStore();
    const auth = new AuthService(userStore, { jwtSecret: "test-secret" });

    await auth.register({
      email: "dup@example.com",
      password: "Str0ng!Password#2026",
    });

    await expect(
      auth.register({
        email: "dup@example.com",
        password: "Str0ng!Password#2026",
      }),
    ).rejects.toMatchObject({ code: "DUPLICATE_EMAIL" });
  });

  test("rejects invalid credentials", async () => {
    const userStore = new UserStore();
    const auth = new AuthService(userStore, { jwtSecret: "test-secret" });

    await auth.register({
      email: "bad@example.com",
      password: "Str0ng!Password#2026",
    });

    await expect(
      auth.login({
        email: "bad@example.com",
        password: "wrong-password",
      }),
    ).rejects.toMatchObject({ code: "INVALID_CREDENTIALS" });
  });
});
