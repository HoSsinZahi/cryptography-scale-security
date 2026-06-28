const { validatePassword } = require("../src/passwordPolicy");

describe("passwordPolicy", () => {
  test("accepts strong passwords", () => {
    expect(validatePassword("Str0ng!Password#2026")).toEqual({
      valid: true,
      minLength: 12,
    });
  });

  test("rejects weak passwords", () => {
    expect(() => validatePassword("weakpass")).toThrow(/at least|uppercase|lowercase|number|special character/i);
  });
});
