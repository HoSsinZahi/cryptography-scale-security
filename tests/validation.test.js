const { validateEmail, validateSafeInput, validateNonEmpty } = require("../src/validation");

describe("validation", () => {
  test("accepts safe inputs", () => {
    expect(validateEmail("person@example.com")).toBe("person@example.com");
    expect(validateSafeInput("hello world", { fieldName: "message" })).toBe(true);
    expect(validateNonEmpty("x", "value")).toBe(true);
  });

  test("rejects unsafe inputs", () => {
    expect(() => validateSafeInput("<script>alert(1)</script>", { fieldName: "bio" })).toThrow(/script-tag/i);
    expect(() => validateSafeInput("1 OR 1=1", { fieldName: "query" })).toThrow(/sql-injection/i);
  });
});
