class AppError extends Error {
  constructor(message, code, details) {
    super(message);
    this.name = "AppError";
    this.code = code || "APP_ERROR";
    if (details !== undefined) {
      this.details = details;
    }
  }
}

module.exports = {
  AppError,
};
