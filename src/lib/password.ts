const COMMON_PASSWORDS = new Set([
  "password",
  "password123",
  "password1234",
  "1234567890",
  "qwerty1234",
  "admin12345",
  "admin@123456",
  "risx@123456",
  "welcome123",
  "letmein123",
  "changeme123",
]);

export const MIN_PASSWORD_LENGTH = 10;
export const MAX_PASSWORD_BYTES = 72;

export function validatePasswordStrength(
  password: string,
  context: { email?: string; name?: string } = {}
): { ok: true } | { ok: false; error: string } {
  if (typeof password !== "string" || password.length < MIN_PASSWORD_LENGTH) {
    return {
      ok: false,
      error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters`,
    };
  }
  if (Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES) {
    return {
      ok: false,
      error: `Password must be at most ${MAX_PASSWORD_BYTES} bytes`,
    };
  }

  const lower = password.toLowerCase();
  if (COMMON_PASSWORDS.has(lower)) {
    return {
      ok: false,
      error: "This password is too common. Please choose a stronger password",
    };
  }

  if (context.email) {
    const localPart = context.email.split("@")[0]?.toLowerCase() || "";
    if (localPart.length >= 4 && lower.includes(localPart)) {
      return {
        ok: false,
        error: "Password must not contain your email address",
      };
    }
  }

  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/\d/.test(password)) classes++;
  if (/[^a-zA-Z0-9]/.test(password)) classes++;

  if (classes < 3) {
    return {
      ok: false,
      error:
        "Password must include at least 3 of: uppercase letter, lowercase letter, number, and symbol",
    };
  }

  return { ok: true };
}
