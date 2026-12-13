/**
 * The same rules the server applies (backend/src/policy.ts and auth.ts), so mistakes show while typing.
 * The server stays the authority; it also refuses passwords found in known breaches.
 */
const COMMON = ['password', 'qwerty', '123456', 'letmein', 'welcome', 'admin', 'iloveyou', 'guardedparts', 'ethiopia', 'monkey', 'dragon'];

/** Parts of the person's own details that a password may not contain. */
export const personalWords = (fullName = '', username = '', email = '') =>
  [username, email.split('@')[0], ...fullName.split(' ')].map((w) => w.trim().toLowerCase()).filter((w) => w.length >= 4);

export function passwordChecks(pw: string, words: string[]): [string, boolean][] {
  const low = pw.toLowerCase();
  return [
    ['At least 12 characters', pw.length >= 12],
    ['Upper and lower case letters', /[a-z]/.test(pw) && /[A-Z]/.test(pw)],
    ['A number', /\d/.test(pw)],
    ['A symbol', /[^A-Za-z0-9]/.test(pw)],
    ['No common word like "password"', pw.length > 0 && !COMMON.some((w) => low.includes(w))],
    ['Not your name, username or email', pw.length > 0 && !words.some((w) => low.includes(w))],
  ];
}

/** Attributes for the inputs, with the message shown when they do not match. */
export const rules = {
  fullName: { minLength: 2, maxLength: 80, pattern: String.raw`[\p{L}\p{M} .'\-]+`, title: 'Use letters and spaces only, at least 2.' },
  username: {
    maxLength: 32,
    pattern: String.raw`[a-z][a-z0-9._\-]{2,31}`,
    title: 'Use 3 to 32 lower case letters, digits, dots or dashes, starting with a letter.',
  },
  email: { maxLength: 120, pattern: String.raw`[^@\s]+@[^@\s]+\.[^@\s]{2,}`, title: 'Enter a full address, like name@example.com.' },
  otp: { pattern: String.raw`\s*[0-9]{6}\s*`, title: 'Enter the 6 digits.' },
  anyCode: { minLength: 6, maxLength: 20, title: 'Enter 6 digits or a backup code.' },
  reason: { minLength: 10, maxLength: 300, title: 'Write at least 10 characters.' },
  partNumber: { pattern: String.raw`[A-Z0-9\-]{3,30}`, title: 'Use 3 to 30 capital letters, digits and dashes.' },
  shelf: { pattern: String.raw`[A-Z]-[0-9]{2}-[0-9]`, title: 'Use the format A-03-2.' },
};
