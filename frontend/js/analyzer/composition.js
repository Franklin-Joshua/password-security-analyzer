/**
 * composition.js — F2: Rule-based composition analysis
 * Password Security Analyzer
 *
 * Analyses the character-class makeup of a password.
 *
 * SECURITY INVARIANTS:
 *   - The password is read-only; it is never mutated or stored.
 *   - No network requests.
 *   - No storage API access.
 *   - The password value is never included in the returned object.
 *
 * @module analyzer/composition
 */

// ── Unicode-aware character classification ────────────────────────────────────
// We use explicit Unicode property escapes where supported (ES2018+, all
// modern browsers). Fallback regex covers the ASCII subset.

const RE_LOWERCASE  = /\p{Ll}/u;   // Unicode lowercase letter
const RE_UPPERCASE  = /\p{Lu}/u;   // Unicode uppercase letter
const RE_DIGIT      = /\p{Nd}/u;   // Unicode decimal digit
// "Symbol" for our purposes means a printable non-alphanumeric, non-whitespace char.
// We detect by exclusion: not a letter, not a digit, not whitespace.
const RE_WHITESPACE = /\s/;

/**
 * Classifies a single character into one of the four main classes.
 * @param {string} char - A single code-point (use [...password] to iterate).
 * @returns {{ lowercase: boolean, uppercase: boolean, digit: boolean,
 *             symbol: boolean, whitespace: boolean }}
 */
function classifyChar(char) {
  if (RE_WHITESPACE.test(char)) return { lowercase: false, uppercase: false, digit: false, symbol: false, whitespace: true };
  if (RE_DIGIT.test(char))      return { lowercase: false, uppercase: false, digit: true,  symbol: false, whitespace: false };
  if (RE_LOWERCASE.test(char))  return { lowercase: true,  uppercase: false, digit: false, symbol: false, whitespace: false };
  if (RE_UPPERCASE.test(char))  return { lowercase: false, uppercase: true,  digit: false, symbol: false, whitespace: false };
  // Anything else (printable non-alphanumeric, non-whitespace) = symbol.
  return                        { lowercase: false, uppercase: false, digit: false, symbol: true,  whitespace: false };
}

/**
 * Analyses the character composition of a password.
 *
 * @param {string} password - The password string. Must not be empty-checked here;
 *   the caller (analyzer.js) handles the empty case.
 * @returns {CompositionResult}
 *
 * @typedef {Object} CompositionResult
 * @property {number} length               - Total character count (Unicode code-points).
 * @property {boolean} hasLowercase        - At least one lowercase letter.
 * @property {boolean} hasUppercase        - At least one uppercase letter.
 * @property {boolean} hasDigits           - At least one digit.
 * @property {boolean} hasSymbols          - At least one symbol.
 * @property {boolean} hasWhitespace       - At least one whitespace character.
 * @property {boolean} hasUnicode          - Characters outside the Basic Latin block.
 * @property {number} lowercaseCount       - Count of lowercase letters.
 * @property {number} uppercaseCount       - Count of uppercase letters.
 * @property {number} digitCount           - Count of digits.
 * @property {number} symbolCount          - Count of symbols.
 * @property {number} whitespaceCount      - Count of whitespace characters.
 * @property {number} unicodeCount         - Count of non-ASCII characters.
 * @property {number} uniqueCount          - Count of distinct code-points.
 * @property {number} uniqueRatio          - uniqueCount / length (0 when length=0).
 * @property {number} classCount           - Number of distinct classes present (0–5).
 */
export function analyzeComposition(password) {
  // Use spread to correctly iterate Unicode code-points (handles surrogate pairs).
  const chars = [...password];
  const length = chars.length;

  let lowercaseCount  = 0;
  let uppercaseCount  = 0;
  let digitCount      = 0;
  let symbolCount     = 0;
  let whitespaceCount = 0;
  let unicodeCount    = 0;

  const seen = new Set();

  for (const ch of chars) {
    seen.add(ch);
    const c = classifyChar(ch);
    if (c.lowercase)  lowercaseCount++;
    if (c.uppercase)  uppercaseCount++;
    if (c.digit)      digitCount++;
    if (c.symbol)     symbolCount++;
    if (c.whitespace) whitespaceCount++;
    // Non-ASCII check: code-point > 127
    if (ch.codePointAt(0) > 127) unicodeCount++;
  }

  const hasLowercase  = lowercaseCount  > 0;
  const hasUppercase  = uppercaseCount  > 0;
  const hasDigits     = digitCount      > 0;
  const hasSymbols    = symbolCount     > 0;
  const hasWhitespace = whitespaceCount > 0;
  const hasUnicode    = unicodeCount    > 0;

  const uniqueCount = seen.size;
  const uniqueRatio = length > 0 ? uniqueCount / length : 0;

  // classCount: count the main four classes (whitespace excluded from class bonus
  // because most password policies don't reward whitespace directly).
  const classCount = [hasLowercase, hasUppercase, hasDigits, hasSymbols]
    .filter(Boolean).length;

  return Object.freeze({
    length,
    hasLowercase,
    hasUppercase,
    hasDigits,
    hasSymbols,
    hasWhitespace,
    hasUnicode,
    lowercaseCount,
    uppercaseCount,
    digitCount,
    symbolCount,
    whitespaceCount,
    unicodeCount,
    uniqueCount,
    uniqueRatio,
    classCount,
  });
}
