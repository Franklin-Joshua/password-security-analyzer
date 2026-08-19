/**
 * generator.js — F10: Cryptographically Secure Password Generator
 * Password Security Analyzer
 *
 * Generates strong, unbiased passwords using Web Crypto API.
 *
 * SECURITY & MATHEMATICAL GUARANTEES:
 *   1. USES window.crypto.getRandomValues() EXCLUSIVELY.
 *      Math.random() is strictly prohibited.
 *   2. UNBIASED SELECTION VIA REJECTION SAMPLING:
 *      Eliminates modulo bias (where 2^32 % poolSize favors earlier characters).
 *   3. GUARANTEED CLASS REPRESENTATION:
 *      Ensures at least one character from every selected class is present.
 *   4. UNBIASED SHUFFLE:
 *      Fisher-Yates shuffle using crypto.getRandomValues() with rejection sampling.
 *   5. TRANSIENT MEMORY ONLY:
 *      Generated passwords are never logged, stored in storage APIs, or sent anywhere.
 *
 * @module generator
 */

// ── Character Sets ─────────────────────────────────────────────────────────────
export const CHARACTER_SETS = Object.freeze({
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits:    "0123456789",
  symbols:   "!@#$%^&*()_+-=[]{}|;:,.<>?",
});

/**
 * Draw an unbiased random integer in [0, maxExclusive) using Web Crypto API
 * and Rejection Sampling.
 *
 * Why Rejection Sampling?
 *   A 32-bit unsigned integer ranges from 0 to 2^32 - 1 (4,294,967,295).
 *   If maxExclusive (pool size N) does not divide 2^32 evenly, a naive `val % N`
 *   biases earlier indices.
 *   Rejection sampling discards any random draw above floor(2^32 / N) * N,
 *   guaranteeing a uniform distribution over [0, N - 1].
 *
 * @param {number} maxExclusive - Upper limit (exclusive). Must be > 0 and <= 2^32.
 * @returns {number} Integer in range 0 <= result < maxExclusive.
 */
export function getUnbiasedRandomInt(maxExclusive) {
  if (typeof maxExclusive !== "number" || maxExclusive <= 0 || !Number.isInteger(maxExclusive)) {
    throw new Error(`getUnbiasedRandomInt: maxExclusive must be a positive integer, got ${maxExclusive}`);
  }

  if (maxExclusive === 1) return 0;

  const UINT32_MAX = 4294967296; // 2^32
  const limit = Math.floor(UINT32_MAX / maxExclusive) * maxExclusive;
  const array = new Uint32Array(1);

  while (true) {
    window.crypto.getRandomValues(array);
    const val = array[0];
    if (val < limit) {
      return val % maxExclusive;
    }
    // Discard and redraw if val >= limit (rejection step)
  }
}

/**
 * Selects an unbiased random character from a string or character array.
 * @param {string|string[]} charPool
 * @returns {string}
 */
function pickRandomChar(charPool) {
  const index = getUnbiasedRandomInt(charPool.length);
  return charPool[index];
}

/**
 * Shuffles an array in-place using Fisher-Yates and Web Crypto API.
 * @template T
 * @param {T[]} array
 * @returns {T[]}
 */
export function secureShuffle(array) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = getUnbiasedRandomInt(i + 1);
    const temp = array[i];
    array[i] = array[j];
    array[j] = temp;
  }
  return array;
}

/**
 * Default options for password generation.
 */
export const DEFAULT_GENERATOR_OPTIONS = Object.freeze({
  length: 16,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
});

/**
 * Generates a cryptographically secure password based on user configurations.
 *
 * @param {Object} [options]
 * @param {number}  [options.length=16]      - Length of password (8 to 64).
 * @param {boolean} [options.lowercase=true] - Include lowercase characters (a-z).
 * @param {boolean} [options.uppercase=true] - Include uppercase characters (A-Z).
 * @param {boolean} [options.digits=true]    - Include numeric digits (0-9).
 * @param {boolean} [options.symbols=true]   - Include special symbols.
 * @returns {string} The generated password.
 * @throws {Error} If invalid options or no character class selected.
 */
export function generatePassword(options = {}) {
  const opts = { ...DEFAULT_GENERATOR_OPTIONS, ...options };

  const length = Math.max(8, Math.min(64, Math.floor(Number(opts.length) || 16)));

  const activeClasses = [];
  if (opts.lowercase) activeClasses.push(CHARACTER_SETS.lowercase);
  if (opts.uppercase) activeClasses.push(CHARACTER_SETS.uppercase);
  if (opts.digits)    activeClasses.push(CHARACTER_SETS.digits);
  if (opts.symbols)   activeClasses.push(CHARACTER_SETS.symbols);

  if (activeClasses.length === 0) {
    throw new Error("At least one character class must be selected for password generation.");
  }

  const combinedPool = activeClasses.join("");
  const passwordChars = [];

  // Step 1: Class representation guarantee.
  // Pick at least 1 random character from each selected class.
  for (const set of activeClasses) {
    passwordChars.push(pickRandomChar(set));
  }

  // Step 2: Fill remaining slots from the combined pool.
  while (passwordChars.length < length) {
    passwordChars.push(pickRandomChar(combinedPool));
  }

  // Step 3: Unbiased Fisher-Yates shuffle to scramble class-guaranteed positions.
  secureShuffle(passwordChars);

  return passwordChars.join("");
}

/**
 * Copies text to the system clipboard using the asynchronous Clipboard API.
 *
 * @param {string} text - The text to copy.
 * @returns {Promise<boolean>} True if successful, false otherwise.
 */
export async function copyToClipboard(text) {
  if (!text) return false;

  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (err) {
      console.warn("[generator] Clipboard writeText failed:", err);
    }
  }

  return false;
}
