/**
 * crackTime.js — F12: Educational Crack-Time Estimation
 * Password Security Analyzer
 *
 * Provides an educational heuristic estimate of the time required to guess a password
 * based on its penalty-adjusted entropy bits and an assumed guessing rate.
 *
 * CRITICAL EDUCATIONAL DISCLAIMER:
 *   Entropy does NOT equal actual crack time.
 *   This estimate is an educational mathematical model. It does not predict:
 *     - Targeted dictionary/rule attacks or credential stuffing.
 *     - Passwords compromised via data breaches (which can be cracked instantly).
 *     - Specific hardware capabilities or future quantum computing.
 *
 * @module crackTime
 */

/**
 * Standard hypothetical guessing rates (guesses per second).
 */
export const GUESSING_RATES = Object.freeze({
  // Fast offline GPU cracking (e.g., hashcat on 8x RTX 4090 cracking unsalted MD5/SHA1)
  OFFLINE_FAST: 1e10, // 10,000,000,000 guesses/sec
  // Slow offline cracking (e.g., memory-hard KDF like bcrypt, Argon2id with high cost)
  OFFLINE_SLOW: 1e4,  // 10,000 guesses/sec
  // Online rate-limited web form attack
  ONLINE_LIMITED: 100, // 100 guesses/sec
});

/**
 * Formats seconds into a human-readable duration string.
 * Prevents overflow for very large entropy values.
 *
 * @param {number} seconds
 * @returns {string} Human-readable time duration.
 */
export function formatCrackDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "Instant";
  if (seconds < 1) return "Instant (< 1 second)";
  if (seconds < 60) return `${Math.round(seconds)} seconds`;

  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} minutes`;

  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)} hours`;

  const days = hours / 24;
  if (days < 365) return `${Math.round(days)} days`;

  const years = days / 365.25;
  if (years < 100) return `${Math.round(years)} years`;

  const centuries = years / 100;
  if (centuries < 10000) return `${Math.round(centuries).toLocaleString()} centuries`;

  if (years < 1e15) return `${years.toExponential(1)} years`;

  return "Trillions of centuries (> 10^30 years)";
}

/**
 * Computes an educational crack-time estimate for a given penalty-adjusted entropy value.
 *
 * @param {number} adjustedEntropyBits - Penalty-adjusted entropy in bits.
 * @param {number} [guessesPerSecond=GUESSING_RATES.OFFLINE_FAST] - Hypothetical attack rate.
 * @returns {Object} Crack time result.
 */
export function estimateCrackTime(adjustedEntropyBits, guessesPerSecond = GUESSING_RATES.OFFLINE_FAST) {
  const bits = Math.max(0, Number(adjustedEntropyBits) || 0);

  if (bits === 0) {
    return Object.freeze({
      estimatedSeconds: 0,
      formattedDisplay: "Instant (< 1 second)",
      guessesPerSecond,
      adjustedEntropyBits: 0,
      disclaimer: "Passwords with 0 bits of effective entropy can be guessed instantly.",
    });
  }

  let estimatedSeconds = 0;
  let formattedDisplay = "";

  // Safe exponentiation handling for large bit counts (> 1024 bits causes Infinity in JS)
  if (bits > 100) {
    // 2^100 = ~1.26e30 guesses. At 1e10 guesses/sec = 1.26e20 seconds = > 3 trillion years.
    estimatedSeconds = Infinity;
    formattedDisplay = "Trillions of centuries (> 10^30 years)";
  } else {
    const totalGuesses = Math.pow(2, bits);
    estimatedSeconds = totalGuesses / guessesPerSecond;
    formattedDisplay = formatCrackDuration(estimatedSeconds);
  }

  return Object.freeze({
    estimatedSeconds,
    formattedDisplay,
    guessesPerSecond,
    adjustedEntropyBits: parseFloat(bits.toFixed(2)),
    disclaimer:
      `Based on ~${bits.toFixed(1)} bits of effective entropy and a hypothetical offline rate of ` +
      `${guessesPerSecond.toExponential(0)} guesses/sec. Reused or breached passwords can be ` +
      `compromised instantly regardless of theoretical entropy.`,
  });
}
