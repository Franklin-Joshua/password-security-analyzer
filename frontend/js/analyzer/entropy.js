/**
 * entropy.js — F4: Entropy estimation
 * Password Security Analyzer
 *
 * Estimates password entropy in bits based on observed character classes.
 *
 * IMPORTANT DISCLAIMER (documented per scope.md §5.4):
 *   This is an heuristic estimate, NOT a guaranteed measure of real-world
 *   guessability. It does not model:
 *     - Markov-chain or neural-network cracking models.
 *     - Known-word frequency in password corpora.
 *     - Hardware-specific cracking speeds.
 *   The penalty-adjusted entropy is NOT equivalent to crack-time estimation.
 *   See docs/scoring-model.md for a full explanation of the limitations.
 *
 * SECURITY INVARIANTS:
 *   - The password is read-only and never stored.
 *   - No network requests.
 *   - No storage API access.
 *   - The password value is never included in the returned object.
 *
 * @module analyzer/entropy
 */

import { POOL } from "./constants.js";

// ── Entropy formula ─────────────────────────────────────────────────────────
// Theoretical entropy = log2(poolSize ^ length) = length × log2(poolSize)
//
// poolSize is derived from the *union* of character classes actually present
// in the password. We sum the pool sizes of observed classes rather than
// blindly using 95 (full printable ASCII) for every password.
//
// Limitation: When Unicode characters are present we add a conservative
// extension (POOL.unicode) and annotate the result as an estimate. We do
// NOT claim precision for Unicode passwords because the effective generator
// alphabet is unknown.

const LOG2 = Math.log2;

/**
 * Computes the effective character pool size based on the composition result.
 *
 * @param {import('./composition.js').CompositionResult} composition
 * @returns {{ poolSize: number, isEstimated: boolean }}
 *   poolSize    — effective alphabet size
 *   isEstimated — true if Unicode characters were present (reduced precision)
 */
export function computePoolSize(composition) {
  let poolSize = 0;

  if (composition.hasLowercase)  poolSize += POOL.lowercase;
  if (composition.hasUppercase)  poolSize += POOL.uppercase;
  if (composition.hasDigits)     poolSize += POOL.digits;
  if (composition.hasSymbols)    poolSize += POOL.symbols;
  if (composition.hasWhitespace) poolSize += POOL.whitespace;

  const isEstimated = composition.hasUnicode;
  if (isEstimated) {
    // Conservative extension. We cannot know the user's actual Unicode range,
    // so we document this limitation rather than pretending accuracy.
    poolSize += POOL.unicode;
  }

  // Minimum pool size of 1 to avoid log2(0).
  return { poolSize: Math.max(poolSize, 1), isEstimated };
}

/**
 * Estimates the theoretical (unadjusted) entropy of the password.
 *
 * entropy = length × log2(poolSize)
 *
 * @param {number} length        - Password length in Unicode code-points.
 * @param {number} poolSize      - Effective character pool size.
 * @returns {number}             - Entropy in bits (0 if length = 0).
 */
export function computeTheoreticalEntropy(length, poolSize) {
  if (length === 0 || poolSize <= 1) return 0;
  return length * LOG2(poolSize);
}

/**
 * Computes a penalty-adjusted entropy estimate.
 *
 * This reduces the theoretical entropy based on detected structural weaknesses.
 * The penalty factors are proportional — a password that is entirely a common
 * word receives maximum reduction; a partially weak password receives partial
 * reduction.
 *
 * The formula is:
 *   adjustedEntropy = theoreticalEntropy × (1 - penaltyFactor)
 *
 * where penaltyFactor ∈ [0, 1] and is derived from:
 *   - repeatedRatio      (fraction of password that is repeated chars)
 *   - sequentialPenalty  (normalised by count of detected sequences)
 *   - commonMatch        (flat large penalty if a common-password match exists)
 *
 * @param {number} theoretical   - Theoretical entropy in bits.
 * @param {Object} patternResult - Result from analyzePatterns().
 * @returns {number}             - Penalty-adjusted entropy in bits (>= 0).
 */
export function computeAdjustedEntropy(theoretical, patternResult) {
  if (theoretical === 0) return 0;

  const { repeatedRatio, isCommonPassword, isLeetspeakMatch, findings } = patternResult;

  let penaltyFactor = 0;

  // Repetition: proportion of password that is repeated characters directly
  // reduces the information per character.
  penaltyFactor += repeatedRatio * 0.5;

  // Sequential runs: each sequence reduces effective entropy.
  const seqCount = findings.filter(f =>
    f.type === "sequential-characters" || f.type === "repeated-pattern"
  ).length;
  penaltyFactor += Math.min(seqCount * 0.15, 0.45);

  // Keyboard walks: similar to sequential.
  const walkCount = findings.filter(f => f.type === "keyboard-walk").length;
  penaltyFactor += Math.min(walkCount * 0.15, 0.30);

  // Common password: the password is essentially from a list — near-zero entropy.
  if (isCommonPassword) penaltyFactor += 0.8;

  // Leetspeak match: password is a substitution of a common password.
  if (isLeetspeakMatch) penaltyFactor += 0.6;

  // Clamp to [0, 0.97] — retain at least 3% so heavily-penalised long passwords
  // still show non-zero adjusted entropy, reflecting that length still matters.
  penaltyFactor = Math.min(penaltyFactor, 0.97);

  return Math.max(theoretical * (1 - penaltyFactor), 0);
}

/**
 * Public entry point: computes all entropy values for a password.
 *
 * @param {import('./composition.js').CompositionResult} composition
 * @param {import('./patterns.js').PatternAnalysisResult} patternResult
 * @returns {EntropyResult}
 *
 * @typedef {Object} EntropyResult
 * @property {number}  theoretical  - Theoretical entropy (bits).
 * @property {number}  adjusted     - Penalty-adjusted entropy (bits).
 * @property {number}  poolSize     - Effective character pool size used.
 * @property {boolean} isEstimated  - True if Unicode chars reduced precision.
 */
export function analyzeEntropy(composition, patternResult) {
  const { poolSize, isEstimated } = computePoolSize(composition);
  const theoretical = computeTheoreticalEntropy(composition.length, poolSize);
  const adjusted    = computeAdjustedEntropy(theoretical, patternResult);

  return Object.freeze({
    theoretical: parseFloat(theoretical.toFixed(2)),
    adjusted:    parseFloat(adjusted.toFixed(2)),
    poolSize,
    isEstimated,
  });
}
