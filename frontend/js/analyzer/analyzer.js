/**
 * analyzer.js — Public API for the Password Security Analyzer
 *
 * Single entry point that orchestrates all analysis modules.
 * Consumers (UI, tests) should import only this file.
 *
 * SECURITY INVARIANTS (from docs/scope.md §3.1):
 *   1. The plaintext password is NEVER included in the returned result object.
 *   2. No network requests are made.
 *   3. No storage APIs are accessed.
 *   4. The password is never logged.
 *   5. The password is never mutated.
 *
 * @module analyzer/analyzer
 */

import { analyzeComposition } from "./composition.js";
import { analyzePatterns }    from "./patterns.js";
import { analyzeEntropy }     from "./entropy.js";
import { computeScore }       from "./scoring.js";
import { generateRecommendations } from "./recommendations.js";

/**
 * @typedef {Object} AnalysisResult
 *
 * @property {number}   score          - Composite strength score (0–100).
 * @property {string}   rating         - Human-readable rating (e.g., "Very Weak").
 * @property {string}   ratingCssClass - CSS class for the rating element.
 *
 * @property {number}   length                  - Password length (Unicode code-points).
 * @property {Object}   characterClasses        - Boolean flags for each class.
 * @property {boolean}  characterClasses.lowercase
 * @property {boolean}  characterClasses.uppercase
 * @property {boolean}  characterClasses.digits
 * @property {boolean}  characterClasses.symbols
 * @property {boolean}  characterClasses.whitespace
 * @property {boolean}  characterClasses.unicode
 * @property {number}   classCount              - Number of distinct classes used.
 * @property {number}   uniqueCount             - Count of distinct characters.
 * @property {number}   uniqueRatio             - uniqueCount / length.
 *
 * @property {Object}   entropy
 * @property {number}   entropy.theoretical     - Theoretical entropy (bits).
 * @property {number}   entropy.adjusted        - Penalty-adjusted entropy (bits).
 * @property {number}   entropy.poolSize        - Effective alphabet size used.
 * @property {boolean}  entropy.isEstimated     - True if Unicode reduced precision.
 *
 * @property {Array}    patterns                - Detected pattern findings.
 * @property {number}   repeatedRatio           - Fraction of password that is repeated chars.
 *
 * @property {Object}   scoreBreakdown          - Transparent per-factor breakdown.
 * @property {Array}    recommendations         - Prioritised, actionable suggestions.
 *
 * @property {Object}   metadata
 * @property {string}   metadata.analyzedAt     - ISO timestamp of analysis.
 * @property {string}   metadata.disclaimer     - Reminder that score is heuristic.
 */

// Disclaimer attached to every result to reinforce the heuristic nature.
const SCORE_DISCLAIMER =
  "This score is an application-specific heuristic estimate. " +
  "It does not represent crack-time, NIST compliance, or OWASP certification.";

/**
 * Analyses the strength of a password.
 *
 * @param {string} password        - The password to analyse. Must be a string.
 * @param {string} [context=""]    - Optional username or personal name for
 *                                   context-similarity detection. Must be a
 *                                   string. Never transmitted anywhere.
 * @returns {AnalysisResult}
 * @throws {TypeError} If password is not a string.
 */
export function analyzePassword(password, context = "") {
  // ── Input validation ────────────────────────────────────────────────────────
  if (typeof password !== "string") {
    throw new TypeError(`analyzePassword: password must be a string, got ${typeof password}`);
  }
  if (typeof context !== "string") {
    throw new TypeError(`analyzePassword: context must be a string, got ${typeof context}`);
  }

  // ── Empty password fast-path ────────────────────────────────────────────────
  if (password.length === 0) {
    return Object.freeze({
      score:          0,
      rating:         "Very Weak",
      ratingCssClass: "rating-very-weak",
      length:         0,
      characterClasses: Object.freeze({
        lowercase: false, uppercase: false,
        digits: false, symbols: false,
        whitespace: false, unicode: false,
      }),
      classCount:    0,
      uniqueCount:   0,
      uniqueRatio:   0,
      entropy: Object.freeze({ theoretical: 0, adjusted: 0, poolSize: 0, isEstimated: false }),
      patterns:      Object.freeze([]),
      repeatedRatio: 0,
      scoreBreakdown: Object.freeze({}),
      recommendations: Object.freeze([{
        priority: "high",
        message: "Enter a password to begin analysis.",
        source: "empty",
      }]),
      metadata: Object.freeze({
        analyzedAt: new Date().toISOString(),
        disclaimer: SCORE_DISCLAIMER,
      }),
    });
  }

  // ── Core analysis pipeline ─────────────────────────────────────────────────
  // 1. Composition (F2)
  const composition = analyzeComposition(password);

  // 2. Pattern detection (F3)
  //    Context is used ONLY locally — never transmitted.
  const patternResult = analyzePatterns(password, context);

  // 3. Entropy (F4)
  const entropyResult = analyzeEntropy(composition, patternResult);

  // 4. Scoring (F5)
  const scoringResult = computeScore(composition, patternResult, entropyResult);

  // 5. Recommendations (F6)
  const recommendations = generateRecommendations(composition, patternResult, scoringResult);

  // ── Build result object ────────────────────────────────────────────────────
  // CRITICAL: The plaintext password is NOT included in this object.
  return Object.freeze({
    score:          scoringResult.score,
    rating:         scoringResult.rating,
    ratingCssClass: scoringResult.ratingCssClass,

    length: composition.length,
    characterClasses: Object.freeze({
      lowercase:  composition.hasLowercase,
      uppercase:  composition.hasUppercase,
      digits:     composition.hasDigits,
      symbols:    composition.hasSymbols,
      whitespace: composition.hasWhitespace,
      unicode:    composition.hasUnicode,
    }),
    classCount:  composition.classCount,
    uniqueCount: composition.uniqueCount,
    uniqueRatio: composition.uniqueRatio,

    entropy: entropyResult,

    patterns:      patternResult.findings,
    repeatedRatio: patternResult.repeatedRatio,

    scoreBreakdown: scoringResult.breakdown,

    recommendations,

    metadata: Object.freeze({
      analyzedAt: new Date().toISOString(),
      disclaimer: SCORE_DISCLAIMER,
    }),
  });
}
