/**
 * scoring.js — F5: Composite scoring and rating
 * Password Security Analyzer
 *
 * Computes a deterministic 0–100 composite score from composition,
 * pattern, and entropy analysis results.
 *
 * DESIGN PRINCIPLE (from docs/scope.md §3.2 and §5.5):
 *   The score must NOT be a simple composition checklist.
 *   Long-but-predictable passwords are penalised.
 *   The model is transparent and documented in docs/scoring-model.md.
 *
 * SECURITY INVARIANTS:
 *   - No password values appear in this module.
 *   - No network requests.
 *   - No storage access.
 *
 * @module analyzer/scoring
 */

import { SCORING, RATING_BANDS } from "./constants.js";

/**
 * Computes the composite password strength score (0–100).
 *
 * Formula overview:
 *
 *   rawScore = lengthBonus
 *            + classBonus
 *            + uniqueBonus
 *            + entropyBonus
 *            - repetitionPenalty
 *            - sequencePenalty
 *            - keyboardPenalty
 *            - commonPasswordPenalty
 *            - leetspeakPenalty
 *            - contextPenalty
 *
 *   score = clamp(rawScore, 0, 100)
 *
 * See docs/scoring-model.md for full explanation.
 *
 * @param {import('./composition.js').CompositionResult} composition
 * @param {import('./patterns.js').PatternAnalysisResult} patternResult
 * @param {import('./entropy.js').EntropyResult}          entropyResult
 * @returns {ScoringResult}
 *
 * @typedef {Object} ScoringResult
 * @property {number} score           - Final composite score (0–100, integer).
 * @property {string} rating          - Human-readable rating label.
 * @property {string} ratingCssClass  - CSS class for the rating label.
 * @property {Object} breakdown       - Detailed score breakdown for transparency.
 */
export function computeScore(composition, patternResult, entropyResult) {
  const S = SCORING;

  // ── POSITIVE CONTRIBUTIONS ─────────────────────────────────────────────────

  // 1. Length bonus
  //    First LENGTH_BONUS_INFLECTION chars: full points per char.
  //    Remaining chars beyond inflection: half points per char.
  //    Hard-capped at LENGTH_BONUS_CAP.
  let lengthBonus = 0;
  const len = composition.length;
  if (len <= S.LENGTH_BONUS_INFLECTION) {
    lengthBonus = len * S.LENGTH_POINTS_PER_CHAR;
  } else {
    lengthBonus = S.LENGTH_BONUS_INFLECTION * S.LENGTH_POINTS_PER_CHAR
                + (len - S.LENGTH_BONUS_INFLECTION) * (S.LENGTH_POINTS_PER_CHAR / 2);
  }
  lengthBonus = Math.min(lengthBonus, S.LENGTH_BONUS_CAP);

  // 2. Character-class bonus
  //    Points per distinct class (lowercase, uppercase, digits, symbols).
  const classBonus = composition.classCount * S.CLASS_POINTS_PER_CLASS;

  // 3. Unique-character ratio bonus
  //    High uniqueRatio (many distinct characters) → bonus up to UNIQUE_RATIO_MAX.
  const uniqueBonus = composition.uniqueRatio * S.UNIQUE_RATIO_MAX;

  // 4. Entropy contribution
  //    We use the ADJUSTED entropy (already penalised for patterns) so that
  //    structural weaknesses are reflected even at this stage.
  //    Capped to prevent extreme long passwords from dominating the score.
  const entropyContrib = Math.min(
    entropyResult.adjusted * S.ENTROPY_POINTS_PER_BIT,
    S.ENTROPY_CONTRIBUTION_CAP,
  );

  const rawPositive = lengthBonus + classBonus + uniqueBonus + entropyContrib;

  // ── NEGATIVE PENALTIES ─────────────────────────────────────────────────────

  // 5. Repetition penalty
  //    Proportional to the fraction of the password that is repeated chars.
  //    A password that is entirely one character gets the maximum penalty.
  const repetitionPenalty = patternResult.repeatedRatio * S.REPETITION_PENALTY_MAX;

  // 6. Sequential-run penalty
  const seqFindings = patternResult.findings.filter(f =>
    f.type === "sequential-characters" || f.type === "repeated-pattern"
  );
  const sequencePenalty = Math.min(
    seqFindings.length * S.SEQUENCE_PENALTY_PER_FIND,
    S.SEQUENCE_PENALTY_CAP,
  );

  // 7. Keyboard-walk penalty
  const walkFindings = patternResult.findings.filter(f => f.type === "keyboard-walk");
  const keyboardPenalty = Math.min(
    walkFindings.length * S.KEYBOARD_PENALTY_PER_FIND,
    S.KEYBOARD_PENALTY_CAP,
  );

  // 8. Common-password penalty (largest possible single penalty)
  const commonPenalty = patternResult.isCommonPassword ? S.COMMON_PASSWORD_PENALTY : 0;

  // 9. Leetspeak match penalty
  const leetPenalty = patternResult.isLeetspeakMatch ? S.LEET_MATCH_PENALTY : 0;

  // 10. Context (username) similarity penalty
  const hasContextFinding = patternResult.findings.some(f =>
    f.type === "context-similarity" || f.type === "context-fragment"
  );
  const contextPenalty = hasContextFinding ? S.CONTEXT_PENALTY : 0;

  const totalPenalty = repetitionPenalty + sequencePenalty + keyboardPenalty
                     + commonPenalty + leetPenalty + contextPenalty;

  // ── FINAL SCORE ────────────────────────────────────────────────────────────
  const rawScore = rawPositive - totalPenalty;
  const score    = Math.round(Math.max(0, Math.min(rawScore, S.MAX_RAW)));

  // ── RATING ────────────────────────────────────────────────────────────────
  const band = RATING_BANDS.find(b => score >= b.min && score <= b.max)
    ?? RATING_BANDS[0]; // Fallback to Very Weak (should never be needed).

  const breakdown = Object.freeze({
    // Positive
    lengthBonus:       parseFloat(lengthBonus.toFixed(1)),
    classBonus:        parseFloat(classBonus.toFixed(1)),
    uniqueBonus:       parseFloat(uniqueBonus.toFixed(1)),
    entropyContrib:    parseFloat(entropyContrib.toFixed(1)),
    rawPositive:       parseFloat(rawPositive.toFixed(1)),
    // Negative
    repetitionPenalty: parseFloat(repetitionPenalty.toFixed(1)),
    sequencePenalty:   parseFloat(sequencePenalty.toFixed(1)),
    keyboardPenalty:   parseFloat(keyboardPenalty.toFixed(1)),
    commonPenalty,
    leetPenalty,
    contextPenalty,
    totalPenalty:      parseFloat(totalPenalty.toFixed(1)),
    // Summary
    rawScore:          parseFloat(rawScore.toFixed(1)),
  });

  return Object.freeze({
    score,
    rating:         band.label,
    ratingCssClass: band.cssClass,
    breakdown,
  });
}
