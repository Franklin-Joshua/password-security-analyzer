/**
 * recommendations.js — F6: Actionable recommendation generation
 * Password Security Analyzer
 *
 * Generates a prioritised, non-redundant list of actionable recommendations
 * derived from actual detected findings — NOT a fixed generic list.
 *
 * DESIGN PRINCIPLE:
 *   Recommendations must reflect the specific weaknesses detected.
 *   Do not suggest "add an uppercase letter, number, and symbol" as a universal fix.
 *   Prioritise by severity (high → medium → low).
 *   Recommend modern practices (length, diversity, manager) not just rule additions.
 *
 * SECURITY INVARIANTS:
 *   - No password values in this module.
 *   - No network requests.
 *   - No storage access.
 *
 * @module analyzer/recommendations
 */

import { SEVERITY } from "./patterns.js";

/**
 * @typedef {Object} Recommendation
 * @property {string} priority  - "high" | "medium" | "low"
 * @property {string} message   - Concise, actionable, user-facing text.
 * @property {string} [source]  - Internal type tag for the finding that triggered this.
 */

/**
 * Generates a prioritised list of recommendations from analysis results.
 *
 * @param {import('./composition.js').CompositionResult}  composition
 * @param {import('./patterns.js').PatternAnalysisResult} patternResult
 * @param {import('./scoring.js').ScoringResult}          scoringResult
 * @returns {Recommendation[]}
 */
export function generateRecommendations(composition, patternResult, scoringResult) {
  /** @type {Recommendation[]} */
  const recs = [];
  const findingTypes = new Set(patternResult.findings.map(f => f.type));
  const score = scoringResult.score;

  // ── Helper to add a recommendation (deduped by source) ─────────────────────
  const seen = new Set();
  function add(priority, message, source) {
    if (!seen.has(source)) {
      seen.add(source);
      recs.push({ priority, message, source });
    }
  }

  // ── HIGH PRIORITY ──────────────────────────────────────────────────────────

  if (findingTypes.has("common-password")) {
    add("high",
      "This password is extremely common and will be guessed immediately. Choose something entirely different.",
      "common-password");
  }

  if (findingTypes.has("leetspeak-match")) {
    add("high",
      "Substituting letters with symbols (e.g., @ for a, 0 for o) is a well-known tactic — attackers test these automatically. Choose a different base word.",
      "leetspeak-match");
  }

  if (findingTypes.has("context-similarity")) {
    add("high",
      "Avoid using your username, name, or personal information in your password.",
      "context-similarity");
  }

  if (findingTypes.has("repeated-pattern")) {
    add("high",
      "Your password is mostly a repeating pattern. Vary your characters significantly.",
      "repeated-pattern");
  }

  // ── LENGTH RECOMMENDATIONS ─────────────────────────────────────────────────
  if (composition.length < 8) {
    add("high",
      "Your password is too short. Aim for at least 12–16 characters.",
      "length-critical");
  } else if (composition.length < 12) {
    add("medium",
      "Increase the password length to at least 12 characters for better resistance to brute-force attacks.",
      "length-short");
  } else if (composition.length < 16 && score < 60) {
    add("low",
      "A longer password (16+ characters) significantly increases entropy. Consider using a passphrase.",
      "length-moderate");
  }

  // ── REPETITION ─────────────────────────────────────────────────────────────
  if (findingTypes.has("repeated-characters")) {
    add("medium",
      "Avoid repeating the same character multiple times consecutively.",
      "repeated-characters");
  }

  // ── SEQUENTIAL ─────────────────────────────────────────────────────────────
  if (findingTypes.has("sequential-characters")) {
    add("medium",
      "Avoid predictable sequences like '123456' or 'abcdef' — these are tried first by attackers.",
      "sequential-characters");
  }

  // ── KEYBOARD WALKS ─────────────────────────────────────────────────────────
  if (findingTypes.has("keyboard-walk")) {
    add("medium",
      "Avoid keyboard patterns like 'qwerty' or 'asdf' — these are among the first patterns tested.",
      "keyboard-walk");
  }

  // ── LEETSPEAK (partial match) ───────────────────────────────────────────────
  if (findingTypes.has("leetspeak-contains-common")) {
    add("medium",
      "Your password contains a leet-substituted common word. Try a less predictable base.",
      "leetspeak-contains-common");
  }

  // ── CONTEXT FRAGMENT ───────────────────────────────────────────────────────
  if (findingTypes.has("context-fragment")) {
    add("medium",
      "Your password contains part of your username or personal information. Remove personal references.",
      "context-fragment");
  }

  // ── CHARACTER CLASS DIVERSITY ──────────────────────────────────────────────
  if (!composition.hasUppercase && !composition.hasSymbols) {
    add("medium",
      "Add uppercase letters and symbols to increase character diversity.",
      "no-upper-symbol");
  } else if (!composition.hasUppercase) {
    add("low",
      "Adding uppercase letters increases the effective character pool size.",
      "no-uppercase");
  } else if (!composition.hasSymbols) {
    add("low",
      "Adding symbols (e.g., !, @, #, $) increases the effective character pool size.",
      "no-symbols");
  }

  if (!composition.hasDigits && composition.classCount < 3) {
    add("low",
      "Including digits can increase character variety.",
      "no-digits");
  }

  // ── LOW UNIQUE RATIO ───────────────────────────────────────────────────────
  if (composition.uniqueRatio < 0.5 && composition.length >= 8) {
    add("medium",
      "Many of your characters are repeated. Use a greater variety of different characters.",
      "low-unique-ratio");
  }

  // ── GENERAL BEST PRACTICE (only shown when score is low and no better rec covers it) ──
  if (score < 40 && recs.length <= 2) {
    add("low",
      "Consider using a password manager to generate and store a unique, random password for each account.",
      "password-manager");
  }

  if (score >= 40 && score < 80) {
    add("low",
      "Consider using a passphrase — a sequence of several unrelated words — for a long and memorable password.",
      "passphrase-suggestion");
  }

  // ── ALREADY STRONG ─────────────────────────────────────────────────────────
  if (score >= 80 && recs.length === 0) {
    recs.push({
      priority: "low",
      message: "This password appears strong. Ensure it is unique and not reused across other accounts.",
      source: "already-strong",
    });
  }

  // Sort by priority: high → medium → low
  const ORDER = { high: 0, medium: 1, low: 2 };
  recs.sort((a, b) => ORDER[a.priority] - ORDER[b.priority]);

  return Object.freeze(recs);
}
