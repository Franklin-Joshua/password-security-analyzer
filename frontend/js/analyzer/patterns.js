/**
 * patterns.js — F3 & F9: Pattern and weakness detection
 * Password Security Analyzer
 *
 * Detects structural weaknesses:
 *   - Repeated characters / substrings
 *   - Sequential character runs (ascending & descending)
 *   - Keyboard walk patterns (QWERTY rows)
 *   - Common weak passwords (baseline list)
 *   - Leetspeak-normalised dictionary matches
 *   - Username / context similarity (F9 improvements)
 *
 * SECURITY INVARIANTS:
 *   - The password is never mutated or stored.
 *   - No network requests.
 *   - No storage API access.
 *   - The password and context values are never included in any returned object.
 *
 * @module analyzer/patterns
 */

import {
  KEYBOARD_ROWS,
  KEYBOARD_WALK_MIN_LENGTH,
  SEQ_MIN_LENGTH,
  REPEAT_MIN_RUN,
  REPEAT_RATIO_THRESHOLD,
  LEET_MAP,
  COMMON_PASSWORDS,
} from "./constants.js";

// ── Severity levels ───────────────────────────────────────────────────────────
export const SEVERITY = Object.freeze({
  LOW:    "low",
  MEDIUM: "medium",
  HIGH:   "high",
});

function finding(type, severity, description, penaltyHint, meta = {}) {
  return Object.freeze({ type, severity, description, penaltyHint, ...meta });
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. REPETITION DETECTION
// ═══════════════════════════════════════════════════════════════════════════════

export function detectRepetition(password, chars) {
  const findings = [];
  const len = chars.length;
  if (len === 0) return { findings, repeatedRatio: 0 };

  let runStart = 0;
  let repeatedCharCount = 0;

  for (let i = 1; i <= len; i++) {
    const runEnded = i === len || chars[i] !== chars[runStart];
    if (runEnded) {
      const runLen = i - runStart;
      if (runLen >= REPEAT_MIN_RUN) {
        repeatedCharCount += runLen;
        findings.push(finding(
          "repeated-characters",
          runLen >= 6 ? SEVERITY.HIGH : SEVERITY.MEDIUM,
          `Contains ${runLen} repeated consecutive characters.`,
          Math.min(runLen / len, 1),
          { runLength: runLen },
        ));
      }
      runStart = i;
    }
  }

  for (let unitLen = 2; unitLen <= 4; unitLen++) {
    if (len < unitLen * 2) continue;
    const unit = chars.slice(0, unitLen).join("");
    let allMatch = true;
    let fullRepeatCount = 0;
    for (let i = 0; i + unitLen <= len; i += unitLen) {
      const segment = chars.slice(i, i + unitLen).join("");
      if (segment === unit) {
        fullRepeatCount++;
      } else {
        allMatch = false;
        break;
      }
    }
    if (allMatch && fullRepeatCount >= 2) {
      const coveredLen = fullRepeatCount * unitLen;
      findings.push(finding(
        "repeated-pattern",
        coveredLen >= len * 0.8 ? SEVERITY.HIGH : SEVERITY.MEDIUM,
        `Password is a repeating sequence of ${unitLen} character(s) (repeated ${fullRepeatCount} times).`,
        coveredLen / len,
        { unitLength: unitLen, repeatCount: fullRepeatCount },
      ));
      break;
    }
  }

  const repeatedRatio = Math.min(repeatedCharCount / len, 1);
  return { findings, repeatedRatio };
}

// ═══════════════════════════════════════════════════════════════════════════════
// 2. SEQUENTIAL CHARACTER DETECTION
// ═══════════════════════════════════════════════════════════════════════════════

export function detectSequences(chars) {
  const findings = [];
  const len = chars.length;
  if (len < SEQ_MIN_LENGTH) return findings;

  let seqStart = 0;
  let direction = 0;

  for (let i = 1; i <= len; i++) {
    const prevCode = chars[i - 1].codePointAt(0);
    const currCode = i < len ? chars[i].codePointAt(0) : null;

    const diff = currCode !== null ? currCode - prevCode : null;
    const newDirection = diff === 1 ? 1 : diff === -1 ? -1 : 0;

    const continues = i < len && newDirection !== 0 && (direction === 0 || newDirection === direction);

    if (!continues) {
      const runLen = i - seqStart;
      if (runLen >= SEQ_MIN_LENGTH && direction !== 0) {
        const runChars = chars.slice(seqStart, i);
        const isAlphaNum = runChars.every(c => /[a-zA-Z0-9]/.test(c));
        if (isAlphaNum) {
          const dirLabel = direction === 1 ? "ascending" : "descending";
          findings.push(finding(
            "sequential-characters",
            runLen >= 5 ? SEVERITY.HIGH : SEVERITY.MEDIUM,
            `Contains a ${dirLabel} sequence of ${runLen} characters.`,
            Math.min(runLen / chars.length, 1),
            { runLength: runLen, direction: dirLabel },
          ));
        }
      }
      seqStart = i;
      direction = newDirection;
    } else {
      direction = newDirection;
    }
  }

  return findings;
}

// ═══════════════════════════════════════════════════════════════════════════════
// 3. KEYBOARD WALK DETECTION
// ═══════════════════════════════════════════════════════════════════════════════

export function detectKeyboardWalks(password) {
  const findings = [];
  const lower = password.toLowerCase();
  const detected = new Set();

  for (const row of KEYBOARD_ROWS) {
    for (let start = 0; start <= row.length - KEYBOARD_WALK_MIN_LENGTH; start++) {
      for (let len = row.length - start; len >= KEYBOARD_WALK_MIN_LENGTH; len--) {
        const walk = row.slice(start, start + len);
        const walkRev = [...walk].reverse().join("");

        for (const candidate of [walk, walkRev]) {
          if (lower.includes(candidate) && !detected.has(candidate)) {
            detected.add(candidate);
            findings.push(finding(
              "keyboard-walk",
              len >= 5 ? SEVERITY.HIGH : SEVERITY.MEDIUM,
              `Contains a keyboard pattern ("${candidate}").`,
              Math.min(len / password.length, 1),
              { matchLength: len },
            ));
          }
        }
      }
    }
  }

  return findings;
}

// ═══════════════════════════════════════════════════════════════════════════════
// 4. COMMON-PASSWORD DETECTION
// ═══════════════════════════════════════════════════════════════════════════════

export function detectCommonPassword(password) {
  if (COMMON_PASSWORDS.has(password.toLowerCase())) {
    return finding(
      "common-password",
      SEVERITY.HIGH,
      "This password appears in lists of commonly used passwords.",
      1,
    );
  }
  return null;
}

// ═══════════════════════════════════════════════════════════════════════════════
// 5. LEETSPEAK DETECTION
// ═══════════════════════════════════════════════════════════════════════════════

export function detectLeetspeak(password) {
  const lower = password.toLowerCase();
  let normalised = "";
  for (const ch of lower) {
    normalised += LEET_MAP[ch] ?? ch;
  }

  if (normalised === lower) return null;

  if (COMMON_PASSWORDS.has(normalised)) {
    return finding(
      "leetspeak-match",
      SEVERITY.HIGH,
      "This password appears to be a leet-substituted version of a common password.",
      0.9,
    );
  }

  for (const common of COMMON_PASSWORDS) {
    if (normalised.includes(common) && common.length >= 5) {
      return finding(
        "leetspeak-contains-common",
        SEVERITY.MEDIUM,
        `Password contains a leet-substituted version of a common word ("${common}").`,
        0.6,
        { matchedWord: common },
      );
    }
  }

  return null;
}

// ═══════════════════════════════════════════════════════════════════════════════
// 6. F9 ENHANCED USERNAME / CONTEXT SIMILARITY
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Normalises a string by removing common separators (._- @).
 * @param {string} str
 * @returns {string}
 */
function normalizeContextString(str) {
  return str.toLowerCase().replace(/[\s._\-@]+/g, "");
}

/**
 * Detects whether the password contains the provided context string (username,
 * name, etc.) or a normalised/fragment variant of it.
 *
 * PRIVACY GUARANTEE:
 *   Context string is processed strictly in local browser memory and NEVER transmitted.
 *
 * HEURISTIC SAFETY:
 *   Minimum context length of 3 chars is required to avoid false positives.
 *
 * @param {string} password
 * @param {string} context - Username or personal name (optional).
 * @returns {PatternFinding | null}
 */
export function detectContextSimilarity(password, context) {
  if (!context || typeof context !== "string") return null;

  const rawCtx = context.trim().toLowerCase();
  // False positive guard: Ignore context strings shorter than 3 characters (e.g. 'j' or 'al')
  if (rawCtx.length < 3) return null;

  const lowerPwd = password.toLowerCase();
  const normPwd  = normalizeContextString(password);
  const normCtx  = normalizeContextString(rawCtx);

  // 1. Direct case-insensitive containment match (e.g., 'john' in 'john2026!')
  if (lowerPwd.includes(rawCtx)) {
    return finding(
      "context-similarity",
      SEVERITY.HIGH,
      "Password contains your username or personal information.",
      0.9,
    );
  }

  // 2. Separator-normalized match (e.g., 'john.smith' context matched in 'johnsmith123')
  if (normCtx.length >= 3 && normPwd.includes(normCtx)) {
    return finding(
      "context-similarity",
      SEVERITY.HIGH,
      "Password contains your username or personal information (normalized match).",
      0.9,
    );
  }

  // 3. Meaningful fragment check (test fragments of length >= max(3, floor(contextLen * 0.5)))
  const minFragLen = Math.max(3, Math.floor(normCtx.length * 0.5));
  for (let fragLen = normCtx.length - 1; fragLen >= minFragLen; fragLen--) {
    for (let start = 0; start <= normCtx.length - fragLen; start++) {
      const fragment = normCtx.slice(start, start + fragLen);
      if (normPwd.includes(fragment)) {
        return finding(
          "context-fragment",
          SEVERITY.MEDIUM,
          "Password contains a fragment of your username or personal information.",
          0.6,
        );
      }
    }
  }

  return null;
}

// ═══════════════════════════════════════════════════════════════════════════════
// PUBLIC API
// ═══════════════════════════════════════════════════════════════════════════════

export function analyzePatterns(password, context = "") {
  const chars = [...password];
  const allFindings = [];

  // 1. Repetition
  const { findings: repFindings, repeatedRatio } = detectRepetition(password, chars);
  allFindings.push(...repFindings);

  // 2. Sequential runs
  allFindings.push(...detectSequences(chars));

  // 3. Keyboard walks
  allFindings.push(...detectKeyboardWalks(password));

  // 4. Common password (exact)
  const commonFinding = detectCommonPassword(password);
  const isCommonPassword = commonFinding !== null;
  if (commonFinding) allFindings.push(commonFinding);

  // 5. Leetspeak normalisation match
  const leetFinding = detectLeetspeak(password);
  const isLeetspeakMatch = leetFinding?.type === "leetspeak-match";
  if (leetFinding) allFindings.push(leetFinding);

  // 6. Username / context similarity
  const contextFinding = detectContextSimilarity(password, context);
  if (contextFinding) allFindings.push(contextFinding);

  return Object.freeze({
    findings: Object.freeze(allFindings),
    repeatedRatio,
    isCommonPassword,
    isLeetspeakMatch,
  });
}
