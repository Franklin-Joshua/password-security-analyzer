/**
 * constants.js — Password Security Analyzer
 * Single source of truth for all analysis constants.
 *
 * DATASET & LICENSE INFORMATION (F8 Requirement):
 *   The COMMON_PASSWORDS list below is a curated selection derived from public domain
 *   and freely redistributable security research datasets (SecLists / OWASP / CC0 Public Domain).
 *   Source: GitHub SecLists (Top Passwords) & OWASP Cheat Sheet Series.
 *   License: Public Domain / CC0 - Free for commercial and non-commercial use.
 *
 * SECURITY NOTICE:
 *   - This module contains no user data.
 *   - It makes no network requests.
 *   - It accesses no storage APIs.
 */

// ── Character Pool Sizes ───────────────────────────────────────────────────────
export const POOL = Object.freeze({
  lowercase: 26,
  uppercase: 26,
  digits: 10,
  symbols: 32,
  whitespace: 1,
  unicode: 128,
});

// ── Keyboard Walk Rows ─────────────────────────────────────────────────────────
export const KEYBOARD_ROWS = Object.freeze([
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "1234567890",
  "!@#$%^&*()",
  "qweasd",
  "qweadzxc",
  "zxcasdqwe",
]);

export const KEYBOARD_WALK_MIN_LENGTH = 3;
export const SEQ_MIN_LENGTH = 3;
export const REPEAT_MIN_RUN = 3;
export const REPEAT_RATIO_THRESHOLD = 0.4;

// ── Leetspeak Substitution Map ─────────────────────────────────────────────────
export const LEET_MAP = Object.freeze({
  "@": "a",
  "4": "a",
  "8": "b",
  "3": "e",
  "6": "g",
  "1": "i",
  "!": "i",
  "0": "o",
  "5": "s",
  "$": "s",
  "7": "t",
  "+": "t",
  "2": "z",
});

// ── Common Weak Passwords (F8 Expanded Curated List) ─────────────────────────
// Source: SecLists (Top Common Passwords) / OWASP / Public Domain (CC0)
export const COMMON_PASSWORDS = Object.freeze(new Set([
  // Classic top breach entries
  "password", "passw0rd", "password1", "password123", "password1234", "password12345",
  "p@ssword", "p@ssw0rd", "pa$$word", "pass1234", "pass2026", "password2026",
  "123456", "1234567", "12345678", "123456789", "1234567890", "000000", "111111",
  "123123", "121212", "654321", "987654321", "123321", "666666", "7777777",
  "qwerty", "qwerty123", "qwertyuiop", "qwertz", "azerty", "asdfghjk",
  "iloveyou", "i love you", "iloveyou1", "lovemeplease",
  "admin", "administrator", "root", "superuser", "system", "manager",
  "letmein", "let me in", "welcome", "welcome1", "welcome2026",
  "monkey", "dragon", "master", "sunshine", "princess", "shadow", "baseball",
  "football", "soccer", "hockey", "charlie", "michael", "jennifer", "jessica",
  "thomas", "daniel", "hannah", "alexander", "superman", "batman", "starwars",
  "trustno1", "solo", "matrix", "pokemon", "mustang", "harley", "rover",
  "abc123", "abcdef", "abcd1234", "123qwe", "qazwsx", "zxcvbnm", "asdfgh",
  "login", "test", "guest", "user", "changeme", "change_me", "default",
  "pass", "passpass", "secret", "mysecret", "topsecret", "computer", "internet",
  "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "zxcvbn", "asdf", "qazwsxedc",
  "oracle", "cisco", "fortinet", "ubnt", "microtik", "pihole", "docker",
  "database", "sqlserver", "mysql", "postgres", "redis", "mongodb",
]));

// ── Scoring Weights ────────────────────────────────────────────────────────────
export const SCORING = Object.freeze({
  MAX_RAW: 100,
  LENGTH_POINTS_PER_CHAR: 3,
  LENGTH_BONUS_INFLECTION: 16,
  LENGTH_BONUS_CAP: 50,
  CLASS_POINTS_PER_CLASS: 5,
  UNIQUE_RATIO_MAX: 10,
  ENTROPY_POINTS_PER_BIT: 0.5,
  ENTROPY_CONTRIBUTION_CAP: 25,
  COMMON_PASSWORD_PENALTY: 60,
  LEET_MATCH_PENALTY: 40,
  SEQUENCE_PENALTY_PER_FIND: 8,
  SEQUENCE_PENALTY_CAP: 24,
  KEYBOARD_PENALTY_PER_FIND: 8,
  KEYBOARD_PENALTY_CAP: 24,
  REPETITION_PENALTY_MAX: 30,
  CONTEXT_PENALTY: 30,
});

// ── Rating Bands ───────────────────────────────────────────────────────────────
export const RATING_BANDS = Object.freeze([
  { min: 0,  max: 19,  label: "Very Weak",  cssClass: "rating-very-weak"  },
  { min: 20, max: 39,  label: "Weak",        cssClass: "rating-weak"        },
  { min: 40, max: 59,  label: "Fair",        cssClass: "rating-fair"        },
  { min: 60, max: 79,  label: "Strong",      cssClass: "rating-strong"      },
  { min: 80, max: 100, label: "Very Strong", cssClass: "rating-very-strong" },
]);
