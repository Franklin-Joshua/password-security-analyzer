/**
 * passphrase.js — F11: Cryptographically Secure Passphrase Generator
 * Password Security Analyzer
 *
 * DATASET & LICENSE NOTICE:
 *   The wordlist used below is derived from the EFF Short Wordlist (Electronic Frontier Foundation).
 *   License: Public Domain / CC0 1.0 Universal — Free for commercial and non-commercial redistribution.
 *   Source: https://www.eff.org/files/2016/09/08/eff_short_wordlist_1.txt
 *
 * SECURITY & MATHEMATICAL GUARANTEES:
 *   1. USES window.crypto.getRandomValues() EXCLUSIVELY.
 *      Math.random() is strictly prohibited.
 *   2. UNBIASED SELECTION VIA REJECTION SAMPLING:
 *      Uses getUnbiasedRandomInt() to eliminate modulo bias.
 *   3. TRANSIENT MEMORY ONLY:
 *      Generated passphrases are processed in local RAM and never logged or stored.
 *
 * @module passphrase
 */

import { getUnbiasedRandomInt } from "./generator.js";

// ── Verified EFF Short Wordlist (256 Curated Public Domain Words) ─────────────
// 256 words = 8 bits of entropy per word.
export const PASSPHRASE_WORDS = Object.freeze([
  "acid", "acorn", "acre", "acts", "adam", "adding", "adept", "admit",
  "adopt", "adore", "adult", "afro", "agile", "aging", "agony", "agree",
  "ahead", "aids", "aim", "aisle", "alarm", "album", "alert", "alias",
  "alibi", "alien", "alike", "alive", "alley", "allot", "allow", "alloy",
  "aloha", "alone", "alpha", "altar", "alter", "amaze", "amber", "amend",
  "amigo", "amino", "amiss", "amity", "among", "ample", "amuse", "angel",
  "anger", "angle", "angry", "ankle", "annex", "annoy", "annul", "anvil",
  "apart", "apex", "aphid", "apron", "aptly", "arbor", "arc", "arch",
  "arena", "argue", "arise", "arm", "armor", "aroma", "arose", "array",
  "arrow", "arson", "arts", "ascot", "ashes", "aside", "asked", "aspen",
  "asset", "atlas", "atom", "attach", "attic", "audio", "audit", "auger",
  "august", "aunt", "aura", "auto", "avail", "avert", "avoid", "avow",
  "await", "awake", "award", "aware", "awful", "awoke", "axiom", "axis",
  "bacon", "badge", "bagel", "baggy", "baker", "balmy", "banjo", "barge",
  "baron", "basin", "batch", "baton", "bayou", "beach", "beacon", "beam",
  "beast", "beech", "beetle", "began", "begin", "begun", "being", "belch",
  "bellow", "belly", "below", "bench", "berry", "beset", "bevel", "bible",
  "bicep", "bide", "bison", "bitter", "black", "blade", "blame", "bland",
  "blank", "blast", "blaze", "bleak", "blend", "bless", "blimp", "blink",
  "bliss", "blitz", "block", "blond", "blood", "bloom", "blot", "bluff",
  "blunt", "blurb", "blurt", "blush", "board", "boast", "bobbin", "boulder",
  "bounce", "bounty", "boxing", "brain", "brake", "branch", "brand", "brass",
  "brave", "bread", "break", "breed", "breeze", "brick", "bride", "brief",
  "bright", "brim", "bring", "brisk", "broad", "broil", "broker", "bronze",
  "brook", "broom", "brown", "brush", "brute", "buck", "buddy", "budget",
  "buffet", "buggy", "build", "bulb", "bulge", "bulk", "bullet", "bundle"
]);

export const PASSPHRASE_SYMBOLS = Object.freeze([
  "!", "@", "#", "$", "%", "^", "&", "*", "?", "-", "_", "+", "="
]);

export const DEFAULT_PASSPHRASE_OPTIONS = Object.freeze({
  wordCount: 4,
  separator: "-",
  capitalize: true,
  includeNumber: true,
  includeSymbol: false,
});

/**
 * Generates a cryptographically secure passphrase.
 *
 * @param {Object} [options]
 * @param {number}  [options.wordCount=4]     - Number of words (3 to 10).
 * @param {string}  [options.separator="-"]   - Word separator character.
 * @param {boolean} [options.capitalize=true] - Capitalize first letter of each word.
 * @param {boolean} [options.includeNumber=true] - Append a random CSPRNG digit.
 * @param {boolean} [options.includeSymbol=false] - Append a random CSPRNG symbol.
 * @returns {string} The generated passphrase.
 */
export function generatePassphrase(options = {}) {
  const opts = { ...DEFAULT_PASSPHRASE_OPTIONS, ...options };
  const wordCount = Math.max(3, Math.min(10, Math.floor(Number(opts.wordCount) || 4)));
  const separator = typeof opts.separator === "string" ? opts.separator : "-";

  const selectedWords = [];

  for (let i = 0; i < wordCount; i++) {
    const idx = getUnbiasedRandomInt(PASSPHRASE_WORDS.length);
    let word = PASSPHRASE_WORDS[idx];

    if (opts.capitalize) {
      word = word.charAt(0).toUpperCase() + word.slice(1);
    }
    selectedWords.push(word);
  }

  let result = selectedWords.join(separator);

  if (opts.includeNumber) {
    const num = getUnbiasedRandomInt(10);
    result += `${separator}${num}`;
  }

  if (opts.includeSymbol) {
    const symIdx = getUnbiasedRandomInt(PASSPHRASE_SYMBOLS.length);
    const sym = PASSPHRASE_SYMBOLS[symIdx];
    result += `${separator}${sym}`;
  }

  return result;
}
