/**
 * breachChecker.js — F7: Optional Privacy-Preserving Breach Lookup
 * Password Security Analyzer
 *
 * Implements the Have I Been Pwned Pwned Passwords k-anonymity range lookup.
 *
 * PRIVACY ARCHITECTURE & SECURITY GUARANTEES:
 *   1. Plaintext password NEVER leaves the browser.
 *   2. SHA-1 hash is computed locally using Web Crypto API.
 *   3. ONLY the first 5 hexadecimal characters of the SHA-1 hash (prefix) are transmitted.
 *   4. The remaining 35 hexadecimal characters (suffix) STAY IN THE BROWSER.
 *   5. Full SHA-1 hash is NEVER sent over the network.
 *   6. Usernames, contexts, and metadata are NEVER sent.
 *   7. Core password analyzer is completely decoupled — if breach check fails or is
 *      offline, password strength analysis continues to work 100%.
 *
 * @module breachChecker
 */

/**
 * Computes SHA-1 hash of a string using Web Crypto API and returns 40-char uppercase hex string.
 *
 * @param {string} text - The input string (password).
 * @returns {Promise<string>} 40-character uppercase hex string.
 */
export async function computeSHA1Hex(text) {
  if (typeof text !== "string") {
    throw new TypeError("computeSHA1Hex: input must be a string");
  }

  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await window.crypto.subtle.digest("SHA-1", data);

  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hexString = hashArray.map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();

  return hexString;
}

/**
 * Result of a breach check operation.
 * @typedef {Object} BreachCheckResult
 * @property {"not_checked"|"checking"|"found"|"not_found"|"unavailable"|"invalid"} status
 * @property {number} count - Number of times seen in data breaches (if found).
 * @property {string} prefix - The 5-character k-anonymity SHA-1 prefix sent.
 * @property {string} message - Human-readable status description.
 */

/**
 * Performs an optional privacy-preserving breach check using the 5-character k-anonymity prefix.
 *
 * @param {string} password - The plaintext password (used only locally to compute SHA-1).
 * @param {string} [backendApiUrl="http://127.0.0.1:8000/api/breach-check"] - Local proxy endpoint.
 * @returns {Promise<BreachCheckResult>}
 */
export async function checkPasswordBreach(password, backendApiUrl = "http://127.0.0.1:8000/api/breach-check") {
  if (!password || typeof password !== "string" || password.length === 0) {
    return {
      status: "invalid",
      count: 0,
      prefix: "",
      message: "Please enter a password to check for data breaches.",
    };
  }

  try {
    // Step 1: Local SHA-1 calculation via Web Crypto
    const fullHashHex = await computeSHA1Hex(password);

    // Step 2: k-Anonymity partition
    // Prefix (5 chars) -> SENT TO BACKEND PROXY
    // Suffix (35 chars) -> STAYS IN BROWSER ONLY
    const prefix = fullHashHex.substring(0, 5);
    const suffix = fullHashHex.substring(5);

    // Step 3: Fetch range matching suffixes from proxy (using ONLY prefix)
    const targetUrl = `${backendApiUrl}?prefix=${encodeURIComponent(prefix)}`;

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000); // 6s timeout

    const response = await fetch(targetUrl, {
      method: "GET",
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      return {
        status: "unavailable",
        count: 0,
        prefix,
        message: "Breach lookup service is currently unavailable.",
      };
    }

    const textPayload = await response.text();

    // Step 4: Parse HIBP range response format (SUFFIX:COUNT per line)
    // Local suffix comparison inside browser
    const lines = textPayload.split(/\r?\n/);
    let matchCount = 0;
    let found = false;

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;

      const [respSuffix, respCountStr] = trimmed.split(":");
      if (respSuffix && respSuffix.toUpperCase() === suffix) {
        found = true;
        matchCount = parseInt(respCountStr, 10) || 1;
        break;
      }
    }

    if (found) {
      return {
        status: "found",
        count: matchCount,
        prefix,
        message: `WARNING: This password has appeared ${matchCount.toLocaleString()} time(s) in known data breaches.`,
      };
    }

    return {
      status: "not_found",
      count: 0,
      prefix,
      message: "This password was not found in the checked data breach corpus.",
    };
  } catch (err) {
    // Network offline, CORS error, timeout, backend unavailable -> Fail safe & gracefully
    return {
      status: "unavailable",
      count: 0,
      prefix: "",
      message: "Unable to check data breaches right now (network or service unavailable).",
    };
  }
}
