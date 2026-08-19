# Threat Model — Password Security Analyzer

> **Purpose:** Document threat vectors, mitigations, and architectural boundaries for the Password Security Analyzer.

---

## 1. Threat Matrix Overview

| Threat ID | Threat Vector | Risk Level | Mitigation Implemented |
|---|---|---|---|
| **T1** | Malicious / Compromised Backend Proxy | High | Strict input validation; only 5-char SHA-1 prefix transmitted. Plaintext password never sent. |
| **T2** | Upstream Breach API Compromise (HIBP) | Medium | k-Anonymity design; HIBP sees only 5-char prefix. No user identifiers sent. |
| **T3** | Cross-Site Scripting (XSS) | High | Zero `innerHTML` usage; all DOM rendering uses `textContent` and `createElement`. No `eval()`. |
| **T4** | Arbitrary Proxy Abuse / SSRF | Medium | Backend hardcodes `api.pwnedpasswords.com`; client cannot specify arbitrary URLs. Strict 5-hex prefix regex. |
| **T5** | Insecure Password/Passphrase Randomness | High | Web Crypto API `window.crypto.getRandomValues()` with rejection sampling for unbiased generation. |
| **T6** | Clipboard Exposure | Medium | Transient copy API usage; explicit user action required. |
| **T7** | Accidental Password Logging | High | Zero password logging in client or server. Console logs contain non-sensitive system messages only. |
| **T8** | Report Data Leakage | Medium | JSON and Print/PDF reports explicitly filter out plaintext passwords, full hashes, and context strings. |
| **T9** | Crack-Time Overconfidence / Misinterpretation | Medium | Educational disclaimers highlight that high entropy does not protect reused or breached passwords. |
| **T10** | Shoulder Surfing | Low | Masked password input (`type="password"`) with toggleable visibility button. |
| **T11** | Malicious Browser Extension / Keylogger | High | Out of scope for browser apps (OS/extension level threat); documented in limitations. |

---

## 2. Detailed Threat Analysis & Mitigations

### T1: Malicious or Compromised Backend Server
- **Risk:** An attacker compromises the local backend proxy server to capture incoming requests.
- **Mitigation:** The application architecture guarantees that the browser **never** sends plaintext passwords, full SHA-1 hashes, or usernames to the backend. The backend receives **only** a 5-character hex string representing over 1 million potential password hash buckets.
- **Remaining Limitation:** The backend learns that someone at IP $X$ searched a prefix associated with a bucket containing ~1,000 hashes.

### T2: Upstream Breach Service Compromise or Man-in-the-Middle (MitM)
- **Risk:** An attacker intercepts network traffic or compromises Have I Been Pwned.
- **Mitigation:** Network requests are sent over HTTPS. Only the 5-character k-anonymity prefix is sent. The upstream service cannot deduce the full password from the prefix alone.
- **Remaining Limitation:** If HTTPS certificate validation is bypassed by a local MitM proxy, network eavesdroppers still see only the 5-character prefix.

### T3: Cross-Site Scripting (XSS)
- **Risk:** An attacker injects scripts via user input fields to exfiltrate passwords.
- **Mitigation:** Strict ban on `innerHTML`, `outerHTML`, `document.write()`, `eval()`, and `new Function()`. All user-controlled text is rendered safely using `textContent` and DOM nodes (`document.createElement`).
- **Remaining Limitation:** Third-party browser extensions injected into the page DOM retain access to input element values.

### T4: Arbitrary Backend Proxy Abuse (SSRF)
- **Risk:** An attacker uses `http://127.0.0.1:8000/api/breach-check` as an open proxy to scan internal networks.
- **Mitigation:** Server-side validation restricts `prefix` to `^[0-9A-Fa-f]{5}$`. The target base URL is hardcoded to `https://api.pwnedpasswords.com/range/`. The client cannot specify custom ports, IP addresses, or path suffixes.
- **Remaining Limitation:** None; SSRF vector is fully neutralized.

### T5: Weak Random Number Generation (PRNG Bias)
- **Risk:** Generated passwords or passphrases use predictable random numbers (`Math.random()`), allowing attackers to predict generated keys.
- **Mitigation:** Uses `window.crypto.getRandomValues()` exclusively. Implements **rejection sampling** to eliminate modulo bias. Performs Fisher-Yates shuffle using cryptographically secure random integers.
- **Remaining Limitation:** System entropy depends on the host operating system's CSPRNG implementation.

### T6: Clipboard Exposure
- **Risk:** Generated passwords or passphrases copied to the system clipboard remain readable by other desktop applications.
- **Mitigation:** Copy buttons require explicit user interaction. UI alerts user when copy succeeds.
- **Remaining Limitation:** Operating systems and third-party clipboard managers retain history. Browsers do not provide a reliable programmatic API to clear clipboard history after expiration.

### T7: Accidental Password Logging & Persistence
- **Risk:** Passwords leak into browser history, server logs, or persistent storage (`localStorage`).
- **Mitigation:** Input fields set `autocomplete="new-password"` and `spellcheck="false"`. `beforeunload` listener clears field values. No storage API writes. Server logs zero request bodies and silences stdout request printing.

### T8: Report Data Leakage (JSON & PDF Export)
- **Risk:** Exported reports leak user passwords or hashes when saved to disk or shared.
- **Mitigation:** `buildSecurityReport()` and the `@media print` layout explicitly omit input passwords, full hashes, and username strings. Reports contain non-sensitive metrics only.
- **Remaining Limitation:** Users must handle exported files securely according to their local system policy.

### T9: Crack-Time Overconfidence / Misinterpretation
- **Risk:** A user believes a high theoretical crack time guarantees security for a password reused across multiple websites.
- **Mitigation:** Prominent disclaimers clarify that theoretical entropy models offline brute-force guessing against an unbreached hash, and that credential reuse or breach exposure invalidates high crack-time estimates.

---

*End of Threat Model document.*
