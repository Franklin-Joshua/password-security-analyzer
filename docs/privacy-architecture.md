# Privacy Architecture — Password Security Analyzer

> **Core Security Principle:** THE PLAINTEXT PASSWORD MUST NEVER LEAVE THE BROWSER.

This document describes the privacy guarantees, client-side data boundaries, and network transmission specifications for the Password Security Analyzer.

---

## 1. What Stays in the Browser

The following data items are processed **strictly in local browser memory (RAM)** and are **NEVER transmitted over any network interface**:

- Plaintext password input
- Full 40-character SHA-1 hash of the password
- Remaining 35-character SHA-1 hash suffix
- User-provided context / username string
- Generated passwords
- Composition analysis, structural pattern findings, and score calculations
- Recommendation outputs

When the browser tab is closed or navigated away from, password input fields are automatically cleared (`beforeunload` listener). No data is persisted.

---

## 2. What Leaves the Browser

The **ONLY** data item that ever leaves the browser is an optional **5-character hexadecimal SHA-1 prefix** during an explicit user-initiated breach lookup.

### Transmission Specification:

```
Method: GET
Endpoint: http://127.0.0.1:8000/api/breach-check?prefix=XXXXX
Payload: NONE (No request body)
Query Parameters: prefix=XXXXX (exactly 5 hex characters, e.g. 5BAA6)
Headers: Standard browser headers (User-Agent, Accept)
```

---

## 3. The k-Anonymity Mechanism Explained

The Have I Been Pwned (HIBP) Pwned Passwords range API utilizes **k-anonymity** to protect user privacy:

1. **Local Hashing:** The browser computes $\text{SHA-1}(\text{password})$.  
   Example for `"password"`: `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`.
2. **5-Character Partition:**
   - **Prefix (5 characters):** `5BAA6` -> Sent to backend proxy and HIBP.
   - **Suffix (35 characters):** `1E4C9B93F3F0682250B6CF8331B7EE68FD8` -> **STAYS IN BROWSER**.
3. **Anonymity Set:** A 5-character hex prefix represents one of $16^5 = 1,048,576$ possible buckets. HIBP returns all hash suffixes (and frequency counts) in that bucket (typically ~500 to ~1000 unrelated password hash suffixes).
4. **Local Matching:** The browser compares its 35-character local suffix against the returned list.

### Why This Protects Privacy:
Neither the backend proxy nor HIBP can determine which of the ~1,000 returned suffixes belongs to the user, nor can they reconstruct the plaintext password from a 5-character prefix.

---

## 4. Failure Behavior (Graceful Degradation)

The breach lookup feature (F7) is entirely optional and decoupled from the core analyzer:

- **Offline Mode:** If there is no internet connection or the local backend is stopped, the breach lookup displays `"UNAVAILABLE: Unable to check data breaches right now"`.
- **Core Analyzer Integrity:** The core password score (F1–F6), composition metrics, pattern detection, and password generator continue to function at 100% capacity offline.
- **No False Security:** Service unavailability is clearly indicated to the user and is **never** interpreted as proof that a password is safe or unbreached.

---

## 5. Storage & Logging Policy

| Category | Policy |
|---|---|
| `localStorage` | **PROHIBITED** — No data written. |
| `sessionStorage` | **PROHIBITED** — No data written. |
| Cookies | **PROHIBITED** — No cookies set. |
| Server Database | **PROHIBITED** — No database exists. |
| Client/Server Logs | **PROHIBITED** — Passwords, hashes, and usernames are never written to logs. |
| Third-Party Telemetry | **PROHIBITED** — No Google Analytics, Sentry, or tracking scripts. |

---

*End of Privacy Architecture document.*
