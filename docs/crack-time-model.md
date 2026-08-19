# Educational Crack-Time Model — Password Security Analyzer

> **Audience:** Cybersecurity students, portfolio reviewers, and security analysts.  
> **Purpose:** Documenting the mathematical formulas, attack rate assumptions, unit conversions, and educational limitations of the crack-time estimation model.

---

## 1. Overview & Disclaimer

The **Educational Crack-Time Estimator** provides a mathematical estimate of the time required to guess a password using an offline brute-force attack against an unsalted/fast hash function.

### CRITICAL DISCLAIMER:
- **Entropy $\neq$ Actual Crack Time:** Theoretical entropy models guessing difficulty against an unpredictable random draw.
- **Not Predictive of Breach Exposure:** A password that has appeared in a data breach or is present in a dictionary list can be compromised **instantly (0 seconds)** regardless of its theoretical crack time.
- **Not a NIST / OWASP Certificate:** This is an educational model for demonstrating exponential scale, not an official certification.

---

## 2. Mathematical Formula

The estimated guessing time $T$ in seconds is computed as:

$$N_{\text{guesses}} = 2^{\text{adjustedEntropy}}$$

$$T_{\text{seconds}} = \frac{N_{\text{guesses}}}{R_{\text{guesses/sec}}}$$

Where:
- $\text{adjustedEntropy}$ = Penalty-adjusted entropy in bits computed by `entropy.js` (which incorporates structural reductions for repeats, sequences, walks, and dictionary matches).
- $R_{\text{guesses/sec}}$ = Hypothetical attack rate in guesses per second.

---

## 3. Attack Rate Assumptions ($R_{\text{guesses/sec}}$)

The estimator uses the following standard educational attack rates:

| Attack Scenario | Rate ($R$) | Description |
|---|---|---|
| **Fast Offline GPU Attack** *(Default)* | $10^{10}$ ($10 \text{ billion/sec}$) | High-end GPU cluster (e.g. 8x RTX 4090 with Hashcat) cracking fast unsalted MD5 or SHA-1 hashes. |
| **Slow Offline KDF Attack** | $10^{4}$ ($10,000 \text{/sec}$) | Offline attack against a heavy memory-hard Key Derivation Function (e.g., bcrypt, Argon2id). |
| **Online Rate-Limited Attack** | $100$ ($100 \text{/sec}$) | Automated credential-stuffing attack against a rate-limited web login endpoint. |

---

## 4. Duration Formatting & Overflow Prevention

To handle extreme bit counts (e.g., 128+ bits where $2^{128} \approx 3.4 \times 10^{38}$ guesses) without JavaScript `Infinity` overflow, the duration formatter applies unit thresholds:

| Calculated Seconds ($T$) | Human-Readable Output |
|---|---|
| $T < 1 \text{ second}$ | `"Instant (< 1 second)"` |
| $1 \le T < 60 \text{ seconds}$ | `"X seconds"` |
| $60 \le T < 3,600 \text{ seconds}$ | `"X minutes"` |
| $3,600 \le T < 86,400 \text{ seconds}$ | `"X hours"` |
| $86,400 \le T < 31,536,000 \text{ seconds}$ | `"X days"` |
| $31,536,000 \le T < 3.15 \times 10^9 \text{ seconds}$ | `"X years"` |
| $3.15 \times 10^9 \le T < 3.15 \times 10^{13} \text{ seconds}$ | `"X centuries"` |
| $\text{Bits} > 100 \text{ or } T \ge 10^{14}$ | `"Trillions of centuries (> 10^30 years)"` |

---

## 5. Educational Purpose

This model helps students and users visualize **exponential growth**:
- Adding 1 bit of entropy doubles the required guessing time ($2^{N+1} = 2 \times 2^N$).
- Increasing password length from 8 to 16 characters transforms crack time from seconds to centuries.

---

*End of Crack-Time Model document.*
