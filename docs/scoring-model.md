# Scoring Model — Password Security Analyzer

> **Audience:** Beginner cybersecurity students and portfolio reviewers.  
> **Purpose:** Transparent explanation of how the analyzer computes its 0–100 strength score.

---

## 1. Overview

The analyzer produces a **composite strength score** (0–100) that combines:

1. **Positive factors** — properties that indicate a harder-to-guess password.
2. **Negative penalties** — structural weaknesses that make a password easier to guess.

The final score is:

```
score = clamp(rawPositive − totalPenalty, 0, 100)
```

This is an **application-specific heuristic**. It is not:
- A crack-time estimate.
- A NIST compliance certificate.
- An OWASP certification.
- A guarantee of real-world security.

It is a transparent, deterministic approximation of password strength that intentionally penalises passwords that look complex but are structurally predictable.

---

## 2. Inputs to the Score

The scorer receives three analysis results:

| Input | Produced by | Contains |
|---|---|---|
| `composition` | `composition.js` | Length, class counts, unique ratio |
| `patternResult` | `patterns.js`    | Detected weaknesses, repeated ratio |
| `entropyResult` | `entropy.js`     | Theoretical and adjusted entropy in bits |

The scorer reads these and applies the formula below.

---

## 3. Positive Factors

### 3.1 Length Bonus

Longer passwords are fundamentally stronger because they exponentially increase the number of possible combinations.

```
if length ≤ 16:
    lengthBonus = length × 3
else:
    lengthBonus = 16 × 3 + (length − 16) × 1.5
lengthBonus = min(lengthBonus, 50)
```

**Why diminishing returns?**  
Adding characters beyond a comfortable passphrase length (≈16) still helps, but the score contribution is capped to prevent an extremely long password from scoring high despite other serious weaknesses. Maximum length contribution: **50 points**.

### 3.2 Character Class Bonus

Using a broader range of character classes (lowercase, uppercase, digits, symbols) increases the effective alphabet size and therefore theoretical guessing difficulty.

```
classBonus = classCount × 5     (max 4 × 5 = 20 points)
```

**Classes counted:** lowercase, uppercase, digits, symbols.  
**Whitespace is not rewarded** because most authentication systems reject or trim whitespace.

### 3.3 Unique Character Ratio Bonus

A password where every character is different has maximum information density per character. A password like `aaaa1234` wastes its length on repeated characters.

```
uniqueBonus = uniqueRatio × 10     (max 10 points)
```

`uniqueRatio = uniqueCharCount / totalLength`

### 3.4 Entropy Contribution

The penalty-adjusted entropy (in bits) contributes proportionally to the score. We use the **adjusted** entropy — which is already reduced by structural weaknesses — rather than the theoretical entropy. This means a password that is long but entirely composed of repeated characters receives a low entropy contribution.

```
entropyContrib = min(adjustedEntropy × 0.5, 25)     (max 25 points)
```

**Maximum total from positive factors: ≈105 (exceeds 100, which allows weak penalties to still produce non-zero scores for medium-strength passwords).**

---

## 4. Negative Factors (Penalties)

### 4.1 Common Password Penalty (−60)

If the password (case-insensitive) appears in the baseline common-password list, a flat **−60** is subtracted. This single penalty is large enough to ensure that even a long common password cannot score "Strong."

> Example: `"Password123"` — even with uppercase, digits, and length 11, the common-password penalty dominates.

### 4.2 Leetspeak Match Penalty (−40)

If leet-normalised form of the password matches a common password (e.g., `p@ssw0rd` → `password`), **−40** is subtracted.

Attackers routinely apply automatic leet substitutions in cracking dictionaries. A leet-substituted common password is barely more secure than the original.

### 4.3 Repetition Penalty (0 to −30)

```
repetitionPenalty = repeatedRatio × 30
```

`repeatedRatio` = fraction of the password that consists of consecutive repeated characters.

- `"aaaa"` (100% repeated) → **−30**
- `"aabcde"` (~17% repeated) → **−5**

### 4.4 Sequential Character Penalty (0 to −24)

```
sequencePenalty = min(sequenceCount × 8, 24)
```

Each detected sequential run (`123`, `abc`, `987`) adds −8, capped at −24.

Sequential patterns are among the first tested by dictionary-rule attacks (e.g., hashcat rule sets explicitly enumerate them).

### 4.5 Keyboard Walk Penalty (0 to −24)

```
keyboardPenalty = min(walkCount × 8, 24)
```

Each keyboard walk detected (e.g., `qwerty`, `asdf`) adds −8, capped at −24.

### 4.6 Context (Username) Similarity Penalty (−30)

If the password contains the user's username or a significant fragment of it, **−30** is subtracted. Attackers targeting a specific account always try the username and variations first.

---

## 5. Entropy Calculation

### 5.1 Theoretical Entropy

```
entropy = length × log₂(poolSize)
```

`poolSize` is the size of the character set the password draws from:

| Class detected | Pool contribution |
|---|---|
| Lowercase (a–z) | +26 |
| Uppercase (A–Z) | +26 |
| Digits (0–9)    | +10 |
| Symbols         | +32 |
| Whitespace      | +1  |
| Unicode (non-ASCII) | +128 (conservative estimate) |

**Important limitation:** When Unicode characters are present, the actual pool size is unknown (we cannot know what alphabet the user's keyboard generates from). The calculator adds a conservative estimate of 128 and marks the result as `isEstimated: true`.

### 5.2 Penalty-Adjusted Entropy

The adjusted entropy reduces the theoretical value proportionally to detected weaknesses:

```
penaltyFactor = (repetitionPenalty)
              + (sequentialPenalty)
              + (keyboardPenalty)
              + (commonPasswordPenalty: 0.80 if matched)
              + (leetspeakPenalty:      0.60 if matched)

penaltyFactor = clamp(penaltyFactor, 0, 0.97)

adjustedEntropy = theoretical × (1 − penaltyFactor)
```

The cap of 0.97 (rather than 1.0) retains a tiny non-zero adjusted entropy for heavily-penalised long passwords to reflect that length still has some value.

---

## 6. Pattern Penalties

Patterns are detected by `patterns.js` and influence the score via:

1. The `patternResult.repeatedRatio` (directly used in scoring).
2. The list of `findings` (counted by type for sequence/walk penalties).
3. The `isCommonPassword` and `isLeetspeakMatch` flags (flat penalty triggers).
4. The adjusted entropy (patterns reduce it before scoring).

---

## 7. Rating Thresholds

| Score | Rating     | Interpretation |
|---|---|---|
| 0–19  | Very Weak  | Guessable in seconds; do not use. |
| 20–39 | Weak       | Guessable quickly; needs significant improvement. |
| 40–59 | Fair       | Resists casual attacks; improvements recommended. |
| 60–79 | Strong     | Good resistance; consider lengthening further. |
| 80–100| Very Strong | Excellent; use a password manager to remember it. |

**Thresholds are inclusive on both ends** (e.g., score = 40 → Fair).

---

## 8. Why Long Predictable Passwords Are Penalised

This is the most important design decision.

### The naive model (which we reject)

> 8+ chars + uppercase + digit + symbol = Strong

This model fails because:

- `"Password1!"` passes all four rules but is cracked in seconds because it is in every cracking dictionary.
- `"Qwerty12345!"` also passes and is equally weak — the keyboard walk and sequence are tested by every rule-based cracking tool.
- `"Aaaaaaaaaaaaaaaa"` is 16 characters, all uppercase, but is trivially guessable by repetition.

### Our model

Strength is penalised based on **predictability**, not just rule compliance.

A long but predictable password shows up as:
- High `repeatedRatio` → large repetition penalty.
- Many sequence findings → large sequence penalty.
- Common-password list match → flat −60 penalty.
- High theoretical entropy that is reduced to near-zero by `adjustedEntropy`.

The composite score then reflects the actual guessability, not the checklist result.

**Example:**
```
Password: "aaaaaaaaaaaaaaaaaaaaaaaaaaaa" (28 × 'a')
Length bonus:           +50 (max cap)
Class bonus:            +5  (only lowercase)
Unique bonus:           +0.4
Entropy contrib:        ≈0  (adjusted entropy ≈ 0)
Repetition penalty:     −30
──────────────────────────
Raw:  ~25.4  →  Score: 25 (Weak)
```

Despite being 28 characters long, the password scores Weak because the repetition effectively eliminates its entropy.

---

## 9. Why the Score Is Heuristic

This score is explicitly called a **heuristic** because:

1. **No crack-time model:** We do not model GPU cracking speeds, dictionary sizes, or rule sets.
2. **No corpus data:** We do not use breach corpus frequency data (that would require a large external wordlist — deferred to F8).
3. **Unicode limitation:** For passwords with non-ASCII characters, the pool size is an estimate.
4. **Small baseline list:** The common-password list in Phase 2 is a curated 50-entry baseline, not a full dictionary.
5. **No attacker-profile modelling:** A targeted attack (knowing the user's name, favourite team, etc.) is partially modelled by the context check but cannot be fully modelled without user-provided data.

A future implementation may incorporate a full offline wordlist (F8) and crack-time estimation (F12) to make the score more precise. Until then, the score is a useful educational approximation.

---

*Last updated: Phase 2 — Core Analysis Engine*
