# Password Strength Checker — Password Security Analyzer
## Project Scope & Requirements Document

> **Status:** LOCKED for Phase 0  
> **Last updated:** 2026-08-19  
> **Maintained by:** Project team + Antigravity AI assistant

---

## Table of Contents

1. [Project Purpose](#1-project-purpose)
2. [Target Users](#2-target-users)
3. [Security Objectives](#3-security-objectives)
4. [Feature Tiers](#4-feature-tiers)
5. [Functional Requirements](#5-functional-requirements)
6. [Non-Functional Requirements](#6-non-functional-requirements)
7. [Privacy Requirements](#7-privacy-requirements)
8. [Free-Cost Requirements](#8-free-cost-requirements)
9. [Architecture Constraints](#9-architecture-constraints)
10. [Future Optional Features](#10-future-optional-features)
11. [Explicit Out-of-Scope Items](#11-explicit-out-of-scope-items)
12. [Definition of Done](#12-definition-of-done)
13. [Rules for Future Antigravity Prompts](#13-rules-for-future-antigravity-prompts)

---

## 1. Project Purpose

The **Password Strength Checker / Password Security Analyzer** is a beginner-friendly cybersecurity portfolio project that evaluates password quality entirely within the user's browser. It delivers a defensible, multi-dimensional security assessment rather than a simplistic checklist score.

The central security principle is:

> **THE PLAINTEXT PASSWORD MUST NEVER LEAVE THE BROWSER.**

The analyzer goes beyond the naive rule `"8 characters + uppercase + number + symbol = strong"`. It distinguishes between:

1. **Mathematical entropy** — the theoretical information content of a password.
2. **Estimated practical strength** — mathematical entropy after applying structural penalties for predictable patterns, dictionary words, keyboard walks, etc.
3. **Real-world account security** — whether the password has been seen in known data breaches.

A long but predictable password (e.g., `Password1234!`) **must not** automatically receive a high security rating simply because its theoretical character-set entropy is high.

---

## 2. Target Users

| User | Description |
|---|---|
| **General users** | Individuals who want to evaluate and improve their passwords |
| **Students** | Learners studying cybersecurity, web development, or privacy |
| **Developers** | Engineers building or reviewing authentication systems |
| **Portfolio reviewers** | Hiring managers and technical interviewers evaluating the author's skills |

The UI must be approachable for non-technical users while the underlying analysis must be rigorous enough to satisfy a security-conscious reviewer.

---

## 3. Security Objectives

### 3.1 Non-Negotiable Security Rules

The following rules are **absolute** and may **never** be waived:

| # | Rule |
|---|---|
| 1 | Plaintext passwords must never be transmitted to a server. |
| 2 | Plaintext passwords must never be logged (console, file, or service). |
| 3 | Full SHA-1 or any full password hashes must not leave the browser. |
| 4 | Passwords must not be stored in `localStorage`. |
| 5 | Passwords must not be stored in `sessionStorage`. |
| 6 | Passwords must not be stored in cookies. |
| 7 | Passwords must not be sent to third-party AI services (e.g., OpenAI, Gemini, Anthropic). |
| 8 | `Math.random()` must not be used for password generation; use the **Web Crypto API**. |
| 9 | `innerHTML` must not be used to render user-controlled content (XSS prevention). |
| 10 | `eval()` and `new Function()` must not be used with user input. |
| 11 | No database may be introduced to this project. |
| 12 | No password history may be stored anywhere. |
| 13 | No password analytics may be collected or transmitted. |
| 14 | No unnecessary backend endpoints may be created. |

### 3.2 Analysis Integrity Principle

The analyzer must **not** rely on naive composition rules as a proxy for strength. The scoring model must independently assess:

- **Theoretical entropy** — derived from character-set size and password length.
- **Structural penalties** — reductions applied for patterns that make a password predictable (dictionary words, keyboard walks, repetition, sequential characters, leetspeak substitutions, etc.).
- **Practical strength** — the score a user sees, reflecting real-world guessability.

---

## 4. Feature Tiers

Features are organized into three tiers. MVP must be completed first. Intermediate and Advanced features are implemented only after MVP is stable.

### 4.1 MVP (Must ship)

| ID | Feature |
|---|---|
| F1 | Password input with show/hide toggle |
| F2 | Rule-based composition analysis (length, character classes, diversity) |
| F3 | Pattern and weakness detection (repeats, sequences, keyboard walks, leetspeak) |
| F4 | Entropy calculation (theoretical and penalty-adjusted) |
| F5 | Composite scoring and strength classification |
| F6 | Actionable, human-readable improvement recommendations |

### 4.2 Intermediate (After MVP is stable)

| ID | Feature |
|---|---|
| F7 | Optional breached-password check using HIBP Pwned Passwords k-anonymity API |
| F8 | Offline common-password list check (bundled wordlist — see Wordlist Policy) |
| F9 | Context-aware detection: penalize passwords containing the username or personal names |
| F10 | Cryptographically secure password generator (Web Crypto API) |

### 4.3 Advanced / Optional (Nice-to-have)

| ID | Feature |
|---|---|
| F11 | Passphrase mode — evaluate multi-word passphrases and diceware-style phrases |
| F12 | Crack-time estimation — estimate guesses-per-second under various attack scenarios |
| F13 | Downloadable PDF / JSON security report |
| F14 | Dark SOC-console theme enhancements and visual polish |

---

## 5. Functional Requirements

### 5.1 Password Input (F1)

- A single `<input type="password">` field must be provided.
- A show/hide toggle must allow the user to reveal or conceal the password.
- The field must clear on page unload to prevent residual data.
- No autocomplete that would persist the password (`autocomplete="new-password"` or `"off"`).

### 5.2 Composition Analysis (F2)

The analyzer must evaluate all of the following independently:

- **Length** — absolute character count
- **Lowercase letters** — presence and count
- **Uppercase letters** — presence and count
- **Digits** — presence and count
- **Symbols / special characters** — presence and count
- **Character diversity** — ratio of unique characters to total length
- **Character class coverage** — how many of the four classes are present

### 5.3 Pattern and Weakness Detection (F3)

The analyzer must detect and penalize all of the following patterns:

- **Repeated characters** — e.g., `aaa`, `111`
- **Sequential characters** — e.g., `abc`, `xyz`, `123`, `987`
- **Keyboard walks** — e.g., `qwerty`, `asdf`, `zxcv`, `qweasdzxc`
- **Leetspeak substitutions** — e.g., `p@ssw0rd`, `s3cur3`, `4dm1n`
- **Common password patterns** — e.g., `password`, `admin`, `letmein` (offline list, F8)

### 5.4 Entropy Calculation (F4)

- **Theoretical entropy** = `log2(charset_size ^ length)` where `charset_size` is the count of distinct character classes present in the password, mapped to the size of each pool.
- **Penalty-adjusted entropy** — subtract entropy bits proportional to detected weaknesses.
- Both values must be calculated entirely in the browser using JavaScript.
- Entropy values may be displayed as an informational detail; they must not be the sole basis for the visible strength score.

### 5.5 Composite Scoring and Classification (F5)

- A single composite score must be computed from composition, pattern, and entropy sub-scores.
- Score must map to a human-readable classification. Recommended labels (exact labels to be confirmed during implementation):
  - **Very Weak**
  - **Weak**
  - **Fair**
  - **Strong**
  - **Very Strong**
- The score must be updated in real time as the user types.

### 5.6 Recommendations (F6)

- At least one actionable, specific recommendation must appear for any password that does not score **Very Strong**.
- Recommendations must be positive and constructive (e.g., "Add symbols to increase unpredictability" not "Your password is bad").
- Recommendations must be generated from detected weaknesses, not from a fixed generic list.

### 5.7 Breach Check (F7 — Intermediate)

- Entirely optional. The application must remain fully functional if the external service is unavailable.
- Must use the **k-anonymity** range mechanism described in Section 9.3.
- The result must be displayed as advisory information, not a hard blocker.
- If the breach check is disabled or unavailable, the UI must indicate this gracefully.

### 5.8 Offline Common-Password Check (F8 — Intermediate)

- A curated, freely-licensed wordlist must be bundled with the application.
- The list must be checked entirely in the browser at runtime.
- The wordlist license must be verified before bundling (see Section 9.5 — Wordlist Policy).

### 5.9 Context-Aware Detection (F9 — Intermediate)

- If the user optionally provides a username or personal name, the analyzer must penalize passwords that contain or closely resemble that context string.
- The username/name is used only in the browser for comparison; it must not be transmitted anywhere.

### 5.10 Password Generator (F10 — Intermediate)

- Must use `window.crypto.getRandomValues()` exclusively. `Math.random()` is prohibited.
- User must be able to configure: length, character classes to include.
- The generated password must be copyable to clipboard without logging it.

---

## 6. Non-Functional Requirements

| Category | Requirement |
|---|---|
| **Performance** | Strength analysis must complete in < 100 ms for passwords up to 128 characters on a mid-range device. |
| **Browser compatibility** | Must work in the latest stable versions of Chrome, Firefox, and Edge without polyfills. |
| **Accessibility** | Strength indicator must include ARIA labels; color alone must not convey strength (text label required). |
| **Responsiveness** | UI must be usable on screen widths from 320 px (mobile) to 1920 px (desktop). |
| **No build step (MVP)** | MVP must run by opening `index.html` directly in a browser or via a simple local server. No npm build required. |
| **Offline operation** | Core analysis (F1–F6) must function with no network connection. |
| **Maintainability** | Each analysis concern (entropy, patterns, scoring) must be separable into distinct modules or functions. |
| **Testability** | Analysis functions must be pure (no DOM side effects) so they can be unit-tested independently. |

---

## 7. Privacy Requirements

| Requirement | Detail |
|---|---|
| **No server transmission** | The full password string must never be sent over any network connection. |
| **No persistent storage** | Passwords must not be written to `localStorage`, `sessionStorage`, IndexedDB, cookies, or any other persistent store. |
| **No logging** | Passwords must not appear in `console.log`, error logs, network payloads, or analytics events. |
| **No third-party AI** | Passwords must not be submitted to AI APIs (OpenAI, Gemini, Anthropic, Cohere, etc.). |
| **Minimal data collection** | No telemetry, analytics, or user tracking of any kind. |
| **Breach check k-anonymity** | Only the first 5 hex characters of the SHA-1 hash are sent to the backend / HIBP API. The full hash and suffix comparison must remain in the browser. |
| **No identifying metadata** | The backend (if any) must not receive username, IP correlation data, or any information that could link the query to the user. |

---

## 8. Free-Cost Requirements

### 8.1 Policy Statement

The entire project must be buildable and runnable at **$0 cost**. No feature may require payment, a paid subscription, a paid API tier, or billing credentials.

### 8.2 Preferred Technologies

In priority order:

1. **Browser-native APIs** (Web Crypto, Fetch, DOM)
2. **Vanilla HTML / CSS / JavaScript** — no framework required
3. **Python standard library** — for any backend or tooling
4. **Free and open-source packages** — when the standard library is insufficient
5. **Local / offline functionality** — preferred over any network dependency

### 8.3 Free Tool / Dependency Policy

Every future dependency introduced to this project must satisfy **at least one** of the following:

- ✅ Free and open-source (OSI-approved license or equivalent)
- ✅ Browser-native (no external package required)
- ✅ Python standard library
- ✅ Freely available without payment for the functionality actually used
- ✅ Locally runnable without a remote service

**Prohibited without explicit justification and free-tier confirmation:**

- ❌ Dependencies that require payment, credits, or a billing account
- ❌ Services with "free tiers" that do not cover the project's actual usage without payment
- ❌ npm packages, unless a later requirement genuinely cannot be met without them
- ❌ AI APIs (regardless of free tier)
- ❌ Analytics or telemetry services

> **Rule:** Do not assume a service is free simply because it advertises a "free tier." Verify that the specific functionality needed is available for free before adding the dependency.

---

## 9. Architecture Constraints

### 9.1 Core Stack (MVP)

| Layer | Technology | Rationale |
|---|---|---|
| **Frontend** | Vanilla HTML5, CSS3, JavaScript (ES Modules) | Zero cost, no build step, portfolio-demonstrable |
| **Cryptography** | Web Crypto API (`window.crypto`) | Browser-native, secure, free |
| **Backend (optional)** | Python + standard library (`http.server`, `urllib`) | Required only to proxy HIBP range requests; not needed for MVP |
| **Package manager** | pip (Python only) | npm avoided unless strictly necessary |

### 9.2 Module Separation Constraint

Analysis logic must be organized into clearly separated concerns:

```
analysis/
  entropy.js          — Shannon and character-set entropy calculations
  composition.js      — Character class and length checks
  patterns.js         — Sequence, repeat, keyboard-walk, leetspeak detection
  scoring.js          — Composite score assembly
  recommendations.js  — Human-readable feedback generation
```

> Note: Exact file paths are determined during implementation. This is the intended logical structure.

### 9.3 Breach Check Architecture (Future — F7)

The breach check must use the **HIBP Pwned Passwords k-anonymity range API** as follows:

```
Browser
  password (plaintext, stays in browser)
  → SHA-1 hash computed via Web Crypto API
  → extract first 5 hex characters (prefix only)
  → send prefix to backend

Backend (thin proxy)
  prefix (5 hex chars only)
  → GET https://api.pwnedpasswords.com/range/{prefix}
  → return full suffix list to browser

Browser
  → compare remaining hash suffix against suffix list
  → report match count to user
```

**What the backend must never receive:**

- Plaintext password
- Full SHA-1 hash (40 hex chars)
- Password suffix (chars 6–40 of the hash)
- Username or any user-identifying information

**Availability constraint:** If the external HIBP service or the backend proxy is unavailable, the application must gracefully degrade. The breach check result must be shown as absent/unavailable, not as an error that blocks other functionality.

### 9.4 No Build Step for MVP

The MVP must not require:

- npm / Node.js
- A bundler (Webpack, Vite, Parcel, esbuild, etc.)
- A transpiler (Babel, TypeScript compiler)
- Any command beyond opening a file or running `python -m http.server`

### 9.5 Wordlist Policy

A common-password list is required for F8. Before any wordlist is bundled:

1. **Verify the exact source** of the wordlist (URL, repository, author).
2. **Verify the license** — confirm the wordlist is freely redistributable for this project's purpose. Public availability does not imply redistribution rights.
3. **Document the license** in a `LICENSES` or `THIRD_PARTY_NOTICES` file at the time of inclusion.
4. **Do not assume** a list is legally redistributable merely because it appears on GitHub or is widely shared.

> This requirement is **not satisfied** by adding any wordlist without completing steps 1–4.

### 9.6 Deployment Policy

| Environment | Status |
|---|---|
| **Local development** | Official supported environment — the project must be fully demonstrable locally |
| **Render / Railway / Fly.io** | Optional — may be deployed but must not be required |
| **Vercel / GitHub Pages** | Optional — suitable for static frontend only |
| **Any hosting provider** | Optional — the project must function locally at $0 without any hosted service |

---

## 10. Future Optional Features

The following features are documented for future consideration. They are **out of scope** until explicitly promoted to a feature tier by the project owner:

| Feature | Notes |
|---|---|
| Multi-language UI | Localization/i18n support |
| Browser extension | Package the analyzer as a Chrome/Firefox extension |
| Integration API | Embeddable widget for third-party sites |
| Server-side analysis | Contradicts the core privacy principle; requires strong justification |
| Mobile app | React Native / Flutter wrapper |
| CI/CD pipeline | GitHub Actions for automated testing |

---

## 11. Explicit Out-of-Scope Items

The following are **permanently excluded** from this project unless the project owner explicitly revises this document:

| Item | Reason |
|---|---|
| Database (any) | Privacy risk; no persistent user data needed |
| Authentication / login | Not required; no user accounts |
| Password history | Privacy risk; violates security requirement #12 |
| Server-side password analysis | Violates the core privacy principle |
| AI/LLM API integration | Privacy risk; passwords must not leave the browser |
| Paid APIs or services | Violates the free-cost requirement |
| npm or Node.js (MVP) | Not required for MVP; increases complexity |
| Analytics / telemetry | Violates privacy requirements |
| Cloud database | Out of scope; no database permitted |
| User accounts | Out of scope |

---

## 12. Definition of Done

The project is considered **Done** when all of the following are true:

### Phase Completion Criteria

| Phase | Done When |
|---|---|
| **MVP** | F1–F6 implemented, tested, and working offline in a browser by opening `index.html` |
| **Intermediate** | F7–F10 implemented with all security and privacy requirements intact |
| **Advanced** | F11–F14 implemented; polished UI; portfolio-ready |

### Quality Gates (apply to every phase)

- [ ] All 14 non-negotiable security rules (Section 3.1) are verifiably satisfied.
- [ ] No password or password-derived data is transmitted over any network.
- [ ] All analysis logic is separated from UI rendering code.
- [ ] The application works fully offline (core features, no network required).
- [ ] The application opens and runs without any build step (MVP).
- [ ] No paid dependency has been introduced.
- [ ] Every introduced dependency satisfies the Free Tool / Dependency Policy (Section 8.3).
- [ ] Any bundled wordlist has a verified, documented license.
- [ ] The strength score correctly penalizes long-but-predictable passwords.
- [ ] Recommendations are specific to detected weaknesses, not generic.
- [ ] The UI is accessible (ARIA labels, text labels for strength, keyboard navigable).
- [ ] The application is responsive from 320 px to 1920 px screen width.

---

## 13. Rules for Future Antigravity Prompts

The following rules **must be enforced** by the Antigravity AI assistant in all future phases of this project. They override any default behavior.

### 13.1 Privacy Enforcement

> Antigravity must refuse to implement any feature that transmits plaintext passwords, full password hashes, or any password-derived identifying information beyond the 5-character k-anonymity prefix.

### 13.2 Cost Enforcement

> Antigravity must refuse to introduce any dependency that requires payment, billing, or a paid API tier. If a proposed approach requires payment, it must stop and propose a free alternative before proceeding.

### 13.3 Scope Enforcement

> Antigravity must not introduce a database, authentication system, AI API, analytics, npm tooling (without explicit approval), or any item listed in Section 11 without explicit written approval from the project owner.

### 13.4 Security Rule Enforcement

> Antigravity must not write code that uses `innerHTML` with user-controlled input, `Math.random()` for password generation, `eval()` with user input, or `localStorage`/`sessionStorage`/cookies to store passwords.

### 13.5 Phase Discipline

> Antigravity must not implement features from a later tier until the current tier is marked complete. If a prompt asks for a higher-tier feature before the current tier is done, it must flag this and ask for confirmation before proceeding.

### 13.6 Dependency Review

> Before adding any new dependency (npm package, Python package, external API, CDN resource), Antigravity must state the dependency name, its license, its cost, and confirm it satisfies the Free Tool / Dependency Policy. It must not install or import the dependency until the user confirms.

### 13.7 Wordlist Gate

> Antigravity must not bundle any wordlist until it has: (1) identified the exact source, (2) verified the license, and (3) received explicit user confirmation to proceed.

### 13.8 Build Step Gate

> Antigravity must not introduce a build step (bundler, transpiler, or npm script) for the MVP without explicit user approval and a documented justification.

### 13.9 Analysis Integrity

> Antigravity must not implement a scoring system that awards a high strength rating to long-but-predictable passwords. The composite score must always reflect structural penalties, not just theoretical entropy.

### 13.10 Documentation Discipline

> Antigravity must not overwrite `docs/scope.md` without first reading the current version and explaining what is being changed and why. Scope changes require user approval.

---

*End of scope document.*
