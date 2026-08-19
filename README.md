# Password Strength Checker / Password Security Analyzer

A privacy-first, browser-based Password Security Operations Center (SOC) Console.  
Passwords are analyzed entirely in your browser — **plaintext passwords never leave your device**.

> **Status:** Phase 4 — Final SOC Console & Advanced Features (COMPLETE)  
> Full portfolio project featuring real-time analysis, k-anonymity breach lookup, CSPRNG password/passphrase generators, educational crack-time estimation, and JSON/PDF audit reports.

---

## Core Principles

| Principle | Detail |
|---|---|
| 🔒 **Privacy-first** | Plaintext passwords are never transmitted to any server |
| 🛡️ **k-Anonymity** | Breach checks send only 5-character SHA-1 hash prefixes |
| 🎲 **CSPRNG** | Uses Web Crypto API with rejection sampling (zero modulo bias) |
| 💰 **$0 cost** | Built entirely on free and open-source tools with zero paid APIs |
| 📴 **Local-first** | Core features work fully offline |
| 🚫 **No tracking** | No analytics, no telemetry, no persistent data collection |

---

## Current Stack

| Layer | Technology |
|---|---|
| Frontend | Vanilla HTML5, CSS3, JavaScript (ES Modules) |
| Backend | Python 3.11+ — standard library only (`http.server`, `urllib`) |
| Cryptography | Web Crypto API (`window.crypto.subtle`, `getRandomValues`) |
| Dependencies | **None** — 0 npm packages, 0 pip packages required |

---

## Implemented Feature Tiers

### Phase 2 — Core Analysis Engine (MVP)
The following MVP features (F1–F6) run 100% client-side in `frontend/js/analyzer/`:

| Feature | Module | Description |
|---|---|---|
| F1 Password input | `ui.js` | Show/hide toggle, real-time analysis, clears on unload |
| F2 Composition | `analyzer/composition.js` | Length, character classes, unique ratio (Unicode-aware) |
| F3 Pattern detection | `analyzer/patterns.js` | Repeats, sequences, keyboard walks, leet, username context |
| F4 Entropy | `analyzer/entropy.js` | Theoretical + penalty-adjusted entropy in bits |
| F5 Scoring | `analyzer/scoring.js` | Transparent 0–100 composite score, 5-band rating |
| F6 Recommendations | `analyzer/recommendations.js` | Findings-driven, prioritised, non-redundant suggestions |

### Phase 3 — Intermediate Security Features
The following features (F7–F10) enhance privacy, breach awareness, and password generation:

| Feature | Module | Description |
|---|---|---|
| F7 Breach lookup | `breachChecker.js` | Optional Have I Been Pwned range check using 5-char SHA-1 k-anonymity prefix |
| F8 Common passwords | `analyzer/constants.js` | Offline curated 150+ common passwords set (SecLists / CC0 Public Domain) |
| F9 Context detection | `analyzer/patterns.js` | Normalized matching, separator stripping, and numeric suffix checks |
| F10 CSPRNG Generator | `generator.js` | Web Crypto CSPRNG generator with rejection sampling & class representation guarantees |

### Phase 4 — Advanced Features & SOC Console
The following features (F11–F14) deliver advanced security analysis, passphrase tools, and audit reports:

| Feature | Module | Description |
|---|---|---|
| F11 Passphrase mode | `passphrase.js` | CSPRNG passphrase generator using EFF Short Wordlist (Public Domain CC0) |
| F12 Crack-time model | `crackTime.js` | Educational crack-time model based on effective entropy & documented attack rates |
| F13 JSON Audit Report | `report.js` | Downloadable privacy-safe JSON security report (Schema v1.0) |
| F13 Print / PDF Report | `report.js` & `styles.css` | Browser-native `@media print` layout for Save as PDF / Print workflows |
| F14 SOC Console UI | `index.html` & `styles.css` | Dark SOC security operations center analyst dashboard with responsive layout |

---

## Documentation Index

- [`docs/scope.md`](docs/scope.md) — Authoritative project scope & binding security rules.
- [`docs/scoring-model.md`](docs/scoring-model.md) — 10-factor composite scoring formula documentation.
- [`docs/privacy-architecture.md`](docs/privacy-architecture.md) — Client data boundaries & k-anonymity 5-char SHA-1 prefix spec.
- [`docs/crack-time-model.md`](docs/crack-time-model.md) — Educational crack-time formulas & attack rate assumptions.
- [`docs/report-schema.md`](docs/report-schema.md) — JSON Audit Report Schema v1.0 specification.
- [`docs/threat-model.md`](docs/threat-model.md) — 11 security threat vectors and mitigations.

---

## Project Structure

```
Password Strength Checker/
├── frontend/
│   ├── index.html          # SOC Console Dashboard HTML5
│   ├── css/
│   │   └── styles.css      # Dark SOC design system & @media print CSS
│   └── js/
│       ├── main.js         # Entry point initializing UI
│       ├── ui.js           # DOM orchestration & event handlers
│       ├── breachChecker.js # F7 Web Crypto SHA-1 & 5-char k-anonymity client
│       ├── generator.js     # F10 Web Crypto CSPRNG password generator
│       ├── passphrase.js   # F11 CSPRNG passphrase generator (EFF wordlist)
│       ├── crackTime.js    # F12 Educational crack-time estimator
│       ├── report.js       # F13 JSON report builder & browser Blob download
│       └── analyzer/
│           ├── analyzer.js        # Main public analyzer API
│           ├── composition.js     # F2 Character class composition
│           ├── patterns.js        # F3 & F9 Pattern & context detection
│           ├── entropy.js         # F4 Entropy calculation
│           ├── scoring.js         # F5 Composite scoring model
│           ├── recommendations.js # F6 Findings-driven suggestions
│           └── constants.js       # Pool sizes, weights, and F8 common list
├── backend/
│   ├── main.py             # Minimal server (Health & HIBP 5-char prefix proxy)
│   └── requirements.txt    # Empty (stdlib only)
├── tests/
│   └── frontend/
│       └── analyzer.test.html # Browser unit test suite (40+ assertions)
├── docs/
│   ├── scope.md
│   ├── scoring-model.md
│   ├── privacy-architecture.md
│   ├── crack-time-model.md
│   ├── report-schema.md
│   └── threat-model.md
├── screenshots/
├── .env.example
├── .gitignore
├── README.md
└── LICENSE
```

---

## Local Setup & Testing

### Prerequisites

- A modern browser (Chrome, Firefox, or Edge — latest stable)
- Python 3.11 or newer

No npm, no Node.js, no pip packages, no build step required.

### Run the Application

1. **Start the backend server (health check & HIBP 5-char prefix proxy):**
   ```bash
   python backend/main.py
   # Backend runs at: http://127.0.0.1:8000
   ```

2. **Serve the SOC Console frontend:**
   ```bash
   python -m http.server 5500
   # Open browser to: http://localhost:5500
   ```

3. **Run Unit Tests:**
   Open `http://localhost:5500/tests/frontend/analyzer.test.html` in your browser.

---

## Security & Privacy Policies

Key guarantees:
- Passwords are never sent to a server.
- Passwords are never logged.
- Passwords are never stored (`localStorage`, `sessionStorage`, cookies).
- Password and passphrase generation use `window.crypto.getRandomValues()` — never `Math.random()`.
- `innerHTML` is never used with user-controlled content.
- Reports omit plaintext passwords, full hashes, and username strings.

---

## License

MIT — see [LICENSE](LICENSE).
