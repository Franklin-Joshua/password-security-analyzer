/**
 * ui.js — DOM Wiring for Password Security Analyzer SOC Console
 *
 * Responsibility: Bridge analyzer, breach checker, generator, passphrase generator,
 * crack-time estimator, and report builder to the DOM.
 *
 * SECURITY INVARIANTS:
 *   - Plaintext passwords NEVER stored in storage APIs or logged.
 *   - innerHTML is NEVER used for user-controlled or generated content (XSS prevention).
 *   - All user-visible text uses textContent or createElement/append.
 *   - Reports NEVER contain plaintext passwords or full hashes.
 *
 * @module ui
 */

import { analyzePassword } from "./analyzer/analyzer.js";
import { checkPasswordBreach } from "./breachChecker.js";
import { generatePassword, copyToClipboard } from "./generator.js";
import { generatePassphrase } from "./passphrase.js";
import { estimateCrackTime } from "./crackTime.js";
import { buildSecurityReport, downloadJsonReport, triggerPrintReport } from "./report.js";

// ── State variables for active analysis & breach results ─────────────────────
let lastAnalysisResult = null;
let lastBreachResult   = null;

// ── Element references ───────────────────────────────────────────────────────
const elPasswordInput       = document.getElementById("password-input");
const elToggleVisibility    = document.getElementById("toggle-visibility");
const elContextInput        = document.getElementById("context-input");

// Score Hero
const elScoreValue          = document.getElementById("score-value");
const elScoreBar            = document.getElementById("score-bar");
const elRatingLabel         = document.getElementById("rating-label");
const elDisclaimer          = document.getElementById("score-disclaimer");

// Crack Time & Entropy
const elCrackTimeVal        = document.getElementById("cracktime-value");
const elCrackTimeDisc       = document.getElementById("cracktime-disclaimer");
const elEntropyTheo         = document.getElementById("entropy-theoretical");
const elEntropyAdj          = document.getElementById("entropy-adjusted");
const elPoolSize            = document.getElementById("pool-size");

// Composition & Findings
const elLength              = document.getElementById("stat-length");
const elUniqueCount         = document.getElementById("stat-unique");
const elClassCount          = document.getElementById("stat-classes");
const elClassList           = document.getElementById("class-list");
const elPatternsList        = document.getElementById("patterns-list");
const elRecsList            = document.getElementById("recommendations-list");

// F7 Breach Check
const elCheckBreachBtn      = document.getElementById("check-breach-btn");
const elBreachBadge         = document.getElementById("breach-status-badge");
const elBreachResult        = document.getElementById("breach-result");

// F10 Password Generator
const elGenLengthRange      = document.getElementById("gen-length-range");
const elGenLengthVal        = document.getElementById("gen-length-val");
const elGenOptLowercase     = document.getElementById("gen-opt-lowercase");
const elGenOptUppercase     = document.getElementById("gen-opt-uppercase");
const elGenOptDigits        = document.getElementById("gen-opt-digits");
const elGenOptSymbols       = document.getElementById("gen-opt-symbols");
const elGenerateBtn         = document.getElementById("generate-btn");
const elGenOutput           = document.getElementById("generated-password-output");
const elToggleGenVisibility = document.getElementById("toggle-gen-visibility");
const elCopyGenBtn          = document.getElementById("copy-gen-btn");
const elAnalyzeGenBtn       = document.getElementById("analyze-gen-btn");
const elCopyStatus          = document.getElementById("copy-status");

// F11 Passphrase Generator
const elPassWordsRange      = document.getElementById("pass-words-range");
const elPassWordsVal        = document.getElementById("pass-words-val");
const elPassSeparatorSelect = document.getElementById("pass-separator-select");
const elPassOptCapitalize   = document.getElementById("pass-opt-capitalize");
const elPassOptNumber       = document.getElementById("pass-opt-number");
const elPassOptSymbol       = document.getElementById("pass-opt-symbol");
const elGenPassphraseBtn    = document.getElementById("generate-passphrase-btn");
const elPassphraseOutput    = document.getElementById("generated-passphrase-output");
const elCopyPassphraseBtn   = document.getElementById("copy-passphrase-btn");
const elAnalyzePassphraseBtn= document.getElementById("analyze-passphrase-btn");
const elPassphraseCopyStatus= document.getElementById("passphrase-copy-status");

// F13 Reports
const elDownloadJsonBtn     = document.getElementById("download-json-btn");
const elPrintPdfBtn         = document.getElementById("print-pdf-btn");

// Print Layout Elements
const elPrintDate           = document.getElementById("print-date");
const elPrintScore          = document.getElementById("print-score");
const elPrintRating         = document.getElementById("print-rating");
const elPrintEntropyTheo    = document.getElementById("print-entropy-theo");
const elPrintEntropyAdj     = document.getElementById("print-entropy-adj");
const elPrintCrackTime      = document.getElementById("print-cracktime");
const elPrintBreach         = document.getElementById("print-breach");
const elPrintPatterns       = document.getElementById("print-patterns");
const elPrintRecs           = document.getElementById("print-recs");

const ALL_RATING_CLASSES = [
  "rating-very-weak", "rating-weak", "rating-fair",
  "rating-strong", "rating-very-strong",
];

// ── Show / Hide toggle ─────────────────────────────────────────────────────
function handleToggleVisibility() {
  const isHidden = elPasswordInput.type === "password";
  elPasswordInput.type = isHidden ? "text" : "password";
  elToggleVisibility.textContent = isHidden ? "Hide" : "Show";
  elToggleVisibility.setAttribute("aria-pressed", String(isHidden));
}

function handleToggleGenVisibility() {
  const isHidden = elGenOutput.type === "password";
  elGenOutput.type = isHidden ? "text" : "password";
  elToggleGenVisibility.textContent = isHidden ? "Hide" : "Show";
  elToggleGenVisibility.setAttribute("aria-pressed", String(isHidden));
}

// ── Render helpers ─────────────────────────────────────────────────────────

function renderScore(score, rating, ratingCssClass) {
  elScoreValue.textContent = String(score);
  elScoreBar.style.width   = `${score}%`;
  elScoreBar.setAttribute("aria-valuenow", String(score));

  ALL_RATING_CLASSES.forEach(c => {
    elScoreBar.classList.remove(c);
    elRatingLabel.classList.remove(c);
  });
  elScoreBar.classList.add(ratingCssClass);
  elRatingLabel.classList.add(ratingCssClass);
  elRatingLabel.textContent = rating;
}

function renderCrackTimeAndEntropy(entropy) {
  elEntropyTheo.textContent = `${entropy.theoretical} bits`;
  elEntropyAdj.textContent  = `${entropy.adjusted} bits`;
  elPoolSize.textContent    = entropy.isEstimated
    ? `~${entropy.poolSize} (estimate — Unicode chars present)`
    : String(entropy.poolSize);

  const crack = estimateCrackTime(entropy.adjusted);
  if (elCrackTimeVal) elCrackTimeVal.textContent = crack.formattedDisplay;
  if (elCrackTimeDisc) elCrackTimeDisc.textContent = crack.disclaimer;
}

function renderComposition(result) {
  elLength.textContent      = String(result.length);
  elUniqueCount.textContent = String(result.uniqueCount);
  elClassCount.textContent  = String(result.classCount);

  elClassList.textContent = "";
  const classes = [
    { key: "lowercase",  label: "Lowercase (a–z)" },
    { key: "uppercase",  label: "Uppercase (A–Z)" },
    { key: "digits",     label: "Digits (0–9)" },
    { key: "symbols",    label: "Symbols (!@#…)" },
    { key: "whitespace", label: "Whitespace" },
    { key: "unicode",    label: "Unicode / Extended" },
  ];
  for (const { key, label } of classes) {
    const li   = document.createElement("li");
    const mark = document.createElement("span");
    mark.className   = result.characterClasses[key] ? "class-present" : "class-absent";
    mark.textContent = result.characterClasses[key] ? "✓" : "✗";
    mark.setAttribute("aria-hidden", "true");
    const text = document.createElement("span");
    text.textContent = ` ${label}`;
    li.append(mark, text);
    li.setAttribute("aria-label", `${label}: ${result.characterClasses[key] ? "present" : "absent"}`);
    elClassList.append(li);
  }
}

function renderPatterns(patterns) {
  elPatternsList.textContent = "";
  if (patterns.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No structural weaknesses detected.";
    li.className   = "finding-none";
    elPatternsList.append(li);
    return;
  }
  for (const p of patterns) {
    const li       = document.createElement("li");
    li.className   = `finding finding-${p.severity}`;
    const badge    = document.createElement("span");
    badge.className   = `severity-badge severity-${p.severity}`;
    badge.textContent = p.severity.toUpperCase();
    const desc        = document.createElement("span");
    desc.textContent  = ` ${p.description}`;
    li.append(badge, desc);
    elPatternsList.append(li);
  }
}

function renderRecommendations(recommendations) {
  elRecsList.textContent = "";
  for (const rec of recommendations) {
    const li        = document.createElement("li");
    li.className    = `rec rec-${rec.priority}`;
    const badge     = document.createElement("span");
    badge.className    = `priority-badge priority-${rec.priority}`;
    badge.textContent  = rec.priority.toUpperCase();
    const msg          = document.createElement("span");
    msg.textContent    = ` ${rec.message}`;
    li.append(badge, msg);
    elRecsList.append(li);
  }
}

function syncPrintLayout(result, breach) {
  if (!elPrintScore) return;
  const crack = estimateCrackTime(result.entropy?.adjusted ?? 0);

  if (elPrintDate) elPrintDate.textContent = `Generated: ${new Date().toLocaleString()}`;
  elPrintScore.textContent = String(result.score ?? 0);
  elPrintRating.textContent = result.rating ?? "Very Weak";
  elPrintEntropyTheo.textContent = `${result.entropy?.theoretical ?? 0} bits`;
  elPrintEntropyAdj.textContent = `${result.entropy?.adjusted ?? 0} bits`;
  elPrintCrackTime.textContent = crack.formattedDisplay;
  elPrintBreach.textContent = breach?.message ?? "Not Checked";

  elPrintPatterns.textContent = "";
  (result.patterns || []).forEach(p => {
    const li = document.createElement("li");
    li.textContent = `[${p.severity.toUpperCase()}] ${p.description}`;
    elPrintPatterns.append(li);
  });

  elPrintRecs.textContent = "";
  (result.recommendations || []).forEach(r => {
    const li = document.createElement("li");
    li.textContent = `[${r.priority.toUpperCase()}] ${r.message}`;
    elPrintRecs.append(li);
  });
}

// ── Main analysis handler ──────────────────────────────────────────────────

function handlePasswordInput() {
  const password = elPasswordInput.value;
  const context  = elContextInput ? elContextInput.value : "";

  const result = analyzePassword(password, context);
  lastAnalysisResult = result;

  renderScore(result.score, result.rating, result.ratingCssClass);
  renderCrackTimeAndEntropy(result.entropy);
  renderComposition(result);
  renderPatterns(result.patterns);
  renderRecommendations(result.recommendations);

  if (elDisclaimer) {
    elDisclaimer.textContent = result.metadata.disclaimer;
  }

  // Reset breach state on password edit
  lastBreachResult = null;
  if (elBreachBadge) {
    elBreachBadge.className = "status-badge status-idle";
    elBreachBadge.textContent = "Not Checked";
    elBreachResult.textContent = "Click 'Check Data Breaches' to query Have I Been Pwned via k-anonymity.";
  }

  syncPrintLayout(result, lastBreachResult);
}

// ── F7 Breach Check Handler ────────────────────────────────────────────────

async function handleBreachCheck() {
  const password = elPasswordInput.value;
  if (!password) {
    elBreachResult.textContent = "Please enter a password first.";
    return;
  }

  elBreachBadge.className = "status-badge status-checking";
  elBreachBadge.textContent = "Checking...";
  elBreachResult.textContent = "Computing local SHA-1 and querying 5-char prefix...";
  elCheckBreachBtn.disabled = true;

  const res = await checkPasswordBreach(password);
  lastBreachResult = res;

  elCheckBreachBtn.disabled = false;
  elBreachBadge.className = `status-badge status-${res.status}`;

  if (res.status === "found") {
    elBreachBadge.textContent = "FOUND IN BREACH";
  } else if (res.status === "not_found") {
    elBreachBadge.textContent = "NOT FOUND";
  } else {
    elBreachBadge.textContent = "UNAVAILABLE";
  }

  elBreachResult.textContent = res.message;
  syncPrintLayout(lastAnalysisResult, lastBreachResult);
}

// ── F10 Generator Handlers ─────────────────────────────────────────────────

function handleGeneratePassword() {
  const options = {
    length: parseInt(elGenLengthRange.value, 10),
    lowercase: elGenOptLowercase.checked,
    uppercase: elGenOptUppercase.checked,
    digits: elGenOptDigits.checked,
    symbols: elGenOptSymbols.checked,
  };

  try {
    const pwd = generatePassword(options);
    elGenOutput.value = pwd;
    elCopyStatus.textContent = "";
  } catch (err) {
    elCopyStatus.textContent = err.message || "Select at least one character class.";
  }
}

async function handleCopyGenerated() {
  const pwd = elGenOutput.value;
  if (!pwd) {
    elCopyStatus.textContent = "Generate a password first.";
    return;
  }

  const success = await copyToClipboard(pwd);
  if (success) {
    elCopyStatus.textContent = "✓ Password copied to clipboard!";
    setTimeout(() => { if (elCopyStatus.textContent.includes("copied")) elCopyStatus.textContent = ""; }, 3000);
  } else {
    elCopyStatus.textContent = "Failed to copy automatically.";
  }
}

function handleAnalyzeGenerated() {
  const pwd = elGenOutput.value;
  if (!pwd) return;
  elPasswordInput.value = pwd;
  elPasswordInput.type = elGenOutput.type;
  handlePasswordInput();
  elPasswordInput.scrollIntoView({ behavior: "smooth", block: "center" });
  elPasswordInput.focus();
}

// ── F11 Passphrase Generator Handlers ──────────────────────────────────────

function handleGeneratePassphrase() {
  const options = {
    wordCount: parseInt(elPassWordsRange.value, 10),
    separator: elPassSeparatorSelect.value,
    capitalize: elPassOptCapitalize.checked,
    includeNumber: elPassOptNumber.checked,
    includeSymbol: elPassOptSymbol.checked,
  };

  try {
    const pass = generatePassphrase(options);
    elPassphraseOutput.value = pass;
    elPassphraseCopyStatus.textContent = "";
  } catch (err) {
    elPassphraseCopyStatus.textContent = err.message || "Passphrase generation failed.";
  }
}

async function handleCopyPassphrase() {
  const pass = elPassphraseOutput.value;
  if (!pass) {
    elPassphraseCopyStatus.textContent = "Generate a passphrase first.";
    return;
  }
  const success = await copyToClipboard(pass);
  if (success) {
    elPassphraseCopyStatus.textContent = "✓ Passphrase copied to clipboard!";
    setTimeout(() => { if (elPassphraseCopyStatus.textContent.includes("copied")) elPassphraseCopyStatus.textContent = ""; }, 3000);
  } else {
    elPassphraseCopyStatus.textContent = "Failed to copy automatically.";
  }
}

function handleAnalyzePassphrase() {
  const pass = elPassphraseOutput.value;
  if (!pass) return;
  elPasswordInput.value = pass;
  elPasswordInput.type = "text";
  handlePasswordInput();
  elPasswordInput.scrollIntoView({ behavior: "smooth", block: "center" });
  elPasswordInput.focus();
}

// ── F13 Report Handlers ───────────────────────────────────────────────────

function handleDownloadJsonReport() {
  if (!lastAnalysisResult) {
    alert("Please perform a password analysis first.");
    return;
  }
  const report = buildSecurityReport(lastAnalysisResult, lastBreachResult);
  downloadJsonReport(report);
}

function handlePrintPdfReport() {
  if (!lastAnalysisResult) {
    alert("Please perform a password analysis first.");
    return;
  }
  syncPrintLayout(lastAnalysisResult, lastBreachResult);
  triggerPrintReport();
}

// ── Initialisation ─────────────────────────────────────────────────────────

export function initUI() {
  if (!elPasswordInput) {
    console.error("[ui] #password-input element not found.");
    return;
  }

  elPasswordInput.addEventListener("input", handlePasswordInput);

  if (elContextInput) elContextInput.addEventListener("input", handlePasswordInput);
  if (elToggleVisibility) elToggleVisibility.addEventListener("click", handleToggleVisibility);

  // F7 Breach Check
  if (elCheckBreachBtn) elCheckBreachBtn.addEventListener("click", handleBreachCheck);

  // F10 Generator
  if (elGenLengthRange) {
    elGenLengthRange.addEventListener("input", () => {
      elGenLengthVal.textContent = elGenLengthRange.value;
    });
  }
  if (elGenerateBtn) elGenerateBtn.addEventListener("click", handleGeneratePassword);
  if (elToggleGenVisibility) elToggleGenVisibility.addEventListener("click", handleToggleGenVisibility);
  if (elCopyGenBtn) elCopyGenBtn.addEventListener("click", handleCopyGenerated);
  if (elAnalyzeGenBtn) elAnalyzeGenBtn.addEventListener("click", handleAnalyzeGenerated);

  // F11 Passphrase Generator
  if (elPassWordsRange) {
    elPassWordsRange.addEventListener("input", () => {
      elPassWordsVal.textContent = elPassWordsRange.value;
    });
  }
  if (elGenPassphraseBtn) elGenPassphraseBtn.addEventListener("click", handleGeneratePassphrase);
  if (elCopyPassphraseBtn) elCopyPassphraseBtn.addEventListener("click", handleCopyPassphrase);
  if (elAnalyzePassphraseBtn) elAnalyzePassphraseBtn.addEventListener("click", handleAnalyzePassphrase);

  // F13 Reports
  if (elDownloadJsonBtn) elDownloadJsonBtn.addEventListener("click", handleDownloadJsonReport);
  if (elPrintPdfBtn) elPrintPdfBtn.addEventListener("click", handlePrintPdfReport);

  // Clear sensitive fields on unload
  window.addEventListener("beforeunload", () => {
    elPasswordInput.value = "";
    if (elGenOutput) elGenOutput.value = "";
    if (elPassphraseOutput) elPassphraseOutput.value = "";
  });

  // Initial runs
  handlePasswordInput();
  handleGeneratePassword();
  handleGeneratePassphrase();

  console.info("[ui] SOC Password Security Analyzer UI (Phase 4) initialised.");
}
