/**
 * report.js — F13: JSON & Printable Security Report Generator
 * Password Security Analyzer
 *
 * Generates privacy-safe analysis reports for download or printing.
 *
 * CRITICAL PRIVACY GUARANTEES:
 *   - The report NEVER contains the plaintext password.
 *   - The report NEVER contains full SHA-1 hashes or suffixes.
 *   - The report NEVER contains usernames or context data.
 *   - Reports are generated 100% locally in the browser using Blobs.
 *   - Zero network transmission.
 *
 * @module report
 */

import { estimateCrackTime } from "./crackTime.js";

export const REPORT_SCHEMA_VERSION = "1.0";

/**
 * Builds a structured, privacy-safe report object from local analysis state.
 *
 * @param {Object} analysisResult - Output from analyzePassword().
 * @param {Object} [breachResult]  - Output from checkPasswordBreach().
 * @returns {Object} JSON report payload.
 */
export function buildSecurityReport(analysisResult, breachResult = null) {
  if (!analysisResult || typeof analysisResult !== "object") {
    throw new Error("buildSecurityReport: valid analysisResult object required");
  }

  const now = new Date();
  const crackTime = estimateCrackTime(analysisResult.entropy?.adjusted ?? 0);

  // Filter patterns to ensure no secret data is leaked
  const safePatterns = (analysisResult.patterns || []).map(p => ({
    type: p.type,
    severity: p.severity,
    description: p.description,
  }));

  const safeRecommendations = (analysisResult.recommendations || []).map(r => ({
    priority: r.priority,
    message: r.message,
  }));

  return Object.freeze({
    schemaVersion: REPORT_SCHEMA_VERSION,
    generatedAt: now.toISOString(),
    analysis: {
      score: analysisResult.score ?? 0,
      rating: analysisResult.rating ?? "Very Weak",
      entropy: {
        theoreticalBits: analysisResult.entropy?.theoretical ?? 0,
        adjustedBits: analysisResult.entropy?.adjusted ?? 0,
        poolSize: analysisResult.entropy?.poolSize ?? 0,
        isEstimated: analysisResult.entropy?.isEstimated ?? false,
      },
      composition: {
        length: analysisResult.length ?? 0,
        classCount: analysisResult.classCount ?? 0,
        uniqueCount: analysisResult.uniqueCount ?? 0,
        uniqueRatio: analysisResult.uniqueRatio ?? 0,
        characterClasses: analysisResult.characterClasses ?? {},
      },
      patterns: safePatterns,
      recommendations: safeRecommendations,
    },
    breachCheck: {
      status: breachResult?.status ?? "not_checked",
      count: breachResult?.count ?? 0,
    },
    crackTimeEstimate: {
      formattedDisplay: crackTime.formattedDisplay,
      estimatedSeconds: crackTime.estimatedSeconds,
      guessesPerSecond: crackTime.guessesPerSecond,
      disclaimer: crackTime.disclaimer,
    },
    metadata: {
      generator: "Password Security Analyzer v0.4.0 (Phase 4)",
      privacyAssurance: "This report contains security metrics only. Plaintext passwords are never stored or included in reports.",
    },
  });
}

/**
 * Generates a formatted date string for report filenames (YYYYMMDD-HHMMSS).
 * @param {Date} [d=new Date()]
 * @returns {string}
 */
export function formatReportTimestamp(d = new Date()) {
  const pad = n => String(n).padStart(2, "0");
  const yyyy = d.getFullYear();
  const mm   = pad(d.getMonth() + 1);
  const dd   = pad(d.getDate());
  const hh   = pad(d.getHours());
  const mi   = pad(d.getMinutes());
  const ss   = pad(d.getSeconds());
  return `${yyyy}${mm}${dd}-${hh}${mi}${ss}`;
}

/**
 * Triggers a browser file download for the JSON security report.
 *
 * @param {Object} reportObject - Output from buildSecurityReport().
 * @returns {boolean} True if download initiated.
 */
export function downloadJsonReport(reportObject) {
  if (!reportObject) return false;

  const jsonString = JSON.stringify(reportObject, null, 2);
  const blob = new Blob([jsonString], { type: "application/json;charset=utf-8" });
  const filename = `password-security-report-${formatReportTimestamp()}.json`;

  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.style.display = "none";
  document.body.appendChild(a);
  a.click();

  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 500);

  return true;
}

/**
 * Triggers browser-native print dialog (used for Save as PDF / Print).
 */
export function triggerPrintReport() {
  window.print();
}
