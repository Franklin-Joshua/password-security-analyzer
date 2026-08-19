/**
 * main.js — Password Security Analyzer
 * Phase 2: Wires the UI module on DOMContentLoaded.
 *
 * SECURITY NOTICE:
 *   - No passwords are handled here.
 *   - No sensitive data is logged.
 *   - No network requests are made.
 */

import { initUI } from "./ui.js";

const APP_VERSION = "0.2.0-phase2";
const APP_NAME    = "Password Security Analyzer";

document.addEventListener("DOMContentLoaded", () => {
  console.info(`[${APP_NAME}] v${APP_VERSION} — initialising.`);
  initUI();
});
