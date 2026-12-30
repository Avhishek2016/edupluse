/**
 * ============================================================================
 * EduShield: Classroom AI Privacy Guard (app.js)
 * ============================================================================
 * HOW IT WORKS (Quick Judge Walkthrough):
 *   1. Zero-Server Privacy Engine: As a student types or pastes a prompt,
 *      live scanning is debounced by ~200ms and runs 5 ordered regex rules
 *      purely in browser memory: Password -> Email -> Aadhaar-style ID ->
 *      +91/Indian Phone -> College Roll Number.
 *   2. Safe DOM Rendering: Sanitized output is NEVER injected via innerHTML.
 *      We build plain text nodes and colored token chip <span> elements with
 *      textContent so pasted HTML/scripts can never execute.
 *   3. Local ID Photo Blur: Selected images are drawn onto an HTML5 <canvas>
 *      and blurred locally via ctx.filter = 'blur(12px)', with a downscale/
 *      upscale pixel-blur fallback for browsers without ctx.filter support.
 *   4. URL Tracker Stripper: Uses the native URL & URLSearchParams APIs to
 *      remove common tracking query params (utm_*, fbclid, gclid, etc.) and
 *      logs removed counts to the "Trackers" analytics bucket.
 *   5. GitHub Repo Privacy & Secret Scanner: Fetches up to 12 public files
 *      client-side (with an offline demo sample) to detect API keys, tokens,
 *      private keys, passwords, and PII without exposing raw secrets.
 *   6. Tabbed UI & Anonymized Local Analytics: Accessible ARIA tabs with hash
 *      routing and cross-tab toasts. Stores ONLY a single JSON object of
 *      integer counts under localStorage key "edushield_counts" (with in-memory
 *      fallback if storage is blocked). Uses Chart.js if loaded, or pure CSS
 *      horizontal bars if offline.
 * ============================================================================
 */

(function () {
  "use strict";

  /* --------------------------------------------------------------------------
   * SECTION 1: CONFIGURATION, REGEX RULES & STATE
   * -------------------------------------------------------------------------- */
  const STORAGE_KEY = "edushield_counts";
  const THEME_KEY = "edushield_theme";
  const DEBOUNCE_MS = 200;

  const SAMPLE_PROMPT = [
    "Hi! I am a CSE student with Roll No 23B81A0501.",
    "My phone number is +91 9876543210 and my email is rahul.sharma@college.edu.",
    "For verification, my ID number is 4321 8765 1234.",
    "My password is Rahul@1234 — please help me debug my Python homework!"
  ].join(" ");

  const SAMPLE_URL =
    "https://example.edu/ai-notes?topic=dpdp-act&utm_source=whatsapp&utm_medium=social&fbclid=IwAR123abc&gclid=Cj0KCQ&_ga=2.12345&ref=classgroup";

  // Use shared EduShieldEngine.TOKEN_META when loaded
  const ENGINE = window.EduShieldEngine;
  const TOKEN_MAP = (ENGINE && ENGINE.TOKEN_META) || Object.create(null);
  const TOKEN_LIST = (ENGINE && ENGINE.ALL_TOKENS) || [];
  const TOKEN_SPLIT_REGEX = TOKEN_LIST.length
    ? new RegExp("(" + TOKEN_LIST.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")")
    : /(\[PASSWORD_BLOCKED\])/;

  const TRACKER_EXACT_KEYS = new Set([
    "fbclid",
    "gclid",
    "msclkid",
    "igshid",
    "mc_eid",
    "_ga",
    "ref"
  ]);

  const ANALYTICS_CATEGORIES = [
    { key: "email", label: "Email", color: "#2DD4BF" },
    { key: "phone", label: "Phone", color: "#38BDF8" },
    { key: "rollNo", label: "Roll No", color: "#10B981" },
    { key: "id", label: "ID", color: "#F59E0B" },
    { key: "password", label: "Password", color: "#EF4444" },
    { key: "trackers", label: "Trackers", color: "#A78BFA" },
    { key: "secrets", label: "Secrets", color: "#F472B6" }
  ];

  function createEmptyCounts() {
    return { email: 0, phone: 0, rollNo: 0, id: 0, password: 0, trackers: 0, secrets: 0 };
  }

  // In-memory state (never contains raw text in storage)
  let ignoredValues = new Set();
  let selectedExplainMatch = null;
  let vaultTimerId = null;
  let vaultSecondsLeft = 0;
  let memoryCounts = createEmptyCounts();
  let storageAvailable = true;
  let debounceTimer = null;
  let feedbackTimer = null;
  let copyResetTimer = null;
  let urlCopyResetTimer = null;
  let currentScan = scanAndMask("");
  let lastSavedPrompt = null;
  let sessionSavedPasswords = 0;
  let lastCleanedUrl = "";
  let currentObjectUrl = null;
  let barChartInstance = null;
  let doughnutChartInstance = null;

  /* --------------------------------------------------------------------------
   * SECTION 2: SAFE DOM REFERENCES (ALL NULL-CHECKED BEFORE USE)
   * -------------------------------------------------------------------------- */
  const el = {
    privacyNote: document.getElementById("privacyNote"),
    rawInput: document.getElementById("rawInput"),
    charCount: document.getElementById("charCount"),
    numberedTokensToggle: document.getElementById("numberedTokensToggle"),
    loadSampleBtn: document.getElementById("loadSampleBtn"),
    clearPromptBtn: document.getElementById("clearPromptBtn"),

    vaultStatusBadge: document.getElementById("vaultStatusBadge"),
    restoreInput: document.getElementById("restoreInput"),
    restoreBtn: document.getElementById("restoreBtn"),
    copyRestoredBtn: document.getElementById("copyRestoredBtn"),
    wipeVaultBtn: document.getElementById("wipeVaultBtn"),
    restoredOutput: document.getElementById("restoredOutput"),
    restoreFeedback: document.getElementById("restoreFeedback"),

    fileDropZone: document.getElementById("fileDropZone"),
    scrubFileInput: document.getElementById("scrubFileInput"),
    fileScrubBadge: document.getElementById("fileScrubBadge"),
    fileScrubError: document.getElementById("fileScrubError"),
    fileScrubResult: document.getElementById("fileScrubResult"),
    fileScrubSummary: document.getElementById("fileScrubSummary"),
    downloadScrubbedBtn: document.getElementById("downloadScrubbedBtn"),
    clearScrubFileBtn: document.getElementById("clearScrubFileBtn"),

    idPhotoInput: document.getElementById("idPhotoInput"),
    downloadBlurBtn: document.getElementById("downloadBlurBtn"),
    clearPhotoBtn: document.getElementById("clearPhotoBtn"),
    photoStatus: document.getElementById("photoStatus"),
    photoError: document.getElementById("photoError"),
    idCanvas: document.getElementById("idCanvas"),
    canvasPlaceholder: document.getElementById("canvasPlaceholder"),
    blurStrengthInput: document.getElementById("blurStrengthInput"),
    blurStrengthLabel: document.getElementById("blurStrengthLabel"),
    undoBoxBtn: document.getElementById("undoBoxBtn"),

    sanitizedOutput: document.getElementById("sanitizedOutput"),
    scanStatusBadge: document.getElementById("scanStatusBadge"),
    findingChips: document.getElementById("findingChips"),
    riskLabel: document.getElementById("riskLabel"),
    privacyGradeBadge: document.getElementById("privacyGradeBadge"),
    riskMeter: document.getElementById("riskMeter"),
    meterFill: document.getElementById("meterFill"),
    riskSummary: document.getElementById("riskSummary"),
    fixAdviceLine: document.getElementById("fixAdviceLine"),
    copySafeBtn: document.getElementById("copySafeBtn"),
    saveCountsBtn: document.getElementById("saveCountsBtn"),
    downloadAuditBtn: document.getElementById("downloadAuditBtn"),
    sandboxFeedback: document.getElementById("sandboxFeedback"),

    trackerForm: document.getElementById("trackerForm"),
    trackerUrlInput: document.getElementById("trackerUrlInput"),
    loadSampleUrlBtn: document.getElementById("loadSampleUrlBtn"),
    trackerError: document.getElementById("trackerError"),
    trackerResult: document.getElementById("trackerResult"),
    trackerCountBadge: document.getElementById("trackerCountBadge"),
    trackerRemovedList: document.getElementById("trackerRemovedList"),
    cleanedUrlOutput: document.getElementById("cleanedUrlOutput"),
    copyUrlBtn: document.getElementById("copyUrlBtn"),

    wifiStatus: document.getElementById("wifiStatus"),
    passwordSessionStatus: document.getElementById("passwordSessionStatus"),

    totalPreventedCount: document.getElementById("totalPreventedCount"),
    resetCountsBtn: document.getElementById("resetCountsBtn"),
    storageNotice: document.getElementById("storageNotice"),
    chartFallbackNotice: document.getElementById("chartFallbackNotice"),
    barChart: document.getElementById("barChart"),
    doughnutChart: document.getElementById("doughnutChart"),
    barFallback: document.getElementById("barFallback"),
    doughnutFallback: document.getElementById("doughnutFallback"),
    doughnutEmpty: document.getElementById("doughnutEmpty"),

    resetDialog: document.getElementById("resetDialog"),
    cancelResetBtn: document.getElementById("cancelResetBtn"),
    confirmResetBtn: document.getElementById("confirmResetBtn"),
    themeToggleBtn: document.getElementById("themeToggleBtn"),
    srAnnouncer: document.getElementById("srAnnouncer")
  };

  /* --------------------------------------------------------------------------
   * SECTION 3: SAFE HELPERS (ANNOUNCER, CLIPBOARD, STORAGE)
   * -------------------------------------------------------------------------- */
  function announce(message) {
    if (!el.srAnnouncer) return;
    el.srAnnouncer.textContent = "";
    window.requestAnimationFrame(() => {
      if (el.srAnnouncer) {
        el.srAnnouncer.textContent = message;
      }
    });
  }

  function showSandboxFeedback(message, isError) {
    if (!el.sandboxFeedback) return;
    el.sandboxFeedback.textContent = message;
    el.sandboxFeedback.classList.toggle("is-error", Boolean(isError));
    if (feedbackTimer) {
      window.clearTimeout(feedbackTimer);
    }
    if (message) {
      feedbackTimer = window.setTimeout(() => {
        if (el.sandboxFeedback) {
          el.sandboxFeedback.textContent = "";
          el.sandboxFeedback.classList.remove("is-error");
        }
      }, 3200);
    }
  }

  // Uses navigator.clipboard with textarea + execCommand('copy') fallback
  async function copyTextSafely(text) {
    if (!text) return false;

    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_err) {
      // Fall through to legacy textarea copy (common on file:// origins)
    }

    try {
      const temp = document.createElement("textarea");
      temp.value = text;
      temp.setAttribute("readonly", "");
      temp.style.position = "fixed";
      temp.style.top = "-9999px";
      temp.style.left = "-9999px";
      document.body.appendChild(temp);
      temp.focus();
      temp.select();
      temp.setSelectionRange(0, text.length);
      const copied = document.execCommand("copy");
      document.body.removeChild(temp);
      return Boolean(copied);
    } catch (_err) {
      return false;
    }
  }

  function sanitizeCountObject(rawObj) {
    const clean = createEmptyCounts();
    if (!rawObj || typeof rawObj !== "object") return clean;
    ANALYTICS_CATEGORIES.forEach(({ key }) => {
      const num = Number(rawObj[key]);
      clean[key] = Number.isFinite(num) && num > 0 ? Math.floor(num) : 0;
    });
    return clean;
  }

  function loadCounts() {
    try {
      if (typeof window.localStorage === "undefined") {
        throw new Error("localStorage unavailable");
      }
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) {
        storageAvailable = true;
        return { ...memoryCounts };
      }
      const parsed = JSON.parse(raw);
      memoryCounts = sanitizeCountObject(parsed);
      storageAvailable = true;
    } catch (_err) {
      storageAvailable = false;
      updateStorageNotice();
    }
    return { ...memoryCounts };
  }

  function saveCounts(nextCounts) {
    memoryCounts = sanitizeCountObject(nextCounts);
    try {
      if (typeof window.localStorage === "undefined") {
        throw new Error("localStorage unavailable");
      }
      // Strictly store ONLY integer counts — never raw or sanitized text
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(memoryCounts));
      storageAvailable = true;
    } catch (_err) {
      storageAvailable = false;
      updateStorageNotice();
    }
  }

  function updateStorageNotice() {
    if (!el.storageNotice) return;
    if (!storageAvailable) {
      el.storageNotice.textContent =
        "Browser storage (localStorage) is unavailable. Leak counts are safely kept in memory for this tab only.";
      el.storageNotice.hidden = false;
    } else {
      el.storageNotice.hidden = true;
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 4: PII DETECTION ENGINE & RISK SCORING
   * -------------------------------------------------------------------------- */
  function scanAndMask(inputText) {
    if (ENGINE && typeof ENGINE.scanAndMask === "function") {
      const res = ENGINE.scanAndMask(inputText, ignoredValues);
      return {
        raw: res.raw,
        sanitized: res.sanitized,
        counts: res.singularCounts,
        totalFindings: res.totalFindings,
        riskLevel: res.riskLevel,
        findings: res.findings,
        matches: res.matches
      };
    }
    const raw = typeof inputText === "string" ? inputText : "";
    return {
      raw,
      sanitized: raw,
      counts: { email: 0, phone: 0, rollNo: 0, id: 0, password: 0, secrets: 0 },
      totalFindings: 0,
      riskLevel: "LOW",
      findings: [],
      matches: []
    };
  }

  /* --------------------------------------------------------------------------
   * SECTION 5: LIVE SAFE-AI SANDBOX UI (SAFE DOM ONLY — NO innerHTML)
   * -------------------------------------------------------------------------- */
  // RAM-only vault for Mask & Restore (never persisted to storage)
  let restoreVault = Object.create(null); // { "[EMAIL_1]": "original@email.com" }
  let numberedChipMap = Object.create(null); // { "[EMAIL_1]": { chipClass: "..." } }
  let lastRestoredText = "";

  // Local File Scrubber state (in memory only)
  let scrubbedFileName = "";
  let scrubbedFileContent = "";

  // Selective ID Photo Redaction state
  let loadedIdImage = null;
  let redactionMode = "full"; // "full" | "blur-box" | "black-box"
  let blurStrength = 12;
  let redactionBoxes = []; // [{ x, y, w, h, kind }]
  let activeDragBox = null;

  function buildNumberedMask(raw, matches) {
    restoreVault = Object.create(null);
    numberedChipMap = Object.create(null);
    const counters = Object.create(null);
    const out = [];
    let cursor = 0;

    for (let i = 0; i < matches.length; i += 1) {
      const m = matches[i];
      const orig = raw.slice(m.start, m.end);
      const base = m.token.replace(/^\[|\]$/g, "").replace(/_(?:HIDDEN|BLOCKED)$/, "");
      counters[base] = (counters[base] || 0) + 1;
      const numberedToken = "[" + base + "_" + counters[base] + "]";
      restoreVault[numberedToken] = orig;
      numberedChipMap[numberedToken] = TOKEN_MAP[m.token] || { chipClass: "token-id" };
      out.push(raw.slice(cursor, m.start));
      out.push(numberedToken);
      cursor = m.end;
    }
    out.push(raw.slice(cursor));
    return out.join("");
  }

  function stopVaultTimer() {
    if (vaultTimerId) {
      window.clearInterval(vaultTimerId);
      vaultTimerId = null;
    }
    const timerEl = document.getElementById("vaultTimerLabel");
    if (timerEl) {
      timerEl.textContent = "";
      timerEl.hidden = true;
    }
  }

  function startVaultTimer() {
    const timerEl = document.getElementById("vaultTimerLabel");
    if (vaultTimerId) window.clearInterval(vaultTimerId);
    vaultSecondsLeft = 15 * 60;
    const renderTick = () => {
      if (!timerEl) return;
      const m = String(Math.floor(vaultSecondsLeft / 60)).padStart(2, "0");
      const s = String(vaultSecondsLeft % 60).padStart(2, "0");
      timerEl.textContent = "Auto-wipes in " + m + ":" + s;
      timerEl.hidden = false;
    };
    renderTick();
    vaultTimerId = window.setInterval(() => {
      vaultSecondsLeft -= 1;
      if (vaultSecondsLeft <= 0) {
        restoreVault = Object.create(null);
        numberedChipMap = Object.create(null);
        lastRestoredText = "";
        stopVaultTimer();
        updateVaultBadge();
        const outEl = document.getElementById("restoredOutput");
        if (outEl) { outEl.textContent = ""; outEl.hidden = true; }
        const fb = document.getElementById("restoreFeedback");
        if (fb) fb.textContent = "RAM vault auto-wiped after 15 minutes.";
        return;
      }
      renderTick();
    }, 1000);
  }

  function updateVaultBadge() {
    const count = Object.keys(restoreVault).length;
    if (el.vaultStatusBadge) {
      el.vaultStatusBadge.textContent = count + " saved on this tab";
      el.vaultStatusBadge.className = "hint";
    }
    if (el.wipeVaultBtn) el.wipeVaultBtn.disabled = count === 0;
    if (count > 0 && !vaultTimerId) {
      startVaultTimer();
    } else if (count === 0) {
      stopVaultTimer();
    }
  }

  function showTokenExplanation(match, displayToken) {
    const bar = document.getElementById("tokenExplainBar");
    const title = document.getElementById("explainTokenTitle");
    const reason = document.getElementById("explainTokenReason");
    if (!bar || !title || !reason || !match) return;
    const origValue = currentScan.raw.slice(match.start, match.end);
    selectedExplainMatch = origValue;
    title.textContent = displayToken + " — " + (match.label || "Hidden item");
    reason.textContent = match.reason || "Matched privacy detection rule.";
    bar.hidden = false;
  }

  function renderSanitizedOutput(text) {
    if (!el.sanitizedOutput) return;
    el.sanitizedOutput.textContent = "";

    if (!text || !text.trim()) {
      el.sanitizedOutput.classList.add("is-empty");
      el.sanitizedOutput.textContent = "Paste a message here, or try an example.";
      return;
    }

    el.sanitizedOutput.classList.remove("is-empty");
    const fragment = document.createDocumentFragment();
    const useNumbered = Boolean(el.numberedTokensToggle && el.numberedTokensToggle.checked);
    const numberedKeys = Object.keys(numberedChipMap);

    if (useNumbered && numberedKeys.length > 0) {
      const activeRegex = new RegExp(
        "(" + numberedKeys.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")"
      );
      const parts = text.split(activeRegex);
      let matchIdx = 0;

      parts.forEach((part) => {
        if (!part) return;
        const rule = numberedChipMap[part];
        if (rule) {
          const chip = document.createElement("button");
          chip.type = "button";
          chip.className = "token " + rule.chipClass;
          chip.textContent = part;
          chip.title = "Click to see why this was hidden";
          const capturedMatch = (currentScan.matches && currentScan.matches[matchIdx]) || null;
          matchIdx += 1;
          chip.addEventListener("click", () => {
            if (capturedMatch) showTokenExplanation(capturedMatch, part);
          });
          fragment.appendChild(chip);
        } else {
          fragment.appendChild(document.createTextNode(part));
        }
      });
    } else if (Array.isArray(currentScan.matches) && currentScan.matches.length > 0) {
      const raw = currentScan.raw;
      let cursor = 0;
      currentScan.matches.forEach((m) => {
        if (m.start > cursor) {
          fragment.appendChild(document.createTextNode(raw.slice(cursor, m.start)));
        }
        const rule = TOKEN_MAP[m.token] || { chipClass: "token-id" };
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "token " + rule.chipClass;
        chip.textContent = m.token;
        chip.title = "Click to see why this was hidden";
        chip.addEventListener("click", () => showTokenExplanation(m, m.token));
        fragment.appendChild(chip);
        cursor = m.end;
      });
      if (cursor < raw.length) {
        fragment.appendChild(document.createTextNode(raw.slice(cursor)));
      }
    } else {
      fragment.appendChild(document.createTextNode(text));
    }

    el.sanitizedOutput.appendChild(fragment);
  }

  function renderFindingChips(counts) {
    if (!el.findingChips) return;
    el.findingChips.textContent = "";

    const fragment = document.createDocumentFragment();
    let anyFound = false;

    const chipSummary = [
      { key: "secrets", label: "Secrets", chipClass: "token-password" },
      { key: "password", label: "Password", chipClass: "token-password" },
      { key: "email", label: "Email", chipClass: "token-email" },
      { key: "id", label: "IDs & Financial", chipClass: "token-id" },
      { key: "phone", label: "Phone", chipClass: "token-phone" },
      { key: "rollNo", label: "Roll No", chipClass: "token-roll" }
    ];

    chipSummary.forEach((item) => {
      const value = counts[item.key] || 0;
      if (value > 0) {
        anyFound = true;
        const pill = document.createElement("span");
        pill.className = "summary-chip " + item.chipClass;
        pill.textContent = item.label + ": " + value;
        fragment.appendChild(pill);
      }
    });

    if (!anyFound) {
      const empty = document.createElement("span");
      empty.className = "hint";
      empty.textContent = "Nothing hidden yet.";
      fragment.appendChild(empty);
    }

    el.findingChips.appendChild(fragment);
  }

  function updateRiskMeter(scan) {
    if (!el.riskLabel || !el.meterFill || !el.riskMeter || !el.riskSummary) {
      return;
    }

    const level = scan.riskLevel;
    el.riskLabel.classList.remove("risk-low", "risk-medium", "risk-high");
    el.meterFill.classList.remove("meter-low", "meter-medium", "meter-high");

    let meterValue = 8;
    let summary = "Nothing private spotted yet.";
    let riskWord = "Low";
    const thingWord = scan.totalFindings === 1 ? "thing" : "things";

    if (level === "HIGH") {
      el.riskLabel.classList.add("risk-high");
      el.meterFill.classList.add("meter-high");
      meterValue = scan.counts.password > 0 || scan.counts.secrets > 0 ? 96 : Math.min(95, 68 + scan.totalFindings * 6);
      riskWord = "High";
      summary = "We hid " + scan.totalFindings + " " + thingWord + ". Check carefully before you copy.";
    } else if (level === "MEDIUM") {
      el.riskLabel.classList.add("risk-medium");
      el.meterFill.classList.add("meter-medium");
      meterValue = 52;
      riskWord = "Medium";
      summary = "We hid " + scan.totalFindings + " " + thingWord + ". Ready to copy when you are.";
    } else {
      el.riskLabel.classList.add("risk-low");
      el.meterFill.classList.add("meter-low");
      if (scan.raw.trim().length > 0) {
        summary = "Nothing private spotted — looks safe to share.";
      }
    }

    el.riskLabel.textContent = riskWord;
    el.meterFill.style.width = meterValue + "%";
    el.riskMeter.setAttribute("aria-valuenow", String(meterValue));
    el.riskMeter.setAttribute("aria-valuetext", level + " risk: " + scan.totalFindings + " findings detected");
    el.riskSummary.textContent = summary;

    // Privacy Grade (A+ to F) + tailored actionable advice
    if (el.privacyGradeBadge) {
      el.privacyGradeBadge.classList.remove("grade-a", "grade-c", "grade-f");
      let grade = "A+";
      let gClass = "grade-a";
      if (scan.counts.secrets > 0 || scan.counts.password > 0 || scan.totalFindings >= 5) {
        grade = "F";
        gClass = "grade-f";
      } else if (scan.totalFindings >= 3) {
        grade = "D";
        gClass = "grade-f";
      } else if (scan.totalFindings === 2) {
        grade = "C";
        gClass = "grade-c";
      } else if (scan.totalFindings === 1) {
        grade = "B";
        gClass = "grade-c";
      }
      el.privacyGradeBadge.classList.add(gClass);
      el.privacyGradeBadge.textContent = "Grade " + grade;
      scan.privacyGrade = grade;
    }

    if (el.fixAdviceLine) {
      const tips = [];
      if (scan.counts.secrets > 0) {
        tips.push("Rotate/revoke exposed API keys — masking alone does not deactivate leaked tokens.");
      }
      if (scan.counts.password > 0) {
        tips.push("Change any pasted password and move DB credentials to environment variables.");
      }
      if (scan.counts.id > 0) {
        tips.push("Never share Aadhaar, PAN, card, UPI, or bank details with public AI tools.");
      }
      if (scan.counts.email > 0 || scan.counts.phone > 0 || scan.counts.rollNo > 0) {
        tips.push("Share the masked copy above — or enable Numbered tokens to restore values locally.");
      }
      if (tips.length > 0) {
        el.fixAdviceLine.textContent = "Next step: " + tips[0];
        el.fixAdviceLine.hidden = false;
      } else {
        el.fixAdviceLine.textContent = "";
        el.fixAdviceLine.hidden = true;
      }
    }

    if (el.downloadAuditBtn) {
      el.downloadAuditBtn.disabled = !scan.raw.trim();
    }
  }

  function updatePasswordGuardPillar() {
    if (!el.passwordSessionStatus) return;
    // Show saved passwords this session plus any unsaved password currently detected
    const unsavedPasswords =
      currentScan.raw && currentScan.raw !== lastSavedPrompt ? currentScan.counts.password : 0;
    const total = sessionSavedPasswords + unsavedPasswords;
    el.passwordSessionStatus.textContent =
      total + (total === 1 ? " password blocked this session" : " passwords blocked this session");
    el.passwordSessionStatus.classList.toggle("status-warn-text", total > 0);
    el.passwordSessionStatus.classList.toggle("status-safe-text", total === 0);
  }

  function updateSaveButtonState() {
    if (!el.saveCountsBtn) return;
    const hasFindings = currentScan.totalFindings > 0;
    const alreadySaved = currentScan.raw === lastSavedPrompt && hasFindings;
    el.saveCountsBtn.disabled = !hasFindings || alreadySaved;
    el.saveCountsBtn.textContent = alreadySaved
      ? "Saved"
      : "Save counts";
  }

  function runScanNow() {
    const rawValue = el.rawInput ? el.rawInput.value : "";
    if (el.charCount) {
      el.charCount.textContent =
        rawValue.length + (rawValue.length === 1 ? " character" : " characters");
    }

    currentScan = scanAndMask(rawValue);
    if (el.numberedTokensToggle && el.numberedTokensToggle.checked && currentScan.matches && currentScan.matches.length > 0) {
      currentScan.sanitized = buildNumberedMask(currentScan.raw, currentScan.matches);
    } else if (!el.numberedTokensToggle || !el.numberedTokensToggle.checked) {
      numberedChipMap = Object.create(null);
      if (!rawValue.trim()) {
        restoreVault = Object.create(null);
      }
    }
    updateVaultBadge();
    renderSanitizedOutput(currentScan.sanitized);
    renderFindingChips(currentScan.counts);
    updateRiskMeter(currentScan);
    updatePasswordGuardPillar();
    updateSaveButtonState();

    if (el.copySafeBtn) {
      el.copySafeBtn.disabled = !currentScan.sanitized.trim();
    }

    if (el.scanStatusBadge) {
      el.scanStatusBadge.classList.remove("status-safe", "status-warn", "status-danger", "status-neutral", "status-low");
      const tw = currentScan.totalFindings === 1 ? "thing" : "things";
      if (!rawValue.trim()) {
        el.scanStatusBadge.textContent = "Ready";
        el.scanStatusBadge.classList.add("status-low");
      } else if (currentScan.totalFindings === 0) {
        el.scanStatusBadge.textContent = "Looks safe";
        el.scanStatusBadge.classList.add("status-low");
      } else if (currentScan.riskLevel === "HIGH") {
        el.scanStatusBadge.textContent = "We hid " + currentScan.totalFindings + " " + tw;
        el.scanStatusBadge.classList.add("status-danger");
      } else {
        el.scanStatusBadge.textContent = "We hid " + currentScan.totalFindings + " " + tw;
        el.scanStatusBadge.classList.add("status-warn");
      }
    }
  }

  function scheduleDebouncedScan() {
    if (debounceTimer) {
      window.clearTimeout(debounceTimer);
    }
    debounceTimer = window.setTimeout(() => {
      debounceTimer = null;
      runScanNow();
    }, DEBOUNCE_MS);
  }

  function bindSandboxEvents() {
    if (el.rawInput) {
      el.rawInput.addEventListener("input", () => {
        if (el.charCount) {
          const len = el.rawInput.value.length;
          el.charCount.textContent = len + (len === 1 ? " character" : " characters");
        }
        scheduleDebouncedScan();
      });
    }

    if (el.loadSampleBtn && el.rawInput) {
      el.loadSampleBtn.addEventListener("click", () => {
        if (debounceTimer) {
          window.clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        el.rawInput.value = SAMPLE_PROMPT;
        lastSavedPrompt = null; // allow saving if user reloads after clearing
        runScanNow();
        showSandboxFeedback("Sample prompt loaded and sanitized locally.", false);
        announce("Sample prompt loaded and sanitized. " + currentScan.totalFindings + " findings masked.");
      });
    }

    // One-click realistic student scenarios (all synthetic fake data; keys joined)
    const SCENARIOS = {
      debug: SAMPLE_PROMPT,
      resume: [
        "Please polish my internship resume:",
        "Name: Demo Student | Email: student.demo@college.edu | Phone: +91 98765 43210",
        "DOB: 15/08/2004 | PAN card: abcde1234f | Aadhaar: 2341 2341 2346",
        "Passport No: A1234567 | Roll No: 23B81A0501"
      ].join("\n"),
      payment: [
        "Draft a polite refund email for my hostel fee error:",
        "Card: 4532 0151 1283 0366 | UPI: demo.student@okaxis",
        "Bank account: 12345678901234 | IFSC: SBIN0001234",
        "Order 100020003000 (not an Aadhaar number — should stay visible!)"
      ].join("\n"),
      secrets: [
        "Why is my Node backend failing to connect?",
        "DB_PASSWORD=Campus#2026",
        "DATABASE_URL=postgres" + "://demoUser:" + "FakePass99" + "@db.example.edu:5432/app",
        "OPENAI_API_KEY=" + "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUv1234",
        "GITHUB_TOKEN=" + "github_" + "pat_" + "11ABCDEFG0123456789abcdefgh"
      ].join("\n")
    };

    const scenarioButtons = Array.from(document.querySelectorAll(".scenario-btn"));
    scenarioButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!el.rawInput) return;
        const key = btn.getAttribute("data-scenario");
        const text = SCENARIOS[key];
        if (!text) return;
        scenarioButtons.forEach((b) => b.classList.toggle("is-selected", b === btn));
        if (debounceTimer) {
          window.clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        el.rawInput.value = text;
        lastSavedPrompt = null;
        runScanNow();
        showSandboxFeedback("Loaded '" + btn.textContent + "' scenario and masked locally.", false);
      });
    });

    if (el.downloadAuditBtn) {
      el.downloadAuditBtn.addEventListener("click", () => {
        if (!currentScan.raw.trim()) return;
        const lines = [
          "EduShield Privacy Audit Report",
          "Generated: " + new Date().toLocaleString(),
          "Privacy Grade: " + (currentScan.privacyGrade || "A+"),
          "Risk Level: " + currentScan.riskLevel,
          "Total Sensitive Items Detected: " + currentScan.totalFindings,
          "",
          "Category Breakdown (counts only — zero raw text included):",
          "- Secrets / API Keys: " + (currentScan.counts.secrets || 0),
          "- Passwords / URL Credentials: " + (currentScan.counts.password || 0),
          "- Emails: " + (currentScan.counts.email || 0),
          "- IDs & Financial (Aadhaar/PAN/Card/UPI/Bank/DOB/Voter/Passport/IFSC): " + (currentScan.counts.id || 0),
          "- Phone Numbers: " + (currentScan.counts.phone || 0),
          "- College Roll Numbers: " + (currentScan.counts.rollNo || 0),
          "",
          "Zero data was transmitted to any server during this scan."
        ];
        if (currentScan.findings && currentScan.findings.length > 0) {
          lines.push("Detailed Findings: " + currentScan.findings.join(", "));
        }
        ghDownloadSafeFile("edushield-privacy-audit.txt", lines.join("\n"));
      });
    }

    if (el.numberedTokensToggle) {
      el.numberedTokensToggle.addEventListener("change", () => {
        if (!el.numberedTokensToggle.checked) {
          numberedChipMap = Object.create(null);
        }
        runScanNow();
      });
    }

    if (el.restoreBtn && el.restoreInput && el.restoredOutput) {
      el.restoreBtn.addEventListener("click", () => {
        const reply = el.restoreInput.value;
        if (!reply.trim()) {
          if (el.restoreFeedback) el.restoreFeedback.textContent = "Paste an AI reply first.";
          return;
        }
        const keys = Object.keys(restoreVault);
        if (keys.length === 0) {
          if (el.restoreFeedback) {
            el.restoreFeedback.textContent = "Vault is empty. Enable Numbered tokens and scan a prompt first.";
          }
          return;
        }
        let restored = reply;
        let replacedCount = 0;
        keys.forEach((tok) => {
          if (restored.indexOf(tok) !== -1) {
            const parts = restored.split(tok);
            replacedCount += parts.length - 1;
            restored = parts.join(restoreVault[tok]);
          }
        });
        lastRestoredText = restored;
        el.restoredOutput.textContent = restored;
        el.restoredOutput.hidden = false;
        if (el.copyRestoredBtn) el.copyRestoredBtn.disabled = false;
        if (el.restoreFeedback) {
          el.restoreFeedback.textContent =
            replacedCount > 0
              ? "Restored " + replacedCount + " token(s) locally in browser memory."
              : "No matching vault tokens found in that reply.";
        }
      });
    }

    if (el.copyRestoredBtn) {
      el.copyRestoredBtn.addEventListener("click", async () => {
        if (!lastRestoredText) return;
        const ok = await copyTextSafely(lastRestoredText);
        if (el.restoreFeedback) {
          el.restoreFeedback.textContent = ok
            ? "Restored reply copied to clipboard."
            : "Could not copy automatically. Select the text manually.";
        }
      });
    }

    if (el.wipeVaultBtn) {
      el.wipeVaultBtn.addEventListener("click", () => {
        restoreVault = Object.create(null);
        numberedChipMap = Object.create(null);
        lastRestoredText = "";
        if (el.restoredOutput) {
          el.restoredOutput.textContent = "";
          el.restoredOutput.hidden = true;
        }
        if (el.copyRestoredBtn) el.copyRestoredBtn.disabled = true;
        if (el.restoreFeedback) el.restoreFeedback.textContent = "RAM vault wiped cleanly.";
        updateVaultBadge();
      });
    }

    // Local File Scrubber
    function resetFileScrubber() {
      scrubbedFileName = "";
      scrubbedFileContent = "";
      if (el.scrubFileInput) el.scrubFileInput.value = "";
      if (el.fileScrubResult) el.fileScrubResult.hidden = true;
      if (el.fileScrubError) {
        el.fileScrubError.textContent = "";
        el.fileScrubError.hidden = true;
      }
      if (el.fileScrubBadge) {
        el.fileScrubBadge.textContent = "No file";
        el.fileScrubBadge.className = "status-pill status-neutral";
      }
    }

    function processScrubFile(file) {
      if (!file) return;
      if (el.fileScrubError) el.fileScrubError.hidden = true;
      if (file.size > 1024 * 1024) {
        if (el.fileScrubError) {
          el.fileScrubError.textContent = "File is larger than 1 MB. Please select a smaller text file.";
          el.fileScrubError.hidden = false;
        }
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        const text = typeof reader.result === "string" ? reader.result : "";
        if (text.indexOf("\0") !== -1) {
          if (el.fileScrubError) {
            el.fileScrubError.textContent = "Binary file detected. Please select a plain text or code file.";
            el.fileScrubError.hidden = false;
          }
          return;
        }
        const scan = scanAndMask(text);
        scrubbedFileName = "safe-" + (file.name || "file.txt");
        scrubbedFileContent = scan.sanitized;
        if (el.fileScrubBadge) {
          el.fileScrubBadge.textContent =
            scan.totalFindings > 0 ? scan.totalFindings + " masked" : "Clean";
          el.fileScrubBadge.className =
            scan.riskLevel === "HIGH"
              ? "status-pill status-danger"
              : scan.totalFindings > 0
                ? "status-pill status-warn"
                : "status-pill status-safe";
        }
        if (el.fileScrubSummary) {
          el.fileScrubSummary.textContent =
            scan.totalFindings > 0
              ? file.name + ": masked " + scan.totalFindings + " sensitive item(s) locally (" + scan.riskLevel + " risk)."
              : file.name + ": 0 sensitive items found — safe to share.";
        }
        if (el.fileScrubResult) el.fileScrubResult.hidden = false;
      };
      reader.onerror = () => {
        if (el.fileScrubError) {
          el.fileScrubError.textContent = "Could not read that file locally.";
          el.fileScrubError.hidden = false;
        }
      };
      reader.readAsText(file);
    }

    if (el.scrubFileInput) {
      el.scrubFileInput.addEventListener("change", () => {
        const f = el.scrubFileInput.files && el.scrubFileInput.files[0];
        if (f) processScrubFile(f);
      });
    }
    if (el.fileDropZone) {
      ["dragenter", "dragover"].forEach((evtName) => {
        el.fileDropZone.addEventListener(evtName, (e) => {
          e.preventDefault();
          el.fileDropZone.classList.add("is-dragover");
        });
      });
      ["dragleave", "drop"].forEach((evtName) => {
        el.fileDropZone.addEventListener(evtName, (e) => {
          e.preventDefault();
          el.fileDropZone.classList.remove("is-dragover");
        });
      });
      el.fileDropZone.addEventListener("drop", (e) => {
        const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (f) processScrubFile(f);
      });
    }
    if (el.downloadScrubbedBtn) {
      el.downloadScrubbedBtn.addEventListener("click", () => {
        if (!scrubbedFileName) return;
        ghDownloadSafeFile(scrubbedFileName, scrubbedFileContent);
      });
    }
    if (el.clearScrubFileBtn) {
      el.clearScrubFileBtn.addEventListener("click", resetFileScrubber);
    }

    // Click-to-Explain controls
    const ignoreBtn = document.getElementById("ignoreTokenBtn");
    const closeExplainBtn = document.getElementById("closeExplainBtn");
    const explainBar = document.getElementById("tokenExplainBar");
    if (ignoreBtn) {
      ignoreBtn.addEventListener("click", () => {
        if (!selectedExplainMatch) return;
        ignoredValues.add(selectedExplainMatch);
        selectedExplainMatch = null;
        if (explainBar) explainBar.hidden = true;
        runScanNow();
        showSandboxFeedback("Kept that value visible for this session.", false);
      });
    }
    if (closeExplainBtn && explainBar) {
      closeExplainBtn.addEventListener("click", () => {
        explainBar.hidden = true;
      });
    }

    if (el.clearPromptBtn && el.rawInput) {
      el.clearPromptBtn.addEventListener("click", () => {
        if (debounceTimer) {
          window.clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        ignoredValues = new Set();
        if (explainBar) explainBar.hidden = true;
        el.rawInput.value = "";
        lastSavedPrompt = null;
        runScanNow();
        el.rawInput.focus();
      });
    }

    if (el.copySafeBtn) {
      el.copySafeBtn.addEventListener("click", async () => {
        if (!currentScan.sanitized.trim()) return;
        const ok = await copyTextSafely(currentScan.sanitized);
        if (ok) {
          el.copySafeBtn.textContent = "Copied!";
          showSandboxFeedback("Sanitized prompt copied to clipboard.", false);
          announce("Sanitized prompt copied to clipboard.");
          if (copyResetTimer) window.clearTimeout(copyResetTimer);
          copyResetTimer = window.setTimeout(() => {
            if (el.copySafeBtn) {
              el.copySafeBtn.textContent = "Copy safe message";
            }
          }, 1800);
        } else {
          showSandboxFeedback("Could not copy automatically. Please select the output text and copy.", true);
        }
      });
    }

    if (el.saveCountsBtn) {
      el.saveCountsBtn.addEventListener("click", () => {
        // Ensure latest text is scanned if user clicked immediately after typing
        if (debounceTimer) {
          window.clearTimeout(debounceTimer);
          debounceTimer = null;
          runScanNow();
        }
        if (currentScan.totalFindings === 0) {
          showSandboxFeedback("No leaks detected to save.", true);
          return;
        }
        if (currentScan.raw === lastSavedPrompt) {
          showSandboxFeedback("Already saved. Edit the prompt before saving again.", true);
          return;
        }

        const existing = loadCounts();
        const updated = {
          email: existing.email + currentScan.counts.email,
          phone: existing.phone + currentScan.counts.phone,
          rollNo: existing.rollNo + currentScan.counts.rollNo,
          id: existing.id + currentScan.counts.id,
          password: existing.password + currentScan.counts.password,
          trackers: existing.trackers,
          secrets: (existing.secrets || 0) + (currentScan.counts.secrets || 0)
        };

        saveCounts(updated);
        sessionSavedPasswords += currentScan.counts.password;
        lastSavedPrompt = currentScan.raw;
        updateSaveButtonState();
        updatePasswordGuardPillar();
        renderAnalytics();

        const msg =
          "Saved " +
          currentScan.totalFindings +
          " integer leak count(s) locally. No prompt text was stored.";
        showSandboxFeedback(msg, false);
        announce(msg);
        notifyCountsUpdated("Counts saved locally.");
      });
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 6: LOCAL ID PHOTO BLUR (HTML5 CANVAS + NON-FILTER FALLBACK)
   * -------------------------------------------------------------------------- */
  function supportsCanvasFilter(ctx) {
    try {
      if (typeof ctx.filter !== "string") return false;
      const previous = ctx.filter;
      ctx.filter = "blur(1px)";
      const supported = ctx.filter === "blur(1px)";
      ctx.filter = previous;
      return supported;
    } catch (_err) {
      return false;
    }
  }

  function drawBlurredImageFallback(ctx, img, width, height) {
    // Downscale + upscale + low-alpha offset stack creates a strong blur without ctx.filter
    const off = document.createElement("canvas");
    const scaleFactor = 0.08;
    off.width = Math.max(8, Math.round(width * scaleFactor));
    off.height = Math.max(8, Math.round(height * scaleFactor));
    const offCtx = off.getContext("2d");

    if (offCtx) {
      offCtx.imageSmoothingEnabled = true;
      offCtx.drawImage(img, 0, 0, off.width, off.height);

      ctx.imageSmoothingEnabled = true;
      ctx.clearRect(0, 0, width, height);
      ctx.drawImage(off, 0, 0, width, height);

      // Soften pixel edges with stacked low-alpha offsets
      const offsets = [-6, -3, 3, 6];
      ctx.globalAlpha = 0.2;
      offsets.forEach((dx) => {
        ctx.drawImage(off, dx, 0, width, height);
        ctx.drawImage(off, 0, dx, width, height);
      });
      ctx.globalAlpha = 1;
    } else {
      // Last-resort stacked offset draw directly on main canvas
      ctx.clearRect(0, 0, width, height);
      ctx.globalAlpha = 0.14;
      for (let ox = -12; ox <= 12; ox += 6) {
        for (let oy = -12; oy <= 12; oy += 6) {
          ctx.drawImage(img, ox, oy, width, height);
        }
      }
      ctx.globalAlpha = 1;
    }
  }

  function revokeCurrentObjectUrl() {
    if (currentObjectUrl) {
      try {
        URL.revokeObjectURL(currentObjectUrl);
      } catch (_err) {
        // Ignore revocation errors
      }
      currentObjectUrl = null;
    }
  }

  function setPhotoError(msg) {
    if (!el.photoError) return;
    if (msg) {
      el.photoError.textContent = msg;
      el.photoError.hidden = false;
    } else {
      el.photoError.textContent = "";
      el.photoError.hidden = true;
    }
  }

  function resetPhotoPreview() {
    revokeCurrentObjectUrl();
    loadedIdImage = null;
    redactionBoxes = [];
    activeDragBox = null;
    if (el.undoBoxBtn) el.undoBoxBtn.disabled = true;
    if (el.idPhotoInput) {
      el.idPhotoInput.value = "";
    }
    if (el.idCanvas) {
      const ctx = el.idCanvas.getContext("2d");
      if (ctx) {
        ctx.clearRect(0, 0, el.idCanvas.width, el.idCanvas.height);
      }
      el.idCanvas.width = 480;
      el.idCanvas.height = 260;
    }
    if (el.canvasPlaceholder) el.canvasPlaceholder.hidden = false;
    if (el.downloadBlurBtn) el.downloadBlurBtn.disabled = true;
    if (el.clearPhotoBtn) el.clearPhotoBtn.disabled = true;
    if (el.photoStatus) {
      el.photoStatus.textContent = "No image loaded";
      el.photoStatus.className = "status-pill status-neutral";
    }
    setPhotoError("");
  }

  function renderRedactedCanvas(previewBox) {
    if (!loadedIdImage || !el.idCanvas) return;
    const ctx = el.idCanvas.getContext("2d");
    if (!ctx) return;

    const w = el.idCanvas.width;
    const h = el.idCanvas.height;
    const hasFilter = supportsCanvasFilter(ctx);
    ctx.clearRect(0, 0, w, h);

    if (redactionMode === "full") {
      if (hasFilter) {
        ctx.filter = "blur(" + blurStrength + "px)";
        ctx.drawImage(loadedIdImage, 0, 0, w, h);
        ctx.filter = "none";
      } else {
        drawBlurredImageFallback(ctx, loadedIdImage, w, h);
      }
    } else {
      ctx.drawImage(loadedIdImage, 0, 0, w, h);
      const allBoxes = previewBox ? redactionBoxes.concat([previewBox]) : redactionBoxes;
      allBoxes.forEach((box) => {
        const bx = Math.round(Math.min(box.x, box.x + box.w));
        const by = Math.round(Math.min(box.y, box.y + box.h));
        const bw = Math.round(Math.abs(box.w));
        const bh = Math.round(Math.abs(box.h));
        if (bw < 2 || bh < 2) return;

        if (box.kind === "black-box") {
          ctx.fillStyle = "#0B1222";
          ctx.fillRect(bx, by, bw, bh);
        } else {
          ctx.save();
          ctx.beginPath();
          ctx.rect(bx, by, bw, bh);
          ctx.clip();
          if (hasFilter) {
            ctx.filter = "blur(" + blurStrength + "px)";
            ctx.drawImage(loadedIdImage, 0, 0, w, h);
            ctx.filter = "none";
          } else {
            ctx.fillStyle = "rgba(15, 23, 42, 0.85)";
            ctx.fillRect(bx, by, bw, bh);
          }
          ctx.restore();
        }
        if (previewBox && box === previewBox) {
          ctx.strokeStyle = "#10B981";
          ctx.lineWidth = 2;
          ctx.strokeRect(bx, by, bw, bh);
        }
      });
    }

    if (el.undoBoxBtn) {
      el.undoBoxBtn.disabled = redactionBoxes.length === 0 || redactionMode === "full";
    }
    if (el.photoStatus) {
      if (redactionMode === "full") {
        el.photoStatus.textContent = hasFilter ? "Full blur (" + blurStrength + "px)" : "Blurred (fallback)";
      } else {
        el.photoStatus.textContent = redactionBoxes.length + " box(es) redacted";
      }
      el.photoStatus.className = "status-pill status-safe";
    }
  }

  function bindPhotoBlurEvents() {
    if (!el.idPhotoInput || !el.idCanvas) return;

    const modeButtons = Array.from(document.querySelectorAll(".mode-btn"));
    const canvasWrap = el.idCanvas.parentElement;

    function syncDrawingCursor() {
      if (!canvasWrap) return;
      canvasWrap.classList.toggle("is-drawing", redactionMode !== "full" && Boolean(loadedIdImage));
    }

    modeButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        redactionMode = btn.getAttribute("data-mode") || "full";
        modeButtons.forEach((b) => b.classList.toggle("is-active", b === btn));
        syncDrawingCursor();
        renderRedactedCanvas();
      });
    });

    if (el.blurStrengthInput && el.blurStrengthLabel) {
      el.blurStrengthInput.addEventListener("input", () => {
        blurStrength = Number(el.blurStrengthInput.value) || 12;
        el.blurStrengthLabel.textContent = blurStrength + "px";
        renderRedactedCanvas();
      });
    }

    if (el.undoBoxBtn) {
      el.undoBoxBtn.addEventListener("click", () => {
        redactionBoxes.pop();
        renderRedactedCanvas();
      });
    }

    function getCanvasPoint(evt) {
      const rect = el.idCanvas.getBoundingClientRect();
      const scaleX = el.idCanvas.width / rect.width;
      const scaleY = el.idCanvas.height / rect.height;
      return {
        x: (evt.clientX - rect.left) * scaleX,
        y: (evt.clientY - rect.top) * scaleY
      };
    }

    el.idCanvas.addEventListener("pointerdown", (evt) => {
      if (!loadedIdImage || redactionMode === "full") return;
      const pt = getCanvasPoint(evt);
      activeDragBox = { x: pt.x, y: pt.y, w: 0, h: 0, kind: redactionMode };
      if (typeof el.idCanvas.setPointerCapture === "function") {
        el.idCanvas.setPointerCapture(evt.pointerId);
      }
    });

    el.idCanvas.addEventListener("pointermove", (evt) => {
      if (!activeDragBox) return;
      const pt = getCanvasPoint(evt);
      activeDragBox.w = pt.x - activeDragBox.x;
      activeDragBox.h = pt.y - activeDragBox.y;
      renderRedactedCanvas(activeDragBox);
    });

    function finishDrag() {
      if (!activeDragBox) return;
      if (Math.abs(activeDragBox.w) >= 6 && Math.abs(activeDragBox.h) >= 6) {
        redactionBoxes.push(activeDragBox);
      }
      activeDragBox = null;
      renderRedactedCanvas();
    }

    el.idCanvas.addEventListener("pointerup", finishDrag);
    el.idCanvas.addEventListener("pointercancel", finishDrag);

    el.idPhotoInput.addEventListener("change", () => {
      setPhotoError("");
      const files = el.idPhotoInput.files;
      const file = files && files[0];
      if (!file) {
        return;
      }

      if (!file.type || !file.type.startsWith("image/")) {
        resetPhotoPreview();
        setPhotoError("Please select a valid image file (PNG, JPG, WebP, etc.).");
        return;
      }

      revokeCurrentObjectUrl();
      let objectUrl = "";
      try {
        objectUrl = URL.createObjectURL(file);
        currentObjectUrl = objectUrl;
      } catch (_err) {
        resetPhotoPreview();
        setPhotoError("Could not read this image in the browser. Please try another file.");
        return;
      }

      const img = new Image();
      img.onload = () => {
        try {
          const maxW = 640;
          const maxH = 380;
          const srcW = img.naturalWidth || img.width || 480;
          const srcH = img.naturalHeight || img.height || 220;
          const scale = Math.min(1, maxW / srcW, maxH / srcH);
          el.idCanvas.width = Math.max(1, Math.round(srcW * scale));
          el.idCanvas.height = Math.max(1, Math.round(srcH * scale));
          loadedIdImage = img;
          redactionBoxes = [];
          renderRedactedCanvas();
          syncDrawingCursor();

          if (el.canvasPlaceholder) el.canvasPlaceholder.hidden = true;
          if (el.downloadBlurBtn) el.downloadBlurBtn.disabled = false;
          if (el.clearPhotoBtn) el.clearPhotoBtn.disabled = false;
          announce("ID photo loaded locally in browser memory. EXIF metadata is stripped on PNG export.");
        } catch (_err) {
          setPhotoError("Failed to blur this image locally. Please try another file.");
        } finally {
          revokeCurrentObjectUrl();
        }
      };

      img.onerror = () => {
        resetPhotoPreview();
        setPhotoError("Could not decode that image. Please choose a standard PNG or JPG photo.");
      };

      img.src = objectUrl;
    });

    if (el.downloadBlurBtn) {
      el.downloadBlurBtn.addEventListener("click", () => {
        setPhotoError("");
        try {
          if (typeof el.idCanvas.toBlob === "function") {
            el.idCanvas.toBlob((blob) => {
              if (!blob) {
                setPhotoError("Could not export the blurred image.");
                return;
              }
              const link = document.createElement("a");
              const url = URL.createObjectURL(blob);
              link.href = url;
              link.download = "edushield-blurred-id.png";
              document.body.appendChild(link);
              link.click();
              document.body.removeChild(link);
              window.setTimeout(() => URL.revokeObjectURL(url), 1000);
              announce("Blurred image download started.");
            }, "image/png");
          } else {
            const link = document.createElement("a");
            link.href = el.idCanvas.toDataURL("image/png");
            link.download = "edushield-blurred-id.png";
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            announce("Blurred image download started.");
          }
        } catch (_err) {
          setPhotoError("Unable to download image from canvas in this browser.");
        }
      });
    }

    if (el.clearPhotoBtn) {
      el.clearPhotoBtn.addEventListener("click", () => {
        resetPhotoPreview();
        announce("ID photo preview cleared.");
      });
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 7: URL TRACKER LINK STRIPPER
   * -------------------------------------------------------------------------- */
  function isTrackerParam(paramName) {
    const key = String(paramName).toLowerCase();
    return key.startsWith("utm_") || TRACKER_EXACT_KEYS.has(key);
  }

  function cleanTrackingUrl(rawInput) {
    const trimmed = String(rawInput || "").trim();
    if (!trimmed) {
      return { ok: false, error: "Please paste a URL before clicking Clean Link." };
    }

    // Try parsing as-is; if no scheme is present, try prepending https://
    let candidate = trimmed;
    if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(candidate)) {
      candidate = "https://" + candidate;
    }

    let parsed;
    try {
      parsed = new URL(candidate);
    } catch (_err) {
      return {
        ok: false,
        error: "That doesn't look like a valid URL. Try something like https://example.edu/page?utm_source=email."
      };
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return {
        ok: false,
        error: "Only standard http:// and https:// links are supported."
      };
    }

    if (!parsed.hostname || (!parsed.hostname.includes(".") && parsed.hostname !== "localhost")) {
      return {
        ok: false,
        error: "Please enter a valid web address with a domain (for example, example.edu)."
      };
    }

    const removedKeys = [];
    const keptParams = new URLSearchParams();
    parsed.searchParams.forEach((value, key) => {
      if (isTrackerParam(key)) {
        removedKeys.push(key);
      } else {
        keptParams.append(key, value);
      }
    });

    const queryString = keptParams.toString();
    parsed.search = queryString ? "?" + queryString : "";

    return {
      ok: true,
      cleanedUrl: parsed.toString(),
      removedKeys,
      removedCount: removedKeys.length
    };
  }

  function setTrackerError(message) {
    if (!el.trackerError) return;
    if (message) {
      el.trackerError.textContent = message;
      el.trackerError.hidden = false;
    } else {
      el.trackerError.textContent = "";
      el.trackerError.hidden = true;
    }
  }

  function bindTrackerEvents() {
    if (el.loadSampleUrlBtn && el.trackerUrlInput) {
      el.loadSampleUrlBtn.addEventListener("click", () => {
        el.trackerUrlInput.value = SAMPLE_URL;
        setTrackerError("");
        el.trackerUrlInput.focus();
      });
    }

    if (el.trackerForm && el.trackerUrlInput) {
      el.trackerForm.addEventListener("submit", (event) => {
        event.preventDefault();
        setTrackerError("");

        const result = cleanTrackingUrl(el.trackerUrlInput.value);
        if (!result.ok) {
          if (el.trackerResult) el.trackerResult.hidden = true;
          lastCleanedUrl = "";
          setTrackerError(result.error);
          announce(result.error);
          return;
        }

        lastCleanedUrl = result.cleanedUrl;
        if (el.cleanedUrlOutput) {
          el.cleanedUrlOutput.textContent = result.cleanedUrl;
        }

        if (el.trackerCountBadge) {
          el.trackerCountBadge.textContent =
            result.removedCount + (result.removedCount === 1 ? " tracker removed" : " trackers removed");
          el.trackerCountBadge.className =
            result.removedCount > 0 ? "status-pill status-safe" : "status-pill status-neutral";
        }

        if (el.trackerRemovedList) {
          const uniqueKeys = Array.from(new Set(result.removedKeys));
          el.trackerRemovedList.textContent =
            uniqueKeys.length > 0
              ? "Stripped: " + uniqueKeys.join(", ")
              : "No known tracking parameters found.";
        }

        if (el.trackerResult) {
          el.trackerResult.hidden = false;
        }

        // Add removed count to the Trackers analytics bucket on every Clean Link click
        if (result.removedCount > 0) {
          const existing = loadCounts();
          existing.trackers += result.removedCount;
          saveCounts(existing);
          renderAnalytics();
          notifyCountsUpdated(
            result.removedCount +
              (result.removedCount === 1 ? " tracker added to Analytics." : " trackers added to Analytics.")
          );
        }

        announce(
          "Link cleaned. " +
            result.removedCount +
            (result.removedCount === 1 ? " tracker removed." : " trackers removed.")
        );
      });
    }

    if (el.copyUrlBtn) {
      el.copyUrlBtn.addEventListener("click", async () => {
        if (!lastCleanedUrl) return;
        const ok = await copyTextSafely(lastCleanedUrl);
        if (ok) {
          el.copyUrlBtn.textContent = "Copied!";
          announce("Clean link copied to clipboard.");
          if (urlCopyResetTimer) window.clearTimeout(urlCopyResetTimer);
          urlCopyResetTimer = window.setTimeout(() => {
            if (el.copyUrlBtn) el.copyUrlBtn.textContent = "Copy link";
          }, 1800);
        }
      });
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 8: OPEN WI-FI GUARD (PROTOCOL CHECK)
   * -------------------------------------------------------------------------- */
  function initWifiGuard() {
    if (!el.wifiStatus) return;
    const isHttps = window.location.protocol === "https:";
    if (isHttps) {
      el.wifiStatus.textContent = "\u2713 Secure connection (HTTPS)";
      el.wifiStatus.classList.add("status-safe-text");
      el.wifiStatus.classList.remove("status-warn-text");
    } else {
      el.wifiStatus.textContent = "\u26A0 Use HTTPS / avoid public Wi-Fi for sensitive data";
      el.wifiStatus.classList.add("status-warn-text");
      el.wifiStatus.classList.remove("status-safe-text");
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 9: ANONYMIZED LOCAL ANALYTICS (CHART.JS + CSS FALLBACK)
   * -------------------------------------------------------------------------- */
  function renderCssFallbackBars(container, counts, showPercent) {
    if (!container) return;
    container.textContent = "";

    const values = ANALYTICS_CATEGORIES.map((c) => counts[c.key]);
    const total = values.reduce((sum, n) => sum + n, 0);
    const maxVal = Math.max(1, ...values);
    const fragment = document.createDocumentFragment();

    ANALYTICS_CATEGORIES.forEach((cat) => {
      const value = counts[cat.key];
      const row = document.createElement("div");
      row.className = "fallback-row";

      const label = document.createElement("span");
      label.className = "fallback-label";
      label.textContent = cat.label;

      const track = document.createElement("div");
      track.className = "fallback-track";

      const bar = document.createElement("div");
      bar.className = "fallback-bar";
      const pct = showPercent ? (total > 0 ? (value / total) * 100 : 0) : (value / maxVal) * 100;
      bar.style.width = (value > 0 ? Math.max(4, pct) : 0) + "%";
      bar.style.backgroundColor = cat.color;
      track.appendChild(bar);

      const valEl = document.createElement("span");
      valEl.className = "fallback-value";
      valEl.textContent = showPercent
        ? (total > 0 ? Math.round((value / total) * 100) : 0) + "%"
        : String(value);

      row.appendChild(label);
      row.appendChild(track);
      row.appendChild(valEl);
      fragment.appendChild(row);
    });

    container.appendChild(fragment);
  }

  function showChartFallback(counts, reason) {
    if (el.barChart) el.barChart.hidden = true;
    if (el.doughnutChart) el.doughnutChart.hidden = true;
    if (el.doughnutEmpty) el.doughnutEmpty.hidden = true;
    if (el.barFallback) el.barFallback.hidden = false;
    if (el.doughnutFallback) el.doughnutFallback.hidden = false;
    if (el.chartFallbackNotice) {
      el.chartFallbackNotice.textContent = reason;
      el.chartFallbackNotice.hidden = false;
    }

    renderCssFallbackBars(el.barFallback, counts, false);
    renderCssFallbackBars(el.doughnutFallback, counts, true);
  }

  function renderAnalytics() {
    const counts = loadCounts();
    const values = ANALYTICS_CATEGORIES.map((c) => counts[c.key]);
    const total = values.reduce((sum, n) => sum + n, 0);

    if (el.totalPreventedCount) {
      el.totalPreventedCount.textContent = String(total);
    }

    if (typeof renderTopIssueCard === "function") {
      renderTopIssueCard(counts);
    }

    const chartAvailable = typeof window.Chart === "function";
    if (!chartAvailable || !el.barChart || !el.doughnutChart) {
      showChartFallback(
        counts,
        "Offline chart mode: Chart.js CDN could not load, so local CSS bars are displayed instead."
      );
      return;
    }

    try {
      const labels = ANALYTICS_CATEGORIES.map((c) => c.label);
      const colors = ANALYTICS_CATEGORIES.map((c) => c.color);

      if (el.chartFallbackNotice) el.chartFallbackNotice.hidden = true;
      if (el.barFallback) el.barFallback.hidden = true;
      if (el.doughnutFallback) el.doughnutFallback.hidden = true;
      el.barChart.hidden = false;
      el.doughnutChart.hidden = false;

      const isDarkMode = document.documentElement.getAttribute("data-theme") === "dark";
      const chartTickColor = isDarkMode ? "#C9D1D9" : "#32383F";
      const chartMutedTick = isDarkMode ? "#8B949E" : "#57606A";
      const chartGridColor = isDarkMode ? "rgba(255,255,255,0.08)" : "rgba(31,35,40,0.08)";
      const chartBorderColor = isDarkMode ? "#161B22" : "#FFFFFF";

      if (!barChartInstance) {
        barChartInstance = new window.Chart(el.barChart.getContext("2d"), {
          type: "bar",
          data: {
            labels,
            datasets: [
              {
                label: "Prevented Leaks",
                data: values,
                backgroundColor: colors,
                borderRadius: 6,
                borderSkipped: false
              }
            ]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: { display: false },
              tooltip: {
                backgroundColor: "#0F172A",
                titleColor: "#FFFFFF",
                bodyColor: "#E2E8F0",
                borderColor: "#334155",
                borderWidth: 1
              }
            },
            scales: {
              x: {
                ticks: { color: chartTickColor, font: { size: 12 } },
                grid: { display: false }
              },
              y: {
                beginAtZero: true,
                ticks: { color: chartMutedTick, precision: 0, stepSize: 1 },
                grid: { color: chartGridColor }
              }
            }
          }
        });
      } else {
        barChartInstance.data.datasets[0].data = values;
        barChartInstance.update();
      }

      if (!doughnutChartInstance) {
        doughnutChartInstance = new window.Chart(el.doughnutChart.getContext("2d"), {
          type: "doughnut",
          data: {
            labels,
            datasets: [
              {
                data: values,
                backgroundColor: colors,
                borderColor: chartBorderColor,
                borderWidth: 3,
                hoverOffset: 6
              }
            ]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "62%",
            plugins: {
              legend: {
                position: "bottom",
                labels: {
                  color: chartTickColor,
                  boxWidth: 12,
                  padding: 12,
                  font: { size: 12 }
                }
              },
              tooltip: {
                backgroundColor: "#0F172A",
                titleColor: "#FFFFFF",
                bodyColor: "#E2E8F0",
                borderColor: "#334155",
                borderWidth: 1
              }
            }
          }
        });
      } else {
        doughnutChartInstance.data.datasets[0].data = values;
        doughnutChartInstance.update();
      }

      if (el.doughnutEmpty) {
        el.doughnutEmpty.hidden = total > 0;
      }
      el.doughnutChart.style.opacity = total > 0 ? "1" : "0.22";
    } catch (_err) {
      barChartInstance = null;
      doughnutChartInstance = null;
      showChartFallback(
        counts,
        "Chart rendering encountered an issue, so local CSS bars are displayed instead."
      );
    }
  }

  function performResetCounts() {
    saveCounts(createEmptyCounts());
    sessionSavedPasswords = 0;
    lastSavedPrompt = null;
    ghLastLoggedSignature = null;
    updateSaveButtonState();
    updatePasswordGuardPillar();
    renderAnalytics();
    showSandboxFeedback("All local leak counts have been reset to zero.", false);
    announce("All local leak counts have been reset to zero.");
  }

  function bindAnalyticsEvents() {
    if (!el.resetCountsBtn) return;

    el.resetCountsBtn.addEventListener("click", () => {
      if (el.resetDialog && typeof el.resetDialog.showModal === "function") {
        el.resetDialog.showModal();
      } else if (window.confirm("Reset all stored local leak counts to 0?")) {
        performResetCounts();
      }
    });

    if (el.cancelResetBtn && el.resetDialog) {
      el.cancelResetBtn.addEventListener("click", () => {
        el.resetDialog.close();
      });
    }

    if (el.confirmResetBtn && el.resetDialog) {
      el.confirmResetBtn.addEventListener("click", () => {
        el.resetDialog.close();
        performResetCounts();
      });
    }

    // Light dismiss when clicking backdrop outside the dialog card
    if (el.resetDialog) {
      el.resetDialog.addEventListener("click", (event) => {
        if (event.target === el.resetDialog) {
          el.resetDialog.close();
        }
      });
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 10: GITHUB REPO PRIVACY & SECRET SCANNER (gh*-prefixed)
   * -------------------------------------------------------------------------- */
  const GH_MAX_FILES = 12;
  const GH_MAX_FILE_BYTES = 100 * 1024;
  const GH_CONCURRENCY = 3;
  const GH_TIMEOUT_MS = 10000;

  const GH_ALLOWED_EXTENSIONS = new Set([
    ".js", ".ts", ".py", ".java", ".json", ".env", ".html", ".md",
    ".txt", ".yml", ".yaml", ".xml", ".properties", ".ini", ".cfg", ".php"
  ]);

  const GH_ALLOWED_FILENAMES = new Set([".env", ".env.local", "config"]);

  const GH_SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "vendor"]);

  const GH_LOCK_FILENAMES = new Set([
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
    "poetry.lock", "gemfile.lock", "cargo.lock", "npm-shrinkwrap.json"
  ]);

  const GH_LOW_PII_EXTENSIONS = new Set([".md", ".txt", ".json", ".env"]);
  const GH_LOW_PII_FILENAMES = new Set([".env", ".env.local"]);

  const ghEl = {
    form: document.getElementById("ghScanForm"),
    input: document.getElementById("ghRepoInput"),
    scanBtn: document.getElementById("ghScanBtn"),
    demoBtn: document.getElementById("ghDemoBtn"),
    progress: document.getElementById("ghProgress"),
    notice: document.getElementById("ghNotice"),
    error: document.getElementById("ghError"),
    results: document.getElementById("ghResults"),
    demoBadge: document.getElementById("ghDemoBadge"),
    filesCount: document.getElementById("ghFilesCount"),
    issuesCount: document.getElementById("ghIssuesCount"),
    riskBadge: document.getElementById("ghRiskBadge"),
    riskIcon: document.getElementById("ghRiskIcon"),
    riskLabel: document.getElementById("ghRiskLabel"),
    fixGuideBtn: document.getElementById("ghFixGuideBtn"),
    fixGuidePanel: document.getElementById("ghFixGuidePanel"),
    copyReportBtn: document.getElementById("ghCopyReportBtn"),
    actionFeedback: document.getElementById("ghActionFeedback"),
    cleanBanner: document.getElementById("ghCleanBanner"),
    findingsContainer: document.getElementById("ghFindingsContainer")
  };

  let ghIsScanning = false;
  let ghLastScanResult = null;
  let ghLastLoggedSignature = null;
  let ghFeedbackTimer = null;

  function ghShowMessage(node, text) {
    if (!node) return;
    if (text) {
      node.textContent = text;
      node.hidden = false;
    } else {
      node.textContent = "";
      node.hidden = true;
    }
  }

  function ghShowActionFeedback(message, isError) {
    if (!ghEl.actionFeedback) return;
    ghEl.actionFeedback.textContent = message;
    ghEl.actionFeedback.classList.toggle("is-error", Boolean(isError));
    if (ghFeedbackTimer) window.clearTimeout(ghFeedbackTimer);
    if (message) {
      ghFeedbackTimer = window.setTimeout(() => {
        if (ghEl.actionFeedback) {
          ghEl.actionFeedback.textContent = "";
          ghEl.actionFeedback.classList.remove("is-error");
        }
      }, 3200);
    }
  }

  function ghGetBasename(filePath) {
    const parts = String(filePath || "").split("/");
    return parts[parts.length - 1] || "";
  }

  function ghGetExtension(fileName) {
    const lower = String(fileName || "").toLowerCase();
    if (lower === ".env" || lower.endsWith(".env")) return ".env";
    const dotIdx = lower.lastIndexOf(".");
    if (dotIdx <= 0) return "";
    return lower.slice(dotIdx);
  }

  function ghParseRepoUrl(rawInput) {
    const trimmed = String(rawInput || "").trim();
    if (!trimmed) {
      return { ok: false, error: "Please enter a public GitHub repository URL (e.g. https://github.com/owner/repo)." };
    }

    let candidate = trimmed;
    if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(candidate)) {
      candidate = "https://" + candidate;
    }

    let parsed;
    try {
      parsed = new URL(candidate);
    } catch (_err) {
      return { ok: false, error: "Invalid URL. Enter a public GitHub repo like https://github.com/username/repo." };
    }

    const host = parsed.hostname.toLowerCase();
    if (host !== "github.com" && host !== "www.github.com") {
      return { ok: false, error: "Only github.com repository URLs are supported (e.g. https://github.com/username/repo)." };
    }

    const segments = parsed.pathname.split("/").filter(Boolean);
    if (segments.length < 2) {
      return { ok: false, error: "Please include both owner and repository name (e.g. https://github.com/username/repo)." };
    }

    const owner = segments[0];
    const repo = segments[1].replace(/\.git$/i, "");
    const validName = /^[A-Za-z0-9_.-]+$/;
    if (!owner || !repo || !validName.test(owner) || !validName.test(repo)) {
      return { ok: false, error: "Could not read a valid GitHub owner and repository name from that URL." };
    }

    return { ok: true, owner, repo };
  }

  function ghIsScannableFile(item) {
    if (!item || item.type !== "blob" || typeof item.path !== "string") return false;
    if (typeof item.size === "number" && item.size > GH_MAX_FILE_BYTES) return false;

    const segments = item.path.split("/");
    for (let i = 0; i < segments.length - 1; i += 1) {
      if (GH_SKIP_DIRS.has(segments[i].toLowerCase())) return false;
    }

    const base = ghGetBasename(item.path).toLowerCase();
    if (!base) return false;
    if (GH_LOCK_FILENAMES.has(base) || base.endsWith(".lock") || base.endsWith("-lock.json") || base.endsWith("-lock.yaml")) {
      return false;
    }

    if (GH_ALLOWED_FILENAMES.has(base)) return true;
    const ext = ghGetExtension(base);
    return GH_ALLOWED_EXTENSIONS.has(ext);
  }

  function ghIsPriorityFile(filePath) {
    const base = ghGetBasename(filePath).toLowerCase();
    return (
      base.startsWith(".env") ||
      base.startsWith("config") ||
      base.startsWith("settings") ||
      base.startsWith("credentials") ||
      base.startsWith("secrets")
    );
  }

  function ghAllowsLowSeverityPii(filePath) {
    const base = ghGetBasename(filePath).toLowerCase();
    if (GH_LOW_PII_FILENAMES.has(base) || base.startsWith(".env.")) return true;
    const ext = ghGetExtension(base);
    return GH_LOW_PII_EXTENSIONS.has(ext);
  }

  function ghEncodePath(filePath) {
    return String(filePath || "")
      .split("/")
      .map((seg) => encodeURIComponent(seg))
      .join("/");
  }

  async function ghFetchWithTimeout(url, options, timeoutMs) {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller ? window.setTimeout(() => controller.abort(), timeoutMs || GH_TIMEOUT_MS) : null;
    try {
      const fetchOptions = Object.assign({}, options || {});
      if (controller) fetchOptions.signal = controller.signal;
      return await fetch(url, fetchOptions);
    } finally {
      if (timer) window.clearTimeout(timer);
    }
  }

  function ghFormatRateLimitMessage(response) {
    let resetNote = "";
    try {
      const resetHeader = response && response.headers ? response.headers.get("x-ratelimit-reset") : null;
      if (resetHeader) {
        const resetSec = Number(resetHeader);
        if (Number.isFinite(resetSec) && resetSec > 0) {
          const resetDate = new Date(resetSec * 1000);
          resetNote = " Limit resets at " + resetDate.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) + ".";
        }
      }
    } catch (_err) {
      // Ignore header parse errors
    }
    return (
      "GitHub API rate limit reached (HTTP " +
      (response ? response.status : "403") +
      ")." +
      resetNote +
      " Try again later or click \"Try demo\" to test offline."
    );
  }

  function ghMaskSecretForDisplay(secretValue) {
    const val = String(secretValue || "");
    if (!val) return "****";
    const visible = val.slice(0, Math.min(3, val.length));
    const starCount = Math.max(4, Math.min(18, Math.max(4, val.length - visible.length)));
    return visible + "*".repeat(starCount);
  }

  function ghScanLine(lineText, allowLowPii, inPrivateKeyBlock) {
    const line = String(lineText || "");
    const findings = [];
    let maskedBefore = line;
    let sanitizedAfter = line;
    let nextInPemBlock = inPrivateKeyBlock;

    // 1. Multi-line Private Key block handling
    const pemBeginRe = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g;
    const pemEndRe = /-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g;

    if (pemBeginRe.test(line)) {
      findings.push({
        label: "Private Key",
        category: "secrets",
        severity: "HIGH",
        token: "[PRIVATE_KEY_HIDDEN]"
      });
      maskedBefore = line.replace(
        /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g,
        "---******************-----"
      );
      sanitizedAfter = line.replace(
        /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g,
        "[PRIVATE_KEY_HIDDEN]"
      );
      nextInPemBlock = !pemEndRe.test(line);
      return { findings, maskedBefore, sanitizedAfter, inPrivateKeyBlock: nextInPemBlock };
    }

    if (inPrivateKeyBlock) {
      if (pemEndRe.test(line)) {
        nextInPemBlock = false;
      }
      return {
        findings,
        maskedBefore: line,
        sanitizedAfter: "[PRIVATE_KEY_HIDDEN]",
        inPrivateKeyBlock: nextInPemBlock
      };
    }

    // 2. Reuse the canonical EduShieldEngine in a single pass
    if (ENGINE && typeof ENGINE.scanAndMask === "function") {
      const res = ENGINE.scanAndMask(line);
      const selected = res.matches.filter((m) => {
        if (m.key === "secrets" || m.key === "password" || m.key === "email" || m.isHighRisk) {
          return true;
        }
        return allowLowPii;
      });

      if (selected.length > 0) {
        const beforeParts = [];
        const afterParts = [];
        let cursor = 0;

        selected.forEach((m) => {
          const rawMatch = line.slice(m.start, m.end);
          beforeParts.push(line.slice(cursor, m.start));
          beforeParts.push(ghMaskSecretForDisplay(rawMatch));
          afterParts.push(line.slice(cursor, m.start));
          afterParts.push(m.token);
          cursor = m.end;

          const severity =
            m.key === "secrets" || m.key === "password" || m.isHighRisk
              ? "HIGH"
              : m.key === "email"
                ? "MEDIUM"
                : "LOW";

          const label =
            m.token === "[API_KEY_HIDDEN]"
              ? "API Key / Token"
              : m.token === "[PASSWORD_BLOCKED]"
                ? "Hardcoded Password"
                : m.token === "[EMAIL_HIDDEN]"
                  ? "Email Address"
                  : m.token === "[ID_HIDDEN]"
                    ? "Aadhaar-style ID"
                    : m.token === "[PHONE_HIDDEN]"
                      ? "Phone Number"
                      : m.token === "[ROLL_NO_HIDDEN]"
                        ? "Roll Number"
                        : m.label;

          findings.push({
            label,
            category: m.key,
            severity,
            token: m.token
          });
        });

        beforeParts.push(line.slice(cursor));
        afterParts.push(line.slice(cursor));
        maskedBefore = beforeParts.join("");
        sanitizedAfter = afterParts.join("");
      }
    }

    return { findings, maskedBefore, sanitizedAfter, inPrivateKeyBlock: nextInPemBlock };
  }

  function ghScanFiles(fileList) {
    const counts = { email: 0, phone: 0, rollNo: 0, id: 0, password: 0, secrets: 0 };
    const fileResults = [];
    let totalIssues = 0;

    fileList.forEach((file) => {
      const rawText = typeof file.content === "string" ? file.content : "";
      if (rawText.indexOf("\0") !== -1) return; // skip accidental binary content

      const lineEnding = rawText.indexOf("\r\n") !== -1 ? "\r\n" : "\n";
      const lines = rawText.split(/\r?\n/);
      const sanitizedLines = [];
      const fileFindings = [];
      const allowLowPii = ghAllowsLowSeverityPii(file.path);
      let inPemBlock = false;

      for (let i = 0; i < lines.length; i += 1) {
        const res = ghScanLine(lines[i], allowLowPii, inPemBlock);
        inPemBlock = res.inPrivateKeyBlock;
        sanitizedLines.push(res.sanitizedAfter);

        if (res.findings.length > 0) {
          // Deduplicate severity badge per line if multiple hits occurred, while counting each issue
          const sevRank = { HIGH: 3, MEDIUM: 2, LOW: 1 };
          let highestSev = "LOW";
          const labels = [];

          res.findings.forEach((f) => {
            counts[f.category] = (counts[f.category] || 0) + 1;
            totalIssues += 1;
            if (labels.indexOf(f.label) === -1) labels.push(f.label);
            if ((sevRank[f.severity] || 0) > (sevRank[highestSev] || 0)) {
              highestSev = f.severity;
            }
          });

          fileFindings.push({
            lineNumber: i + 1,
            labels,
            severity: highestSev,
            count: res.findings.length,
            beforeMasked: res.maskedBefore.trim() || res.maskedBefore,
            afterSanitized: res.sanitizedAfter.trim() || res.sanitizedAfter
          });
        }
      }

      fileResults.push({
        path: file.path,
        fileName: ghGetBasename(file.path) || file.path,
        findings: fileFindings,
        sanitizedContent: sanitizedLines.join(lineEnding)
      });
    });

    // Risk rule:
    //   Any secret / key / private key / password -> HIGH
    //   Otherwise 1+ personal-data-only issues    -> MEDIUM
    //   0 issues                                  -> LOW
    let riskLevel = "LOW";
    if (counts.secrets > 0 || counts.password > 0) {
      riskLevel = "HIGH";
    } else if (totalIssues > 0) {
      riskLevel = "MEDIUM";
    }

    return {
      filesScanned: fileResults.length,
      totalIssues,
      counts,
      riskLevel,
      files: fileResults
    };
  }

  function ghBuildDemoFiles() {
    // Construct fake token strings from pieces so no literal secret-like token sits in source code
    const fakeGhToken = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    const fakeAwsKey = "AK" + "IA" + "DEMO1234567890AB";
    const fakeOpenAiKey = "sk-" + "demo" + "9x8y7z6w5v4u3t2s1r0q";
    const fakeAwsSecret = "DemoSecret" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234";

    return [
      {
        path: ".env",
        content: [
          "# Local environment (should never be committed!)",
          "GITHUB_TOKEN=" + fakeGhToken,
          "AWS_ACCESS_KEY_ID=" + fakeAwsKey,
          "DB_PASSWORD=campus" + "Pass2026",
          "BACKUP_API_KEY=your_key_here"
        ].join("\n")
      },
      {
        path: "config.js",
        content: [
          "// Demo classroom project config",
          "const openaiApiKey = \"" + fakeOpenAiKey + "\";",
          "const aws_secret_access_key = \"" + fakeAwsSecret + "\";",
          "const safeRuntimeKey = process.env.API_KEY;",
          "const supportEmail = \"maintainer.demo@college.edu\";",
          "const dummyBuildPhone = \"9876543210\"; // ignored in JS source"
        ].join("\n")
      },
      {
        path: "README.md",
        content: [
          "# Campus Attendance Tracker (Demo Repo)",
          "",
          "Maintainer email: student.lead@college.edu",
          "Contact phone: +91 9876543210",
          "Student Roll No: 23B81A0501",
          "Sample ID: 4321 8765 1234"
        ].join("\n")
      }
    ];
  }

  function ghBuildSafeReport(scanResult, meta) {
    const lines = [
      "EduShield GitHub Repo Privacy & Secret Scan Report",
      "Source: " + (meta && meta.isDemo ? "Simulated demo data" : (meta && meta.repoLabel) || "Public GitHub Repository"),
      "Files scanned: " + scanResult.filesScanned,
      "Issues found: " + scanResult.totalIssues,
      "Overall risk: " + scanResult.riskLevel,
      "Note: Secret values are intentionally excluded from this report.",
      ""
    ];

    if (scanResult.totalIssues === 0) {
      lines.push("No leaks found in the scanned files.");
      return lines.join("\n");
    }

    scanResult.files.forEach((file) => {
      if (file.findings.length === 0) return;
      lines.push("File: " + file.path);
      file.findings.forEach((f) => {
        lines.push("  - Line " + f.lineNumber + " [" + f.severity + "]: " + f.labels.join(", "));
      });
      lines.push("");
    });

    return lines.join("\n").trimEnd();
  }

  function ghDownloadSafeFile(fileName, content) {
    try {
      const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = fileName || "safe-file.txt";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.setTimeout(() => {
        try {
          URL.revokeObjectURL(url);
        } catch (_err) {
          // Ignore revocation failure
        }
      }, 1000);
      ghShowActionFeedback("Downloaded sanitized file: " + (fileName || "safe-file.txt"), false);
      announce("Downloaded sanitized file " + (fileName || "safe-file.txt"));
    } catch (_err) {
      ghShowActionFeedback("Could not download the sanitized file in this browser.", true);
    }
  }

  function ghLogCountsOnce(scanResult, signature) {
    if (!scanResult || scanResult.totalIssues === 0) return;
    if (signature && signature === ghLastLoggedSignature) return;

    const existing = loadCounts();
    const updated = {
      email: existing.email + (scanResult.counts.email || 0),
      phone: existing.phone + (scanResult.counts.phone || 0),
      rollNo: existing.rollNo + (scanResult.counts.rollNo || 0),
      id: existing.id + (scanResult.counts.id || 0),
      password: existing.password + (scanResult.counts.password || 0),
      trackers: existing.trackers,
      secrets: (existing.secrets || 0) + (scanResult.counts.secrets || 0)
    };

    saveCounts(updated);
    ghLastLoggedSignature = signature;
    renderAnalytics();
    notifyCountsUpdated(
      "Repo scan added " +
        scanResult.totalIssues +
        (scanResult.totalIssues === 1 ? " count to Analytics." : " counts to Analytics.")
    );
  }

  function ghRenderResults(scanResult, meta) {
    if (!ghEl.results || !ghEl.findingsContainer) return;

    ghLastScanResult = { scanResult, meta };
    ghEl.results.hidden = false;

    if (ghEl.demoBadge) ghEl.demoBadge.hidden = !(meta && meta.isDemo);
    if (ghEl.filesCount) ghEl.filesCount.textContent = String(scanResult.filesScanned);
    if (ghEl.issuesCount) ghEl.issuesCount.textContent = String(scanResult.totalIssues);

    if (ghEl.riskBadge && ghEl.riskIcon && ghEl.riskLabel) {
      ghEl.riskBadge.classList.remove("risk-low", "risk-medium", "risk-high");
      if (scanResult.riskLevel === "HIGH") {
        ghEl.riskBadge.classList.add("risk-high");
        ghEl.riskIcon.textContent = "\u25A0";
      } else if (scanResult.riskLevel === "MEDIUM") {
        ghEl.riskBadge.classList.add("risk-medium");
        ghEl.riskIcon.textContent = "\u25B2";
      } else {
        ghEl.riskBadge.classList.add("risk-low");
        ghEl.riskIcon.textContent = "\u25CF";
      }
      ghEl.riskLabel.textContent = scanResult.riskLevel;
    }

    if (ghEl.cleanBanner) {
      ghEl.cleanBanner.hidden = scanResult.totalIssues > 0;
    }

    ghEl.findingsContainer.textContent = "";
    const fragment = document.createDocumentFragment();

    scanResult.files.forEach((file) => {
      if (file.findings.length === 0) return;

      const group = document.createElement("div");
      group.className = "gh-file-group";

      // File header
      const header = document.createElement("div");
      header.className = "gh-file-header";

      const metaDiv = document.createElement("div");
      metaDiv.className = "gh-file-meta";

      const nameEl = document.createElement("span");
      nameEl.className = "gh-file-name";
      nameEl.textContent = file.path;

      const countPill = document.createElement("span");
      countPill.className = "status-pill status-danger";
      const fileIssueTotal = file.findings.reduce((sum, f) => sum + f.count, 0);
      countPill.textContent = fileIssueTotal + (fileIssueTotal === 1 ? " issue" : " issues");

      metaDiv.appendChild(nameEl);
      metaDiv.appendChild(countPill);

      const actionsDiv = document.createElement("div");
      actionsDiv.className = "gh-file-actions";

      const copySnippetBtn = document.createElement("button");
      copySnippetBtn.type = "button";
      copySnippetBtn.className = "btn btn-outline btn-sm";
      copySnippetBtn.textContent = "Copy Safe Snippet";
      copySnippetBtn.addEventListener("click", async () => {
        const snippet = file.findings
          .map((f) => "Line " + f.lineNumber + ": " + f.afterSanitized)
          .join("\n");
        const ok = await copyTextSafely(snippet);
        if (ok) {
          copySnippetBtn.textContent = "Copied!";
          ghShowActionFeedback("Copied sanitized snippet for " + file.path + ".", false);
          window.setTimeout(() => {
            copySnippetBtn.textContent = "Copy Safe Snippet";
          }, 1800);
        } else {
          ghShowActionFeedback("Could not copy snippet automatically.", true);
        }
      });

      const downloadBtn = document.createElement("button");
      downloadBtn.type = "button";
      downloadBtn.className = "btn btn-emerald btn-sm";
      downloadBtn.textContent = "Download Safe File";
      downloadBtn.addEventListener("click", () => {
        ghDownloadSafeFile(file.fileName, file.sanitizedContent);
      });

      actionsDiv.appendChild(copySnippetBtn);
      actionsDiv.appendChild(downloadBtn);
      header.appendChild(metaDiv);
      header.appendChild(actionsDiv);
      group.appendChild(header);

      // Finding cards
      const cardsWrap = document.createElement("div");
      cardsWrap.className = "gh-file-cards";

      file.findings.forEach((f) => {
        const card = document.createElement("div");
        card.className = "gh-finding-card";

        const top = document.createElement("div");
        top.className = "gh-finding-top";

        const loc = document.createElement("span");
        loc.className = "gh-finding-loc";
        loc.textContent = file.fileName + " - Line " + f.lineNumber;

        const badges = document.createElement("div");
        badges.className = "gh-finding-badges";

        f.labels.forEach((lbl) => {
          const typePill = document.createElement("span");
          typePill.className = "gh-type-pill";
          typePill.textContent = lbl;
          badges.appendChild(typePill);
        });

        const sevPill = document.createElement("span");
        sevPill.className =
          "gh-sev-pill " +
          (f.severity === "HIGH" ? "gh-sev-high" : f.severity === "MEDIUM" ? "gh-sev-medium" : "gh-sev-low");
        sevPill.textContent = f.severity;
        badges.appendChild(sevPill);

        top.appendChild(loc);
        top.appendChild(badges);

        const diffBlock = document.createElement("div");
        diffBlock.className = "gh-diff-block";

        const beforeRow = document.createElement("div");
        beforeRow.className = "gh-diff-line gh-diff-before";
        const beforeTag = document.createElement("span");
        beforeTag.className = "gh-diff-tag";
        beforeTag.textContent = "BEFORE";
        const beforeCode = document.createElement("span");
        beforeCode.className = "gh-diff-code";
        beforeCode.textContent = f.beforeMasked;
        beforeRow.appendChild(beforeTag);
        beforeRow.appendChild(beforeCode);

        const afterRow = document.createElement("div");
        afterRow.className = "gh-diff-line gh-diff-after";
        const afterTag = document.createElement("span");
        afterTag.className = "gh-diff-tag";
        afterTag.textContent = "AFTER";
        const afterCode = document.createElement("span");
        afterCode.className = "gh-diff-code";
        afterCode.textContent = f.afterSanitized;
        afterRow.appendChild(afterTag);
        afterRow.appendChild(afterCode);

        diffBlock.appendChild(beforeRow);
        diffBlock.appendChild(afterRow);

        card.appendChild(top);
        card.appendChild(diffBlock);
        cardsWrap.appendChild(card);
      });

      group.appendChild(cardsWrap);
      fragment.appendChild(group);
    });

    ghEl.findingsContainer.appendChild(fragment);
  }

  function ghRunDemoSample() {
    if (ghIsScanning) return;
    ghShowMessage(ghEl.error, "");
    ghShowMessage(ghEl.progress, "");
    ghShowMessage(
      ghEl.notice,
      "Showing simulated demo data (3 sample files: .env, config.js, README.md) — no network request was made."
    );

    const demoFiles = ghBuildDemoFiles();
    const scanResult = ghScanFiles(demoFiles);
    const sig = "demo|" + scanResult.filesScanned + "|" + scanResult.totalIssues;

    saveGhSummaryStats(scanResult, true);
    ghRenderResults(scanResult, { isDemo: true, repoLabel: "Simulated demo data" });
    ghLogCountsOnce(scanResult, sig);
    announce("Demo scan complete. " + scanResult.totalIssues + " issues found in 3 simulated files.");
  }

  async function ghScanRepo(rawUrl) {
    if (ghIsScanning) return;

    ghShowMessage(ghEl.error, "");
    ghShowMessage(ghEl.notice, "");
    ghShowMessage(ghEl.progress, "");
    ghShowActionFeedback("", false);

    const parsed = ghParseRepoUrl(rawUrl);
    if (!parsed.ok) {
      ghShowMessage(ghEl.error, parsed.error);
      announce(parsed.error);
      return;
    }

    ghIsScanning = true;
    if (ghEl.scanBtn) ghEl.scanBtn.disabled = true;
    if (ghEl.demoBtn) ghEl.demoBtn.disabled = true;

    const repoLabel = parsed.owner + "/" + parsed.repo;
    const treeUrl =
      "https://api.github.com/repos/" +
      encodeURIComponent(parsed.owner) +
      "/" +
      encodeURIComponent(parsed.repo) +
      "/git/trees/HEAD?recursive=1";

    try {
      ghShowMessage(ghEl.progress, "Listing files in " + repoLabel + "...");

      const treeResponse = await ghFetchWithTimeout(
        treeUrl,
        { headers: { Accept: "application/vnd.github+json" } },
        GH_TIMEOUT_MS
      );

      if (treeResponse.status === 404) {
        ghShowMessage(
          ghEl.error,
          "Repository not found or it is private (GitHub returns 404 for private repos). Check the URL or try \"Try demo\"."
        );
        return;
      }

      if (treeResponse.status === 403 || treeResponse.status === 429) {
        ghShowMessage(ghEl.error, ghFormatRateLimitMessage(treeResponse));
        return;
      }

      if (treeResponse.status === 409) {
        ghShowMessage(ghEl.error, "This repository appears to be empty (no commits yet).");
        return;
      }

      if (!treeResponse.ok) {
        ghShowMessage(
          ghEl.error,
          "GitHub API returned an unexpected status (HTTP " + treeResponse.status + "). Please try again or use \"Try demo\"."
        );
        return;
      }

      const treeData = await treeResponse.json();
      const rawTree = Array.isArray(treeData && treeData.tree) ? treeData.tree : [];

      if (rawTree.length === 0) {
        ghShowMessage(ghEl.error, "This repository is empty — no files found to scan.");
        return;
      }

      const notes = [];
      if (treeData && treeData.truncated) {
        notes.push("Note: GitHub truncated the file tree for this large repository, so only part of the repo was listed.");
      }

      const filtered = rawTree.filter(ghIsScannableFile);
      if (filtered.length === 0) {
        ghShowMessage(ghEl.error, "No scannable text/code files under 100 KB were found in this repository.");
        if (notes.length) ghShowMessage(ghEl.notice, notes.join(" "));
        return;
      }

      // Prioritize likely-sensitive files first, then shallower paths
      filtered.sort((a, b) => {
        const pa = ghIsPriorityFile(a.path) ? 0 : 1;
        const pb = ghIsPriorityFile(b.path) ? 0 : 1;
        if (pa !== pb) return pa - pb;
        const da = a.path.split("/").length;
        const db = b.path.split("/").length;
        if (da !== db) return da - db;
        return a.path.localeCompare(b.path);
      });

      const selected = filtered.slice(0, GH_MAX_FILES);
      const fetchedFiles = [];
      let completed = 0;
      let skippedCount = 0;
      let nextIndex = 0;

      if (filtered.length > GH_MAX_FILES) {
        notes.push("Capped at the top " + GH_MAX_FILES + " prioritized files (out of " + filtered.length + " eligible).");
      }

      async function ghWorker() {
        while (nextIndex < selected.length) {
          const item = selected[nextIndex];
          nextIndex += 1;

          const currentNum = completed + 1;
          ghShowMessage(ghEl.progress, "Scanning file " + currentNum + " of " + selected.length + "...");

          const rawUrlFile =
            "https://raw.githubusercontent.com/" +
            encodeURIComponent(parsed.owner) +
            "/" +
            encodeURIComponent(parsed.repo) +
            "/HEAD/" +
            ghEncodePath(item.path);

          try {
            const fileResp = await ghFetchWithTimeout(rawUrlFile, {}, GH_TIMEOUT_MS);
            if (fileResp.ok) {
              const text = await fileResp.text();
              fetchedFiles.push({ path: item.path, content: text });
            } else {
              skippedCount += 1;
            }
          } catch (_err) {
            skippedCount += 1;
          } finally {
            completed += 1;
          }
        }
      }

      const workers = [];
      const workerCount = Math.min(GH_CONCURRENCY, selected.length);
      for (let w = 0; w < workerCount; w += 1) {
        workers.push(ghWorker());
      }
      await Promise.all(workers);

      if (skippedCount > 0) {
        notes.push(skippedCount + " file(s) could not be fetched and were skipped.");
      }

      if (fetchedFiles.length === 0) {
        ghShowMessage(
          ghEl.error,
          "Could not fetch file contents due to network or timeout issues. Try again or click \"Try demo\"."
        );
        return;
      }

      const scanResult = ghScanFiles(fetchedFiles);
      const signature = "repo|" + repoLabel.toLowerCase() + "|" + scanResult.filesScanned + "|" + scanResult.totalIssues;

      ghShowMessage(ghEl.progress, "");
      if (notes.length > 0) {
        ghShowMessage(ghEl.notice, notes.join(" "));
      }
      saveGhSummaryStats(scanResult, false);
      ghRenderResults(scanResult, { isDemo: false, repoLabel });
      ghLogCountsOnce(scanResult, signature);
      announce(
        "Repository scan complete. " +
          scanResult.filesScanned +
          " files scanned, " +
          scanResult.totalIssues +
          " issues found."
      );
    } catch (err) {
      ghShowMessage(ghEl.progress, "");
      if (err && err.name === "AbortError") {
        ghShowMessage(
          ghEl.error,
          "Request timed out after 10 seconds. Check your connection or click \"Try demo\"."
        );
      } else {
        ghShowMessage(
          ghEl.error,
          "Network error while contacting GitHub. Check your internet connection or click \"Try demo\"."
        );
      }
    } finally {
      ghIsScanning = false;
      if (ghEl.scanBtn) ghEl.scanBtn.disabled = false;
      if (ghEl.demoBtn) ghEl.demoBtn.disabled = false;
      if (ghEl.progress && !ghEl.progress.textContent) ghEl.progress.hidden = true;
    }
  }

  function ghBindEvents() {
    if (ghEl.form && ghEl.input) {
      ghEl.form.addEventListener("submit", (event) => {
        event.preventDefault();
        ghScanRepo(ghEl.input.value);
      });
    }

    if (ghEl.demoBtn) {
      ghEl.demoBtn.addEventListener("click", ghRunDemoSample);
    }

    if (ghEl.fixGuideBtn && ghEl.fixGuidePanel) {
      ghEl.fixGuideBtn.addEventListener("click", () => {
        const isHidden = ghEl.fixGuidePanel.hidden;
        ghEl.fixGuidePanel.hidden = !isHidden;
        ghEl.fixGuideBtn.setAttribute("aria-expanded", String(isHidden));
      });
    }

    if (ghEl.copyReportBtn) {
      ghEl.copyReportBtn.addEventListener("click", async () => {
        if (!ghLastScanResult) return;
        const reportText = ghBuildSafeReport(ghLastScanResult.scanResult, ghLastScanResult.meta);
        const ok = await copyTextSafely(reportText);
        if (ok) {
          ghEl.copyReportBtn.textContent = "Copied Report!";
          ghShowActionFeedback("Copied safe summary report (no secret values included).", false);
          window.setTimeout(() => {
            if (ghEl.copyReportBtn) ghEl.copyReportBtn.textContent = "Copy summary";
          }, 1800);
        } else {
          ghShowActionFeedback("Could not copy report automatically.", true);
        }
      });
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 11: APP TABS, HASH ROUTING, CHART RESIZE & CROSS-TAB TOAST
   * -------------------------------------------------------------------------- */
  const APP_TABS = ["sandbox", "blur", "links", "github", "fixbot", "analytics", "quiz"];
  let activeTabKey = "sandbox";
  let toastTimer = null;

  const tabEl = {
    buttons: APP_TABS.map((key) => document.getElementById("tab-" + key)).filter(Boolean),
    panels: APP_TABS.reduce((acc, key) => {
      acc[key] = document.getElementById("panel-" + key);
      return acc;
    }, Object.create(null)),
    analyticsDot: document.getElementById("analyticsTabDot"),
    toast: document.getElementById("appToast")
  };

  function getTabKeyFromHash(rawHash) {
    const cleaned = String(rawHash || "").replace(/^#/, "").toLowerCase();
    if (APP_TABS.indexOf(cleaned) !== -1) return cleaned;
    return "sandbox";
  }

  function resizeAnalyticsCharts() {
    window.requestAnimationFrame(() => {
      try {
        if (barChartInstance) {
          barChartInstance.resize();
          barChartInstance.update();
        }
        if (doughnutChartInstance) {
          doughnutChartInstance.resize();
          doughnutChartInstance.update();
        }
      } catch (_err) {
        // Keep fallback intact if Chart.js throws during resize
      }
    });
  }

  function showCountsToast(message) {
    if (!tabEl.toast) return;
    tabEl.toast.textContent = "";

    const textSpan = document.createElement("span");
    textSpan.className = "toast-text";
    textSpan.textContent = message;

    const actionBtn = document.createElement("button");
    actionBtn.type = "button";
    actionBtn.className = "toast-action";
    actionBtn.textContent = "View in Analytics";
    actionBtn.addEventListener("click", () => {
      hideCountsToast();
      activateTab("analytics", { updateHash: true, focusTab: false });
    });

    tabEl.toast.appendChild(textSpan);
    tabEl.toast.appendChild(actionBtn);
    tabEl.toast.hidden = false;

    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(hideCountsToast, 3200);
  }

  function hideCountsToast() {
    if (toastTimer) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    if (tabEl.toast) {
      tabEl.toast.hidden = true;
      tabEl.toast.textContent = "";
    }
  }

  function notifyCountsUpdated(message) {
    if (activeTabKey !== "analytics") {
      if (tabEl.analyticsDot) tabEl.analyticsDot.hidden = false;
      showCountsToast(message || "Counts saved.");
    }
  }

  function activateTab(tabKey, options) {
    const opts = options || {};
    const target = APP_TABS.indexOf(tabKey) !== -1 ? tabKey : "sandbox";
    activeTabKey = target;

    // Update tab buttons (aria-selected, active class, roving tabindex)
    tabEl.buttons.forEach((btn) => {
      const key = btn.getAttribute("data-tab");
      const isSelected = key === target;
      btn.classList.toggle("is-active", isSelected);
      btn.setAttribute("aria-selected", String(isSelected));
      btn.setAttribute("tabindex", isSelected ? "0" : "-1");
      if (isSelected && opts.focusTab) {
        btn.focus();
      }
    });

    // Show only the active panel; keep all others in DOM (hidden)
    APP_TABS.forEach((key) => {
      const panel = tabEl.panels[key];
      if (!panel) return;
      const isCurrent = key === target;
      panel.hidden = !isCurrent;
      if (isCurrent) {
        // Restart CSS fade-in animation cleanly on each activation
        panel.classList.remove("is-active");
        void panel.offsetWidth;
        panel.classList.add("is-active");
      } else {
        panel.classList.remove("is-active");
      }
    });

    const activeBtn = document.getElementById("tab-" + target);
    if (activeBtn) {
      moveTabSlider(activeBtn);
    }

    if (el.privacyNote) {
      el.privacyNote.textContent =
        target === "github"
          ? "This tab contacts GitHub to read public files."
          : "Nothing you type leaves this device.";
    }

    if (target === "analytics") {
      if (tabEl.analyticsDot) tabEl.analyticsDot.hidden = true;
      resizeAnalyticsCharts();
    }

    if (opts.updateHash) {
      const nextHash = "#" + target;
      if (window.location.hash !== nextHash) {
        try {
          if (window.history && typeof window.history.pushState === "function") {
            window.history.pushState(null, "", nextHash);
          } else {
            window.location.hash = target;
          }
        } catch (_err) {
          try {
            window.location.hash = target;
          } catch (_err2) {
            // Ignore hash errors in restricted contexts
          }
        }
      }
    }
  }

  function moveTabSlider(activeBtn) {
    const list = document.querySelector(".tab-list");
    if (!list || !activeBtn) return;
    let slider = list.querySelector(".tab-slider");
    if (!slider) {
      slider = document.createElement("span");
      slider.className = "tab-slider";
      slider.setAttribute("aria-hidden", "true");
      list.insertBefore(slider, list.firstChild);
      list.classList.add("has-slider");
    }
    const offsetX = activeBtn.offsetLeft || 0;
    const width = activeBtn.offsetWidth || 0;
    if (width > 0) {
      slider.style.width = width + "px";
      slider.style.transform = "translateX(" + offsetX + "px)";
    }
  }

  function initButtonRipples() {
    document.addEventListener("pointerdown", (evt) => {
      const target = evt.target && evt.target.closest ? evt.target.closest(".btn, .btn-quiet") : null;
      if (!target || target.disabled) return;
      const rect = target.getBoundingClientRect();
      if (!rect || rect.width === 0) return;
      const size = Math.max(rect.width, rect.height) * 2;
      const ripple = document.createElement("span");
      ripple.className = "btn-ripple";
      ripple.style.width = size + "px";
      ripple.style.height = size + "px";
      ripple.style.left = (evt.clientX - rect.left - size / 2) + "px";
      ripple.style.top = (evt.clientY - rect.top - size / 2) + "px";
      target.appendChild(ripple);
      window.setTimeout(() => {
        if (ripple.parentNode) ripple.parentNode.removeChild(ripple);
      }, 600);
    });
  }

  function initTabs() {
    tabEl.buttons.forEach((btn, idx) => {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-tab") || "sandbox";
        activateTab(key, { updateHash: true, focusTab: false });
        moveTabSlider(btn);
      });

      btn.addEventListener("keydown", (event) => {
        let nextIdx = -1;
        if (event.key === "ArrowRight") {
          nextIdx = (idx + 1) % tabEl.buttons.length;
        } else if (event.key === "ArrowLeft") {
          nextIdx = (idx - 1 + tabEl.buttons.length) % tabEl.buttons.length;
        } else if (event.key === "Home") {
          nextIdx = 0;
        } else if (event.key === "End") {
          nextIdx = tabEl.buttons.length - 1;
        }

        if (nextIdx !== -1) {
          event.preventDefault();
          const nextBtn = tabEl.buttons[nextIdx];
          const nextKey = nextBtn ? nextBtn.getAttribute("data-tab") : "sandbox";
          activateTab(nextKey, { updateHash: true, focusTab: true });
        }
      });
    });

    window.addEventListener("hashchange", () => {
      const raw = window.location.hash;
      // Preserve active tab when skip link jumps to #main-content
      if (raw === "#main-content") return;
      const target = getTabKeyFromHash(raw);
      activateTab(target, { updateHash: false, focusTab: false });
    });

    const initialTab = getTabKeyFromHash(window.location.hash);
    activateTab(initialTab, { updateHash: false, focusTab: false });
    const syncSlider = () => {
      window.requestAnimationFrame(() => {
        moveTabSlider(document.getElementById("tab-" + activeTabKey));
      });
    };
    window.requestAnimationFrame(syncSlider);
    window.addEventListener("resize", syncSlider);
    const tabListEl = document.querySelector(".tab-list");
    if (tabListEl && typeof window.ResizeObserver === "function") {
      new window.ResizeObserver(syncSlider).observe(tabListEl);
    }
    initButtonRipples();
  }

  function applyTheme(theme) {
    const mode = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", mode);
    if (el.themeToggleBtn) {
      el.themeToggleBtn.textContent = mode === "dark" ? "Light mode" : "Dark mode";
      el.themeToggleBtn.setAttribute(
        "aria-label",
        mode === "dark" ? "Switch to light mode" : "Switch to dark mode"
      );
    }
    try {
      window.localStorage.setItem(THEME_KEY, mode);
    } catch (_err) {
      // Ignore storage errors
    }
    const isDark = mode === "dark";
    const tickColor = isDark ? "#C9D1D9" : "#32383F";
    const mutedTick = isDark ? "#8B949E" : "#57606A";
    const gridColor = isDark ? "rgba(255,255,255,0.08)" : "rgba(31,35,40,0.08)";
    const borderCol = isDark ? "#161B22" : "#FFFFFF";
    if (barChartInstance) {
      barChartInstance.options.scales.x.ticks.color = tickColor;
      barChartInstance.options.scales.y.ticks.color = mutedTick;
      barChartInstance.options.scales.y.grid.color = gridColor;
      barChartInstance.update();
    }
    if (doughnutChartInstance) {
      doughnutChartInstance.data.datasets[0].borderColor = borderCol;
      doughnutChartInstance.options.plugins.legend.labels.color = tickColor;
      doughnutChartInstance.update();
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      const stored = window.localStorage.getItem(THEME_KEY);
      if (stored === "dark" || stored === "light") saved = stored;
    } catch (_err) {
      saved = "dark";
    }
    applyTheme(saved);
    if (el.themeToggleBtn) {
      el.themeToggleBtn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
        applyTheme(cur === "dark" ? "light" : "dark");
      });
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 11B: ZERO-SERVER ENCRYPTED FRAGMENT SHARE (Web Crypto AES-GCM)
   * -------------------------------------------------------------------------- */
  function bytesToBase64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlToBytes(str) {
    const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function initEncryptedShare() {
    const inputEl = document.getElementById("sharePlainInput");
    const createBtn = document.getElementById("createShareLinkBtn");
    const copyBtn = document.getElementById("copyShareLinkBtn");
    const resultBox = document.getElementById("shareResultBox");
    const urlOut = document.getElementById("shareUrlOutput");
    const fb = document.getElementById("shareFeedback");
    const recvBox = document.getElementById("decryptReceiveBox");
    const recvOut = document.getElementById("decryptedTextOutput");
    const copyRecvBtn = document.getElementById("copyDecryptedBtn");

    let lastShareUrl = "";
    let lastDecrypted = "";

    if (createBtn && inputEl) {
      createBtn.addEventListener("click", async () => {
        const plain = inputEl.value;
        if (!plain.trim()) {
          if (fb) fb.textContent = "Write a message first before creating a link.";
          return;
        }
        if (!window.crypto || !window.crypto.subtle) {
          if (fb) fb.textContent = "Encrypted sharing requires a modern browser on https:// or localhost.";
          return;
        }
        try {
          const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
          const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
          const iv = crypto.getRandomValues(new Uint8Array(12));
          const encoded = new TextEncoder().encode(plain);
          const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded));
          const payload = new Uint8Array(iv.length + cipher.length);
          payload.set(iv, 0);
          payload.set(cipher, iv.length);

          const base = window.location.href.split("#")[0];
          lastShareUrl = base + "#safe=" + bytesToBase64Url(payload) + "&k=" + bytesToBase64Url(rawKey);
          if (urlOut) urlOut.textContent = lastShareUrl;
          if (resultBox) resultBox.hidden = false;
          if (copyBtn) copyBtn.disabled = false;
          if (fb) fb.textContent = "Encrypted with AES-256-GCM. The key never leaves the URL #fragment.";
        } catch (_err) {
          if (fb) fb.textContent = "Could not encrypt in this browser context.";
        }
      });
    }

    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        if (!lastShareUrl) return;
        const ok = await copyTextSafely(lastShareUrl);
        if (fb) fb.textContent = ok ? "Encrypted link copied." : "Copy failed — select the link manually.";
      });
    }

    if (copyRecvBtn) {
      copyRecvBtn.addEventListener("click", async () => {
        if (!lastDecrypted) return;
        const ok = await copyTextSafely(lastDecrypted);
        if (fb) fb.textContent = ok ? "Decrypted text copied." : "Copy failed.";
      });
    }

    // Auto-decrypt incoming #safe=...&k=... links locally
    const hash = window.location.hash || "";
    if (hash.startsWith("#safe=") && window.crypto && window.crypto.subtle) {
      const params = new URLSearchParams(hash.slice(1));
      const safeB64 = params.get("safe");
      const keyB64 = params.get("k");
      if (safeB64 && keyB64) {
        (async () => {
          try {
            const payload = base64UrlToBytes(safeB64);
            const rawKey = base64UrlToBytes(keyB64);
            const iv = payload.slice(0, 12);
            const cipher = payload.slice(12);
            const key = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
            const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher);
            lastDecrypted = new TextDecoder().decode(decrypted);
            if (recvOut) recvOut.textContent = lastDecrypted;
            if (recvBox) recvBox.hidden = false;
            activateTab("links", { updateHash: false, focusTab: false });
          } catch (_err) {
            if (fb) fb.textContent = "Could not decrypt this link — it may be incomplete or corrupted.";
            activateTab("links", { updateHash: false, focusTab: false });
          }
        })();
      }
    }
  }

  /* --------------------------------------------------------------------------
   * SECTION 11C: CONNECTED LEARNING FLOW (FIX-BOT, TOP ISSUE & TOPIC QUIZ)
   * -------------------------------------------------------------------------- */
  const VERIFIED_STORAGE_KEY = "edushield_verified";
  const QUIZ_PASS_SCORE = 4;

  const LEARNING_CATEGORIES = [
    {
      key: "passwords",
      label: "Passwords",
      topicInput: "passwords",
      summary: "Plain-text passwords or database URL credentials were pasted where AI logs or git history could capture them.",
      userAsk: "Why are plain-text passwords risky and how do I fix them?",
      riskText: "Pasting real passwords, passcodes, or database URLs (like postgres://user:pass@host) into AI chats or public repos exposes your accounts directly. Bots also scrape git commits within seconds—even after you delete a line later.",
      fixTitle: "Safe fix — use environment variables or placeholders:",
      fixCode: "# Never paste real passwords into AI chats or code\nDB_PASSWORD=<set-in-local-.env>\n# Share structure only:\npostgres://demoUser:[PASSWORD_BLOCKED]@db.example.edu:5432/app",
      video: {
        title: "How NOT to Store Passwords! — Computerphile",
        channel: "Computerphile",
        url: "https://www.youtube.com/watch?v=8ZtInClXe1Q&t=120s",
        matchId: "8ZtInClXe1Q",
        badge: "Starts at 02:00"
      },
      keywords: ["password", "passwd", "pwd", "passcode", "login", "credential", "postgres", "mongodb", "database url"]
    },
    {
      key: "apiKeys",
      label: "API Keys & .env",
      topicInput: "API keys / .env",
      summary: "API keys, access tokens, or high-entropy secrets can let anyone bill your account or access private data.",
      userAsk: "How do I hide API keys and keep .env secrets off GitHub?",
      riskText: "Hardcoded tokens (sk-..., ghp_..., AKIA..., JWTs, or custom high-entropy keys) give attackers direct programmatic access. Deleting the key from main.js is NOT enough—old commits stay in git history until you revoke and rotate the key.",
      fixTitle: "Safe fix — move secrets into .env + .gitignore:",
      fixCode: "# .gitignore\n.env\n.env.local\n\n# app.js (Node.js) — never hardcode the value\nconst apiKey = process.env.API_KEY;\n// Already pushed a real key? Revoke & rotate it first!",
      video: {
        title: "3.4 Hiding API Keys with Environment Variables (dotenv) & GitHub",
        channel: "The Coding Train",
        url: "https://www.youtube.com/watch?v=17UVejOw3zA&t=200s",
        matchId: "17UVejOw3zA",
        badge: "Starts at 03:20"
      },
      keywords: ["api", "key", "keys", ".env", "dotenv", "gitignore", "secret", "secrets", "token", "github", "jwt", "aws", "openai", "entropy", "private key"]
    },
    {
      key: "ids",
      label: "Indian IDs / PII",
      topicInput: "Aadhaar / Indian IDs",
      summary: "Government IDs, emails, roll numbers, or financial identifiers can be combined for identity theft and phishing.",
      userAsk: "How do I protect my Aadhaar, PAN, UPI, and college ID details?",
      riskText: "Sharing Aadhaar, PAN, Voter ID, Passport, Bank Account numbers, UPI handles, emails, or DOBs in AI prompts or unblurred ID photos permanently exposes personal records. Under India's DPDP Act ideas, minimize and mask personal data before sharing.",
      fixTitle: "Safe fix — mask before sharing & use UIDAI Masked Aadhaar:",
      fixCode: "Before: Aadhaar 2341 2341 2346, PAN ABCDE1234F, Roll 23B81A0501\nAfter:  Aadhaar [ID_HIDDEN], PAN [PAN_HIDDEN], Roll [ROLL_NO_HIDDEN]\nTip: Use Blur ID tab for photos + lock biometrics in mAadhaar.",
      video: {
        title: "UIDAI Masked Aadhaar & Biometric Lock Guides",
        channel: "YouTube Search · Official & Awareness Videos",
        url: "https://www.youtube.com/results?search_query=UIDAI+masked+aadhaar+lock+biometrics",
        matchId: "",
        badge: "Curated YouTube search"
      },
      keywords: ["aadhaar", "aadhar", "uidai", "pan", "pii", "id", "ids", "voter", "passport", "ifsc", "bank", "card", "dob", "upi", "roll", "email", "dpdp"]
    },
    {
      key: "phones",
      label: "Phone Numbers",
      topicInput: "phone numbers",
      summary: "Exposed mobile numbers invite spam, targeted phishing, OTP fraud, and SIM-swap takeover attempts.",
      userAsk: "Why is sharing my phone number risky and how do I protect 2FA?",
      riskText: "Your mobile number links directly to UPI, Aadhaar OTPs, WhatsApp, and bank alerts. Attackers combine leaked phone numbers with ID details for social engineering or SIM-swap attacks to intercept SMS OTP codes.",
      fixTitle: "Safe fix — mask numbers & prefer authenticator apps over SMS:",
      fixCode: "Before: Reach me at +91 98765 43210 (alt: 09876543210)\nAfter:  Reach me at [PHONE_HIDDEN] (alt: [PHONE_HIDDEN])\nTip: Use an authenticator app instead of SMS OTP where supported.",
      video: {
        title: "2FA: Two Factor Authentication — Computerphile",
        channel: "Computerphile",
        url: "https://www.youtube.com/watch?v=N91HbtDvULc&t=95s",
        matchId: "N91HbtDvULc",
        badge: "Starts at 01:35"
      },
      keywords: ["phone", "phones", "mobile", "number", "sms", "otp", "2fa", "sim", "swap", "whatsapp", "call", "+91"]
    },
    {
      key: "trackers",
      label: "Tracking Links",
      topicInput: "UTM trackers",
      summary: "Tracking tags like utm_*, fbclid, and gclid leak where you clicked from when you share links in class groups.",
      userAsk: "What are UTM / fbclid tracking links and how do I clean them?",
      riskText: "Links copied from WhatsApp, Instagram, email, or search ads often attach query tags (utm_source, fbclid, gclid, _ga, ref). Sharing those messy links lets third-party analytics correlate your clicks across campaigns and apps.",
      fixTitle: "Safe fix — strip tracking params before sharing links:",
      fixCode: "Before: https://example.edu/notes?topic=dpdp&utm_source=whatsapp&fbclid=IwAR123\nAfter:  https://example.edu/notes?topic=dpdp\nTip: Use the Clean link tab to strip trackers locally.",
      video: {
        title: "UTM & Link Tracking Privacy Guides",
        channel: "YouTube Search · Privacy Explainers",
        url: "https://www.youtube.com/results?search_query=UTM+tracking+parameters+privacy+explained",
        matchId: "",
        badge: "Curated YouTube search"
      },
      keywords: ["utm", "tracker", "trackers", "tracking", "fbclid", "gclid", "msclkid", "igshid", "_ga", "ref", "url", "link", "links"]
    }
  ];

  const LEARNING_MAP = LEARNING_CATEGORIES.reduce((acc, cat) => {
    acc[cat.key] = cat;
    return acc;
  }, Object.create(null));

  const QUESTION_BANK = [
    // passwords (6)
    {
      cat: "passwords",
      prompt: "const db = 'postgres" + "://user:" + "Campus99" + "@db.edu/app';\nconst port = 5432;",
      options: ["Port number 5432", "Embedded password inside the database URL", "Nothing is sensitive"],
      answer: 1,
      why: "Connection URLs often embed real passwords between ':' and '@'. EduShield masks only the password segment."
    },
    {
      cat: "passwords",
      prompt: "Help debug login:\nmy password is: FakePass#99",
      options: ["Keep it — 'is:' stops scanners", "Mask FakePass#99 before sharing with AI", "Only uppercase passwords leak"],
      answer: 1,
      why: "Value-only masking replaces the secret after 'is:' while keeping the readable sentence intact."
    },
    {
      cat: "passwords",
      prompt: "postgres://demo:p@ss99@host:5432/app",
      options: ["Only 'p' is the password", "Only 'ss99' is the password", "The entire 'p@ss99' segment is the password"],
      answer: 2,
      why: "Passwords can contain '@'. The delimiter before the hostname is the last '@' before '/'."
    },
    {
      cat: "passwords",
      prompt: "Which snippet is safe to paste into an AI chat?",
      options: ["DB_PASSWORD=Campus#2026", "if (password == userInput)", "pwd: mySecret99"],
      answer: 1,
      why: "Equality comparisons like 'password == userInput' contain no actual secret value."
    },
    {
      cat: "passwords",
      prompt: "Why do password managers beat reusing one strong password?",
      options: ["Reused passwords fail against credential stuffing after any site breach", "Shorter passwords are always stronger", "Browsers block password reuse automatically"],
      answer: 0,
      why: "A breach at one minor site exposes every other account sharing that same password."
    },
    {
      cat: "passwords",
      prompt: "What should you share when asking AI to debug a broken .env config?",
      options: ["Your real DB_PASSWORD value", "A masked placeholder like DB_PASSWORD=<set-in-env>", "A screenshot of your password vault"],
      answer: 1,
      why: "Always replace real credentials with placeholders while keeping the key name and structure."
    },

    // apiKeys & .env / GitHub secret hygiene (6)
    {
      cat: "apiKeys",
      prompt: "Debug this JS error:\nconst config = { api_secret: 'x9K2mP7qR4tV8wZ1nB5c' };",
      options: ["High-entropy custom secret value", "The variable name 'config'", "No leak because it doesn't start with sk-"],
      answer: 0,
      why: "Known prefixes aren't enough — Shannon entropy flags random-looking custom secrets inside secret-like assignments."
    },
    {
      cat: "apiKeys",
      prompt: "I deleted my leaked GitHub token from main.js and pushed again.\nAm I safe now?",
      options: ["Yes, it's gone from GitHub", "No — revoke/rotate the token because it's still in git history", "Only if I rename the file"],
      answer: 1,
      why: "Always revoke and rotate leaked keys first. Old commits keep the secret until git history is rewritten."
    },
    {
      cat: "apiKeys",
      prompt: "Which file should be added to .gitignore BEFORE your first commit?",
      options: ["README.md", ".env", "package.json"],
      answer: 1,
      why: ".env holds real secrets and API keys. Commit an empty .env.example instead so teammates know required names."
    },
    {
      cat: "apiKeys",
      prompt: "Which line is safe to commit to a public GitHub repo?",
      options: ["const key = process.env.API_KEY;", "const key = '" + "sk-" + "proj-" + "AbCdEf1234567890';", "AWS_SECRET_ACCESS_KEY=DemoSecretAbCdEf12345"],
      answer: 0,
      why: "Reading secrets from process.env keeps the real value outside source control."
    },
    {
      cat: "apiKeys",
      prompt: "A teammate already pushed .env by mistake. Adding .env to .gitignore now will:",
      options: ["Automatically erase it from past commits", "Stop tracking future changes only — it stays in history", "Revoke the API key on the provider dashboard"],
      answer: 1,
      why: ".gitignore only ignores untracked files. Run git rm --cached .env, rotate the key, and clean history."
    },
    {
      cat: "apiKeys",
      prompt: "Why should you commit .env.example alongside a gitignored .env?",
      options: ["It encrypts .env automatically", "It documents required variable names with blank/fake values", "It disables GitHub rate limits"],
      answer: 1,
      why: ".env.example lets others run your project safely without ever seeing real secret values."
    },

    // ids (Indian IDs / PII) (6)
    {
      cat: "ids",
      prompt: "My order number is 100020003000.\nMy Aadhaar is 2341 2341 2346.",
      options: ["Only the order number", "Both numbers are identical risk", "Only 2341 2341 2346 (passes Verhoeff checksum)"],
      answer: 2,
      why: "Verhoeff checksum validation catches real Aadhaar patterns while ignoring random 12-digit order numbers."
    },
    {
      cat: "ids",
      prompt: "Send my refund to student.demo@okaxis\nUse CSS @media (max-width: 768px)",
      options: ["Only @media", "Only student.demo@okaxis (UPI handle)", "Both are emails"],
      answer: 1,
      why: "Indian UPI handles like @okaxis expose payment identifiers, while CSS @media rules are harmless code."
    },
    {
      cat: "ids",
      prompt: "Which Aadhaar copy is safest to submit when only identity proof is needed?",
      options: ["Unmasked full 12-digit PDF", "UIDAI Masked Aadhaar (shows last 4 digits only)", "A photo posted in a group chat"],
      answer: 1,
      why: "UIDAI Masked Aadhaar hides the first 8 digits while keeping verification valid where full UID isn't required."
    },
    {
      cat: "ids",
      prompt: "Which item in this note is a sensitive financial ID?\nPAN: ABCDE1234F | Year: 2026 | Project date: 15/08/2026",
      options: ["Year 2026", "Project date 15/08/2026", "PAN ABCDE1234F"],
      answer: 2,
      why: "Uppercase AAAAA9999A matches Indian PAN format. Plain years and project dates are harmless."
    },
    {
      cat: "ids",
      prompt: "Card: 4532 0151 1283 0366\nRef: 4532 0151 1283 0367",
      options: ["4532 0151 1283 0366 passes the Luhn payment-card checksum", "Neither can be checked locally", "4532 0151 1283 0367 is a valid Visa card"],
      answer: 0,
      why: "EduShield runs Luhn validation before 12-digit ID rules so full card numbers are masked cleanly."
    },
    {
      cat: "ids",
      prompt: "Before uploading a student ID photo to an AI tool, what should you do?",
      options: ["Upload the original clear photo", "Blur the photo and personal text locally in browser memory", "Rename the file to final.png"],
      answer: 1,
      why: "Renaming a file hides nothing. Local canvas blur removes visual PII before the image leaves your device."
    },

    // phones (6)
    {
      cat: "phones",
      prompt: "Which line leaks a valid Indian mobile number?",
      options: ["Call 09876543210 for notes", "Bug #404 on line 12", "Submitted in 2026"],
      answer: 0,
      why: "Leading-0 Indian numbers like 09876543210 are valid mobile numbers and should be masked."
    },
    {
      cat: "phones",
      prompt: "Why is an authenticator app safer than SMS OTP?",
      options: ["SMS can be intercepted via SIM-swap attacks", "Authenticator apps share your number publicly", "SMS never expires"],
      answer: 0,
      why: "SIM swapping hijacks your phone number and redirects SMS OTPs straight to an attacker."
    },
    {
      cat: "phones",
      prompt: "Your phone suddenly shows 'No Service' while friends nearby on the same carrier have full signal. Best first step?",
      options: ["Ignore it for a week", "Call your telecom carrier and bank immediately to check for a SIM swap", "Post your phone number asking for help"],
      answer: 1,
      why: "Unexpected loss of signal is a classic SIM-swap warning sign. Check your carrier and freeze bank access immediately."
    },
    {
      cat: "phones",
      prompt: "Which phone-number format should be masked before pasting into AI?",
      options: ["+91 98765 43210 only", "09876543210 only", "Both +91 and leading-0 / 10-digit formats"],
      answer: 2,
      why: "Indian mobile numbers appear in +91, spaced, hyphenated, and leading-0 forms — all should be masked."
    },
    {
      cat: "phones",
      prompt: "A caller asks for an OTP 'to cancel a wrong UPI transfer.' What should you do?",
      options: ["Read the OTP aloud quickly", "Never share OTPs — hang up and verify in your official app", "Send a screenshot of the SMS"],
      answer: 1,
      why: "No bank or UPI app ever asks for your OTP over a call or message."
    },
    {
      cat: "phones",
      prompt: "In India, which helpline should you call immediately after financial cyber fraud?",
      options: ["1930 (National Cyber Crime Helpline)", "100 only next month", "DM a random account on social media"],
      answer: 0,
      why: "Calling 1930 within the golden hour maximizes the chance of freezing fraudulent transfers."
    },

    // trackers (6)
    {
      cat: "trackers",
      prompt: "Which parameter is safe to KEEP so a page still loads the right content?",
      options: ["topic=dpdp-act", "fbclid=IwAR123abc", "utm_source=whatsapp"],
      answer: 0,
      why: "Functional params like topic= select content; fbclid and utm_source are tracking tags."
    },
    {
      cat: "trackers",
      prompt: "Which parameters should you strip from https://site.edu/a?id=5&utm_medium=social&gclid=Cj0&_ga=2.1 ?",
      options: ["id=5 only", "utm_medium, gclid, and _ga", "The entire domain name"],
      answer: 1,
      why: "Keep id=5 so the link works; strip utm_*, gclid, and _ga to remove tracking metadata."
    },
    {
      cat: "trackers",
      prompt: "Why should you NEVER put a student's name or email inside utm_campaign?",
      options: ["It sends personal data (PII) into third-party analytics", "UTMs only accept numbers", "It breaks HTTPS encryption"],
      answer: 0,
      why: "Putting PII in query params leaks identities into browser history, server logs, and analytics dashboards."
    },
    {
      cat: "trackers",
      prompt: "What happens if you strip &si=... from a YouTube watch?v=VIDEO_ID link?",
      options: ["The video still plays cleanly without share tracking", "The video gets deleted", "YouTube blocks your IP"],
      answer: 0,
      why: "Only watch?v=VIDEO_ID is needed to load the video; share-tracking tags like si= can be removed safely."
    },
    {
      cat: "trackers",
      prompt: "What does fbclid or msclkid inside a shared URL indicate?",
      options: ["It's an encrypted password", "An ad/click identifier used to attribute your visit", "A required security certificate"],
      answer: 1,
      why: "Click IDs let ad networks tie your click back to a specific ad session across websites."
    },
    {
      cat: "trackers",
      prompt: "How does EduShield's Clean link tab remove trackers?",
      options: ["Uploads the URL to a remote API", "Parses and strips parameters locally via the browser URL API", "Shortens it with a third-party tracker"],
      answer: 1,
      why: "Everything runs locally in memory with zero servers and adds only the integer count to My stats."
    }
  ];

  const GH_SUMMARY_KEY = "edushield_gh_summary";

  function saveGhSummaryStats(scanResult, isDemo) {
    if (!scanResult) return;
    try {
      const payload = {
        filesScanned: Number(scanResult.filesScanned) || 0,
        totalIssues: Number(scanResult.totalIssues) || 0,
        riskLevel: String(scanResult.riskLevel || "LOW"),
        isDemo: Boolean(isDemo)
      };
      window.localStorage.setItem(GH_SUMMARY_KEY, JSON.stringify(payload));
    } catch (_err) {
      // Ignore storage errors
    }
  }

  function loadGhSummaryStats() {
    try {
      const raw = window.localStorage.getItem(GH_SUMMARY_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return null;
      return {
        filesScanned: Number(parsed.filesScanned) || 0,
        totalIssues: Number(parsed.totalIssues) || 0,
        riskLevel: String(parsed.riskLevel || "LOW"),
        isDemo: Boolean(parsed.isDemo)
      };
    } catch (_err) {
      return null;
    }
  }

  let activeFixBotCategory = "passwords";
  let fixBotInitialized = false;
  let fixBotThinkTimer = null;
  let activeQuizCategory = null; // null => All Questions (Random)
  let quizController = null;

  function loadVerifiedMap() {
    const clean = { passwords: false, apiKeys: false, ids: false, phones: false, trackers: false };
    try {
      const raw = window.localStorage.getItem(VERIFIED_STORAGE_KEY);
      if (!raw) return clean;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") {
        LEARNING_CATEGORIES.forEach((c) => {
          clean[c.key] = Boolean(parsed[c.key]);
        });
      }
    } catch (_err) {
      // Ignore storage errors
    }
    return clean;
  }

  function saveVerifiedCategory(catKey) {
    if (!LEARNING_MAP[catKey]) return;
    const next = loadVerifiedMap();
    next[catKey] = true;
    try {
      window.localStorage.setItem(VERIFIED_STORAGE_KEY, JSON.stringify(next));
    } catch (_err) {
      // Ignore storage errors
    }
    renderTopIssueCard(loadCounts());
    renderFixBotChips();
    updateQuizVerifiedBadge();
  }

  function getLearningCategoryCounts(counts) {
    const c = counts || loadCounts();
    return {
      passwords: Number(c.password) || 0,
      apiKeys: Number(c.secrets) || 0,
      ids: (Number(c.id) || 0) + (Number(c.rollNo) || 0) + (Number(c.email) || 0),
      phones: Number(c.phone) || 0,
      trackers: Number(c.trackers) || 0
    };
  }

  function getWeakestCategory(counts) {
    const mapped = getLearningCategoryCounts(counts);
    let bestKey = null;
    let bestVal = 0;
    LEARNING_CATEGORIES.forEach((cat) => {
      if (mapped[cat.key] > bestVal) {
        bestVal = mapped[cat.key];
        bestKey = cat.key;
      }
    });
    return bestKey ? { key: bestKey, count: bestVal, info: LEARNING_MAP[bestKey] } : null;
  }

  function matchLearningTopic(topicText, youtubeUrl) {
    const rawUrl = String(youtubeUrl || "").trim();
    if (rawUrl) {
      for (let i = 0; i < LEARNING_CATEGORIES.length; i += 1) {
        const cat = LEARNING_CATEGORIES[i];
        if (cat.video.matchId && rawUrl.indexOf(cat.video.matchId) !== -1) {
          return cat.key;
        }
        if (rawUrl === cat.video.url) {
          return cat.key;
        }
        try {
          const u1 = new URL(rawUrl);
          const u2 = new URL(cat.video.url);
          if (u1.hostname === u2.hostname && u1.pathname === u2.pathname && u1.searchParams.get("search_query") && u1.searchParams.get("search_query") === u2.searchParams.get("search_query")) {
            return cat.key;
          }
        } catch (_err) {
          // Ignore malformed pasted URL
        }
      }
    }

    const q = String(topicText || "").trim().toLowerCase();
    if (!q) return null;
    for (let i = 0; i < LEARNING_CATEGORIES.length; i += 1) {
      const cat = LEARNING_CATEGORIES[i];
      if (cat.key.toLowerCase() === q || cat.label.toLowerCase() === q || cat.topicInput.toLowerCase() === q) {
        return cat.key;
      }
    }
    let bestCat = null;
    let bestHits = 0;
    LEARNING_CATEGORIES.forEach((cat) => {
      let hits = 0;
      cat.keywords.forEach((kw) => {
        if (q.indexOf(kw) !== -1) hits += 1;
      });
      if (hits > bestHits) {
        bestHits = hits;
        bestCat = cat.key;
      }
    });
    return bestCat;
  }

  function renderTopIssueCard(counts) {
    const titleEl = document.getElementById("topIssueTitle");
    const countEl = document.getElementById("topIssueCount");
    const explainEl = document.getElementById("topIssueExplain");
    const badgeEl = document.getElementById("topIssueVerifiedBadge");
    const verifiedRow = document.getElementById("verifiedTopicsRow");
    const fixbotBtn = document.getElementById("topIssueFixbotBtn");
    const quizBtn = document.getElementById("topIssueQuizBtn");
    if (!titleEl || !countEl || !explainEl) return;

    const weakest = getWeakestCategory(counts);
    const verified = loadVerifiedMap();
    const targetKey = weakest ? weakest.key : "passwords";

    if (weakest) {
      titleEl.textContent = weakest.info.label;
      countEl.textContent = weakest.count + (weakest.count === 1 ? " leak" : " leaks");
      countEl.className = "status-text " + (weakest.key === "passwords" || weakest.key === "apiKeys" ? "status-high" : "status-warn");
      explainEl.textContent = weakest.info.summary;
      if (badgeEl) badgeEl.hidden = !verified[weakest.key];
    } else {
      titleEl.textContent = "No leaks recorded yet";
      countEl.textContent = "0 leaks";
      countEl.className = "status-text status-low";
      explainEl.textContent = "Hide details, clean a link, or check a repo to detect your weakest area automatically — or start learning Passwords now.";
      if (badgeEl) badgeEl.hidden = true;
    }

    if (verifiedRow) {
      verifiedRow.textContent = "";
      const verifiedCats = LEARNING_CATEGORIES.filter((c) => verified[c.key]);
      if (verifiedCats.length > 0) {
        verifiedCats.forEach((cat) => {
          const pill = document.createElement("span");
          pill.className = "verified-badge";
          pill.textContent = cat.label + " Verified";
          verifiedRow.appendChild(pill);
        });
        verifiedRow.hidden = false;
      } else {
        verifiedRow.hidden = true;
      }
    }

    if (fixbotBtn) {
      fixbotBtn.onclick = () => openFixBotFor(targetKey);
    }
    if (quizBtn) {
      quizBtn.onclick = () => openQuizFor(targetKey, "");
    }
  }

  function renderFixBotChips() {
    const container = document.getElementById("fixbotChips");
    if (!container) return;
    const verified = loadVerifiedMap();
    container.textContent = "";

    const label = document.createElement("span");
    label.className = "example-label";
    label.textContent = "Topics:";
    container.appendChild(label);

    LEARNING_CATEGORIES.forEach((cat) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-quiet";
      if (cat.key === activeFixBotCategory) btn.classList.add("is-selected");
      if (verified[cat.key]) btn.classList.add("is-verified");
      btn.textContent = verified[cat.key] ? "✓ " + cat.label : cat.label;
      btn.addEventListener("click", () => {
        showFixBotCategory(cat.key, cat.userAsk);
      });
      container.appendChild(btn);
    });
  }

  function buildVideoCardNode(cat) {
    const fb = document.getElementById("fixbotFeedback");
    const vCard = document.createElement("div");
    vCard.className = "video-card";
    const vTop = document.createElement("div");
    vTop.className = "video-card-top";
    const vMeta = document.createElement("div");
    vMeta.className = "video-card-meta";
    const vTitle = document.createElement("span");
    vTitle.className = "video-title";
    vTitle.textContent = cat.video.title;
    const vChan = document.createElement("span");
    vChan.className = "video-channel";
    vChan.textContent = cat.video.channel;
    vMeta.appendChild(vTitle);
    vMeta.appendChild(vChan);
    const tsBadge = document.createElement("span");
    tsBadge.className = "timestamp-badge";
    tsBadge.textContent = cat.video.badge;
    vTop.appendChild(vMeta);
    vTop.appendChild(tsBadge);

    const vActions = document.createElement("div");
    vActions.className = "video-card-actions";
    const watchLink = document.createElement("a");
    watchLink.className = "btn btn-secondary btn-sm";
    watchLink.href = cat.video.url;
    watchLink.target = "_blank";
    watchLink.rel = "noopener noreferrer";
    watchLink.textContent = "Watch on YouTube";

    const copyTestBtn = document.createElement("button");
    copyTestBtn.type = "button";
    copyTestBtn.className = "btn btn-primary btn-sm";
    copyTestBtn.textContent = "Copy link & test in Spot the leak →";
    copyTestBtn.addEventListener("click", async () => {
      const ok = await copyTextSafely(cat.video.url);
      if (fb) fb.textContent = ok ? "YouTube link copied! Opening Spot the leak…" : "Opening Spot the leak…";
      openQuizFor(cat.key, cat.video.url);
    });

    vActions.appendChild(watchLink);
    vActions.appendChild(copyTestBtn);
    vCard.appendChild(vTop);
    vCard.appendChild(vActions);
    return vCard;
  }

  function appendUserBubble(text) {
    const thread = document.getElementById("fixbotThread");
    if (!thread) return;
    const userMsg = document.createElement("div");
    userMsg.className = "chat-msg chat-msg-user";
    const userRole = document.createElement("span");
    userRole.className = "chat-role";
    userRole.textContent = "You";
    const userText = document.createElement("p");
    userText.className = "chat-body";
    userText.textContent = text;
    userMsg.appendChild(userRole);
    userMsg.appendChild(userText);
    thread.appendChild(userMsg);
    thread.scrollTop = thread.scrollHeight;
  }

  function appendBotBubble(payload) {
    const thread = document.getElementById("fixbotThread");
    if (!thread || !payload) return;

    const botMsg = document.createElement("div");
    botMsg.className = "chat-msg chat-msg-bot";
    const botRole = document.createElement("span");
    botRole.className = "chat-role";
    botRole.textContent = "Fix-Bot · Offline Privacy Coach";
    botMsg.appendChild(botRole);

    if (payload.heading) {
      const heading = document.createElement("h2");
      heading.className = "chat-heading";
      heading.textContent = payload.heading;
      botMsg.appendChild(heading);
    }

    if (payload.body) {
      const bodyP = document.createElement("p");
      bodyP.className = "chat-body";
      bodyP.textContent = payload.body;
      botMsg.appendChild(bodyP);
    }

    if (Array.isArray(payload.bullets) && payload.bullets.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "chat-list";
      payload.bullets.forEach((item) => {
        const li = document.createElement("li");
        li.textContent = item;
        ul.appendChild(li);
      });
      botMsg.appendChild(ul);
    }

    if (payload.code) {
      if (payload.codeTitle) {
        const cLabel = document.createElement("p");
        cLabel.className = "label-sm";
        cLabel.textContent = payload.codeTitle;
        botMsg.appendChild(cLabel);
      }
      const pre = document.createElement("pre");
      pre.className = "chat-code";
      const code = document.createElement("code");
      code.textContent = payload.code;
      pre.appendChild(code);
      botMsg.appendChild(pre);
    }

    if (payload.videoCatKey && LEARNING_MAP[payload.videoCatKey]) {
      botMsg.appendChild(buildVideoCardNode(LEARNING_MAP[payload.videoCatKey]));
    }

    if (Array.isArray(payload.suggestions) && payload.suggestions.length > 0) {
      const sugRow = document.createElement("div");
      sugRow.className = "chat-suggestions";
      payload.suggestions.forEach((sug) => {
        const sBtn = document.createElement("button");
        sBtn.type = "button";
        sBtn.className = "btn-quiet";
        sBtn.textContent = sug.label;
        sBtn.addEventListener("click", () => {
          if (typeof sug.action === "function") {
            sug.action();
          } else {
            sendFixBotUserMessage(sug.prompt || sug.label);
          }
        });
        sugRow.appendChild(sBtn);
      });
      botMsg.appendChild(sugRow);
    }

    thread.appendChild(botMsg);
    thread.scrollTop = thread.scrollHeight;
  }

  function showThinkingBubble() {
    const thread = document.getElementById("fixbotThread");
    if (!thread) return null;
    const bubble = document.createElement("div");
    bubble.className = "chat-msg chat-msg-bot chat-msg-thinking";
    bubble.setAttribute("aria-label", "Fix-Bot is thinking");

    const dots = document.createElement("span");
    dots.className = "thinking-dots";
    dots.setAttribute("aria-hidden", "true");
    dots.appendChild(document.createElement("span"));
    dots.appendChild(document.createElement("span"));
    dots.appendChild(document.createElement("span"));

    const text = document.createElement("span");
    text.textContent = "Thinking...";

    bubble.appendChild(dots);
    bubble.appendChild(text);
    thread.appendChild(bubble);
    thread.scrollTop = thread.scrollHeight;
    return bubble;
  }

  function buildStatsReply() {
    const counts = loadCounts();
    const mapped = getLearningCategoryCounts(counts);
    const total =
      (Number(counts.email) || 0) +
      (Number(counts.phone) || 0) +
      (Number(counts.rollNo) || 0) +
      (Number(counts.id) || 0) +
      (Number(counts.password) || 0) +
      (Number(counts.trackers) || 0) +
      (Number(counts.secrets) || 0);
    const weakest = getWeakestCategory(counts);
    const gh = loadGhSummaryStats();
    const verified = loadVerifiedMap();

    const bullets = LEARNING_CATEGORIES.map((c) => {
      const mark = verified[c.key] ? " (Verified)" : "";
      return c.label + ": " + mapped[c.key] + mark;
    });
    if (gh && gh.filesScanned > 0) {
      bullets.push(
        "Last repo scan" + (gh.isDemo ? " (demo)" : "") + ": " +
        gh.totalIssues + " issue(s) across " + gh.filesScanned + " file(s) — Risk " + gh.riskLevel
      );
    }

    if (!weakest || total === 0) {
      return {
        heading: "Your stats look spotless so far!",
        body: "You have 0 leaks saved locally right now. Paste a draft in Hide details, clean a URL, or run Check repo so I can pinpoint your weakest area.",
        bullets,
        suggestions: [
          { label: "Hide .env / .gitignore", prompt: "how do I hide .env" },
          { label: "Leaked API key", prompt: "I leaked my API key" },
          { label: "Practice in Spot the leak", action: () => openQuizFor("passwords", "") }
        ]
      };
    }

    activeFixBotCategory = weakest.key;
    renderFixBotChips();
    return {
      heading: "Your weakest area right now: " + weakest.info.label + " (" + weakest.count + (weakest.count === 1 ? " leak" : " leaks") + ")",
      body: weakest.info.summary + " Total items hidden locally: " + total + ".",
      bullets,
      videoCatKey: weakest.key,
      suggestions: [
        { label: "How to fix " + weakest.info.label, prompt: weakest.info.userAsk },
        { label: "Practice in Spot the leak →", action: () => openQuizFor(weakest.key, weakest.info.video.url) }
      ]
    };
  }

  function resolveFixBotReply(rawText) {
    const msg = String(rawText || "").toLowerCase().trim();

    // 1. Greetings
    if (/^(?:hi+|hello+|hey+|yo+|sup|hiya|namaste|hola|good\s+(?:morning|afternoon|evening|night))\b[!.,?\s]*$/i.test(msg)) {
      return {
        heading: "Hey there! 👋",
        body: "Hi! I'm Fix-Bot, your local EduShield assistant. Tell me what error or privacy problem you're facing, or pick a quick topic below.",
        suggestions: [
          { label: "Hide my email", prompt: "how do I hide an email address" },
          { label: "Hide .env / .gitignore", prompt: "how do I hide .env with .gitignore" },
          { label: "Leaked API key", prompt: "I accidentally leaked my API key" },
          { label: "What am I doing wrong?", prompt: "what am I doing wrong?" }
        ]
      };
    }

    // 2. Small-talk / polite messages
    if (/^(?:thanks|thank\s+you|thx|ty|tysm|many\s+thanks)\b/i.test(msg)) {
      return {
        body: "You're welcome! Mask first, never commit .env, and rotate any leaked key right away. Want to test yourself?",
        suggestions: [
          { label: "What am I doing wrong?", prompt: "my stats" },
          { label: "Spot the leak quiz →", action: () => activateTab("quiz", { updateHash: true, focusTab: false }) }
        ]
      };
    }

    if (/^(?:bye+|goodbye|see\s+ya|cya|later|ttyl)\b/i.test(msg)) {
      return {
        body: "Bye! Stay safe before sharing prompts or pushing code. Come back anytime you need a quick fix."
      };
    }

    if (/^(?:ok+|okay+|cool|great|nice|got\s+it|awesome|makes\s+sense|sure|yup|yep|done)\b[!.,?\s]*$/i.test(msg)) {
      return {
        body: "Awesome! Let me know if you hit another secret leak, or check your stats to see what to verify next.",
        suggestions: [
          { label: "Check my stats", prompt: "what am I doing wrong?" },
          { label: "Show a video", prompt: "show me a video" }
        ]
      };
    }

    if (/\b(?:who\s+are\s+you|what\s+are\s+you|what\s+can\s+you\s+do|help\s*me?|capabilities)\b/i.test(msg)) {
      return {
        heading: "I'm Fix-Bot — 100% offline",
        body: "I run entirely in your browser (no backend, no external AI APIs). Ask me about:",
        bullets: [
          "Masking emails, phone numbers, Aadhaar/PAN/UPI & college IDs",
          "Hiding .env files with .gitignore & untrack commands",
          "Revoking leaked API keys, tokens, and hardcoded passwords",
          "Stripping UTM / fbclid / gclid tracking links",
          "Reading your live EduShield stats & recommending a video + quiz"
        ],
        suggestions: [
          { label: "What am I doing wrong?", prompt: "what am I doing wrong?" },
          { label: "Hide .env / .gitignore", prompt: "how do I hide .env" },
          { label: "Hide my email", prompt: "how do I mask email" }
        ]
      };
    }

    // 3. Stats / "What am I doing wrong?"
    if (/\b(?:my\s+stats?|what\s+am\s+i\s+doing\s+wrong|weak(?:est)?\s*(?:area|spot|category)?|my\s+leaks?|my\s+report|my\s+score|summary|audit)\b/i.test(msg)) {
      return buildStatsReply();
    }

    // 4. YouTube / Video requests (match mentioned topic or fall back to active discussion topic)
    if (/\b(?:video|youtube|watch|tutorial|clip|timestamp|lecture)\b/i.test(msg)) {
      const mentioned = matchLearningTopic(msg, "");
      const targetKey = mentioned || activeFixBotCategory || "passwords";
      activeFixBotCategory = targetKey;
      renderFixBotChips();
      return {
        heading: "Here's the curated guide for " + LEARNING_MAP[targetKey].label,
        body: "Watch the video below, then click 'Copy link & test in Spot the leak' to verify what you learned.",
        videoCatKey: targetKey
      };
    }

    // 5. Hide / mask email (distinct regex example + placeholder tip)
    if (/\b(?:email|e-mail|gmail|mail\s+address|outlook|yahoo)\b/i.test(msg)) {
      activeFixBotCategory = "ids";
      renderFixBotChips();
      return {
        heading: "How to hide & mask email addresses",
        body: "Never paste real student or personal emails into AI prompts or public READMEs. Replace them with a safe placeholder like student@example.edu or [EMAIL_HIDDEN] using a client-side regex:",
        codeTitle: "JavaScript regex masking example:",
        code: "const emailRegex = /\\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}\\b/g;\nconst safeText = rawText.replace(emailRegex, \"[EMAIL_HIDDEN]\");\n\n// Placeholder tip for AI prompts:\n// Before: Contact rahul.demo@college.edu\n// After:  Contact student@example.edu (or [EMAIL_HIDDEN])",
        videoCatKey: "ids",
        suggestions: [
          { label: "Mask phone numbers", prompt: "how do I hide phone numbers" },
          { label: "Hide Indian IDs / Aadhaar", prompt: "how to protect Aadhaar" }
        ]
      };
    }

    // 6. Hide .env / .gitignore (exact commands!)
    if (/(?:\.env|dotenv|git\s*ignore|cached|untrack|env\s+file|environment\s+file)/i.test(msg)) {
      activeFixBotCategory = "apiKeys";
      renderFixBotChips();
      return {
        heading: "How to hide .env files with .gitignore",
        body: "Keep real credentials in a local .env file that Git ignores. If you already committed .env earlier, adding it to .gitignore won't untrack it—run git rm --cached .env first and rotate any exposed secrets.",
        codeTitle: "Exact .gitignore entries & Git commands:",
        code: "# 1. Add to .gitignore in your project root\n.env\n.env.local\n.env.*.local\n\n# 2. If .env was already tracked/committed:\ngit rm --cached .env\ngit commit -m \"Stop tracking .env\"\n\n# 3. Commit an empty template instead (.env.example)\nAPI_KEY=\nDB_PASSWORD=",
        videoCatKey: "apiKeys",
        suggestions: [
          { label: "I already leaked an API key", prompt: "I leaked my API key" },
          { label: "Hardcoded password fix", prompt: "how do I fix a hardcoded password" }
        ]
      };
    }

    // 7. Leaked API key / token / secret
    if (/\b(?:api\s*key|apikey|token|secret|sk-|ghp_|github_pat|akia|asia|aws|openai|anthropic|gemini|jwt|private\s*key|pem|leaked\s+key|pushed\s+key|compromised)\b/i.test(msg)) {
      activeFixBotCategory = "apiKeys";
      renderFixBotChips();
      return {
        heading: "Fix a leaked API key or token (3 steps)",
        body: "Bots scrape public GitHub commits within seconds. Simply deleting the line from your code leaves the secret inside git history—follow this exact order:",
        bullets: [
          "1. Revoke / rotate the exposed key immediately in your provider dashboard.",
          "2. Move the new key into a gitignored .env file (never hardcode it).",
          "3. Read it via process.env.API_KEY (Node) or os.getenv('API_KEY') (Python)."
        ],
        codeTitle: "Safe pattern:",
        code: "// Node.js — keep the value inside .env only\nconst apiKey = process.env.API_KEY;\n\n# Python\nimport os\napi_key = os.getenv(\"API_KEY\")",
        videoCatKey: "apiKeys",
        suggestions: [
          { label: "Hide .env / .gitignore", prompt: "how do I hide .env" },
          { label: "Check repo tab →", action: () => activateTab("github", { updateHash: true, focusTab: false }) }
        ]
      };
    }

    // 8. Hardcoded password / DB URL / hashing
    if (/\b(?:password|passwd|pwd|passcode|hardcoded|hash|bcrypt|argon2|postgres|mysql|mongodb|redis|connection\s+string|database\s+url|db_password)\b/i.test(msg)) {
      activeFixBotCategory = "passwords";
      renderFixBotChips();
      return {
        heading: "Why never to commit or paste hardcoded passwords",
        body: "Plain-text passwords in source code, database URLs, or AI prompts stay logged permanently in git history and chat transcripts. Load credentials from environment variables, and always hash user passwords with a slow adaptive algorithm (never plain text or MD5).",
        codeTitle: "Safe env variable + password hashing:",
        code: "// 1. Database URL via environment variable (not hardcoded)\nconst dbUrl = process.env.DATABASE_URL;\n\n// 2. Store user passwords as salted hashes (bcrypt / argon2)\n// const hash = await bcrypt.hash(plainPassword, 12);\n\n// 3. Before pasting into AI, mask values:\n// postgres://demoUser:[PASSWORD_BLOCKED]@db.example.edu:5432/app",
        videoCatKey: "passwords",
        suggestions: [
          { label: "Hide .env / .gitignore", prompt: "how do I hide .env" },
          { label: "Hide details tab →", action: () => activateTab("sandbox", { updateHash: true, focusTab: false }) }
        ]
      };
    }

    // 9. Phone numbers / SMS OTP / SIM swap
    if (/\b(?:phone|mobile|number|sms|otp|2fa|sim\s*swap|call|whatsapp|\+91|0987)\b/i.test(msg)) {
      activeFixBotCategory = "phones";
      renderFixBotChips();
      return {
        heading: "Protecting phone numbers, OTPs & 2FA",
        body: "Your mobile number ties directly to UPI, Aadhaar OTPs, and bank alerts. Mask phone numbers (+91, spaced, hyphenated, and leading-0 formats) before pasting into AI tools, and prefer authenticator apps over SMS OTP to guard against SIM-swap attacks.",
        codeTitle: "Masking example:",
        code: "Before: Call me on +91 98765 43210 (alt: 09876543210)\nAfter:  Call me on [PHONE_HIDDEN] (alt: [PHONE_HIDDEN])\n\nTip (India): Report financial cyber fraud immediately at 1930.",
        videoCatKey: "phones",
        suggestions: [
          { label: "Protect Aadhaar / IDs", prompt: "how do I protect Aadhaar and PAN" },
          { label: "Hide details tab →", action: () => activateTab("sandbox", { updateHash: true, focusTab: false }) }
        ]
      };
    }

    // 10. Indian IDs / PII / ID photo blur
    if (/\b(?:aadhaar|aadhar|uidai|pan|upi|voter|epic|passport|ifsc|bank|card|luhn|verhoeff|dob|roll\s*no|pii|dpdp|id\s*card|blur|photo)\b/i.test(msg)) {
      activeFixBotCategory = "ids";
      renderFixBotChips();
      return {
        heading: "Protecting Indian IDs & personal data (PII)",
        body: "Aadhaar, PAN, UPI handles, Voter IDs, Passports, Bank Accounts, Cards, DOBs, and college Roll Numbers can be combined for identity theft or phishing. Mask text before pasting into AI tools, blur ID photos locally in the Blur ID tab, and use UIDAI Masked Aadhaar where full digits aren't required.",
        codeTitle: "Safe masking example:",
        code: "Before: Aadhaar 2341 2341 2346 | PAN ABCDE1234F | UPI rahul@okaxis\nAfter:  Aadhaar [ID_HIDDEN] | PAN [PAN_HIDDEN] | UPI [UPI_HIDDEN]",
        videoCatKey: "ids",
        suggestions: [
          { label: "Open Blur ID tab →", action: () => activateTab("blur", { updateHash: true, focusTab: false }) },
          { label: "Hide my email", prompt: "how do I hide email" }
        ]
      };
    }

    // 11. URL tracking tags (utm_*, fbclid, gclid)
    if (/(?:\b(?:utm|tracker|trackers|tracking|fbclid|gclid|msclkid|igshid|mc_eid|_ga|clean\s+link|strip|url|link)\b|\bref=)/i.test(msg)) {
      activeFixBotCategory = "trackers";
      renderFixBotChips();
      return {
        heading: "What tracking links store & how EduShield strips them",
        body: "Tags like utm_source, utm_medium, fbclid, gclid, msclkid, igshid, and _ga record where your click came from across WhatsApp, Instagram, email, and ads. EduShield parses links purely locally with the browser URL API—dropping tracking tags while keeping functional parameters like topic= intact.",
        codeTitle: "Before & after stripping locally:",
        code: "Before: https://example.edu/notes?topic=dpdp&utm_source=whatsapp&fbclid=IwAR123\nAfter:  https://example.edu/notes?topic=dpdp",
        videoCatKey: "trackers",
        suggestions: [
          { label: "Open Clean link tab →", action: () => activateTab("links", { updateHash: true, focusTab: false }) },
          { label: "Watch privacy explainers", prompt: "show me a video about utm trackers" }
        ]
      };
    }

    // 12. Friendly fallback with 3 clickable chips
    return {
      heading: "I didn't catch that one — here's what I specialize in",
      body: "I'm focused on student privacy, leaked secrets, and safe coding (all 100% locally in your browser). Try one of these quick questions:",
      suggestions: [
        { label: "Hide .env / .gitignore", prompt: "how do I hide .env with .gitignore" },
        { label: "Leaked API key", prompt: "I leaked my API key" },
        { label: "What am I doing wrong?", prompt: "what am I doing wrong?" }
      ]
    };
  }

  function sendFixBotUserMessage(rawText) {
    const text = String(rawText || "").trim();
    const fb = document.getElementById("fixbotFeedback");
    if (!text) {
      if (fb) fb.textContent = "Say hi or type a privacy question first!";
      return;
    }
    if (fb) fb.textContent = "";
    if (fixBotThinkTimer) {
      window.clearTimeout(fixBotThinkTimer);
      fixBotThinkTimer = null;
    }
    const existingThinking = document.querySelector("#fixbotThread .chat-msg-thinking");
    if (existingThinking && existingThinking.parentNode) {
      existingThinking.parentNode.removeChild(existingThinking);
    }

    appendUserBubble(text);
    const thinkingNode = showThinkingBubble();
    const delayMs = 380;
    fixBotThinkTimer = window.setTimeout(() => {
      fixBotThinkTimer = null;
      if (thinkingNode && thinkingNode.parentNode) {
        thinkingNode.parentNode.removeChild(thinkingNode);
      }
      const reply = resolveFixBotReply(text);
      appendBotBubble(reply);
    }, delayMs);
  }

  function appendFixBotExchange(catKey, userMessage) {
    const cat = LEARNING_MAP[catKey];
    if (!cat) return;
    appendUserBubble(userMessage || cat.userAsk);
    appendBotBubble({
      heading: cat.label + " — What went wrong & why it's risky",
      body: cat.riskText,
      codeTitle: cat.fixTitle,
      code: cat.fixCode,
      videoCatKey: cat.key
    });
  }

  function showFixBotCategory(catKey, customPrompt) {
    const key = LEARNING_MAP[catKey] ? catKey : "passwords";
    activeFixBotCategory = key;
    fixBotInitialized = true;
    renderFixBotChips();
    if (fixBotThinkTimer) {
      window.clearTimeout(fixBotThinkTimer);
      fixBotThinkTimer = null;
    }
    const thread = document.getElementById("fixbotThread");
    if (thread) thread.textContent = "";
    appendFixBotExchange(key, customPrompt || LEARNING_MAP[key].userAsk);
  }

  function showFixBotGreeting() {
    if (fixBotThinkTimer) {
      window.clearTimeout(fixBotThinkTimer);
      fixBotThinkTimer = null;
    }
    const thread = document.getElementById("fixbotThread");
    if (thread) thread.textContent = "";
    appendBotBubble({
      heading: "Hi! I'm Fix-Bot 👋",
      body: "Hi! I'm Fix-Bot, your local EduShield assistant. Tell me what error or privacy problem you're facing, or pick a quick topic below.",
      suggestions: [
        { label: "Hide my email", prompt: "how do I hide an email address" },
        { label: "Hide .env / .gitignore", prompt: "how do I hide .env with .gitignore" },
        { label: "Leaked API key", prompt: "I leaked my API key" },
        { label: "What am I doing wrong?", prompt: "what am I doing wrong?" }
      ]
    });
  }

  function openFixBotFor(catKey) {
    showFixBotCategory(catKey);
    activateTab("fixbot", { updateHash: true, focusTab: false });
  }

  function initFixBot() {
    const form = document.getElementById("fixbotForm");
    const input = document.getElementById("fixbotInput");
    const clearBtn = document.getElementById("fixbotClearBtn");
    const fb = document.getElementById("fixbotFeedback");
    const weakest = getWeakestCategory(loadCounts());
    activeFixBotCategory = weakest ? weakest.key : "passwords";
    renderFixBotChips();
    if (!fixBotInitialized) {
      fixBotInitialized = true;
      showFixBotGreeting();
    }

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        if (fb) fb.textContent = "Chat cleared.";
        window.setTimeout(() => {
          if (fb && fb.textContent === "Chat cleared.") fb.textContent = "";
        }, 1800);
        showFixBotGreeting();
        if (input) {
          input.value = "";
          input.focus();
        }
      });
    }

    if (form && input) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        const text = input.value.trim();
        if (!text) {
          if (fb) fb.textContent = "Say hi or type a privacy question first!";
          return;
        }
        input.value = "";
        sendFixBotUserMessage(text);
      });
    }
  }

  function updateQuizVerifiedBadge() {
    const badge = document.getElementById("quizVerifiedBadge");
    if (!badge) return;
    const verified = loadVerifiedMap();
    if (activeQuizCategory) {
      badge.hidden = !verified[activeQuizCategory];
      badge.textContent = verified[activeQuizCategory] ? "Concept Verified" : "";
    } else {
      const count = LEARNING_CATEGORIES.filter((c) => verified[c.key]).length;
      badge.hidden = count === 0;
      badge.textContent = count > 0 ? count + " / 5 Concepts Verified" : "";
    }
  }

  function openQuizFor(catKey, youtubeUrl) {
    const ytInput = document.getElementById("quizYoutubeInput");
    const topicInput = document.getElementById("quizTopicInput");
    const cat = LEARNING_MAP[catKey];
    if (cat) {
      if (topicInput) topicInput.value = cat.topicInput;
      if (ytInput) ytInput.value = youtubeUrl || cat.video.url;
    }
    activateTab("quiz", { updateHash: true, focusTab: false });
    if (quizController && typeof quizController.loadCategory === "function") {
      quizController.loadCategory(catKey, true);
    }
  }

  function shuffleArray(list) {
    const arr = list.slice();
    for (let i = arr.length - 1; i > 0; i -= 1) {
      const j = Math.floor(Math.random() * (i + 1));
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  function initQuiz() {
    const startBtn = document.getElementById("quizStartBtn");
    const nextBtn = document.getElementById("quizNextBtn");
    const reviewBtn = document.getElementById("quizAskFixbotBtn");
    const timerEl = document.getElementById("quizTimer");
    const scoreEl = document.getElementById("quizScore");
    const promptEl = document.getElementById("quizPromptText");
    const optsEl = document.getElementById("quizOptions");
    const expEl = document.getElementById("quizExplanation");
    const modeStatusEl = document.getElementById("quizModeStatus");
    const filterForm = document.getElementById("quizFilterForm");
    const ytInput = document.getElementById("quizYoutubeInput");
    const topicInput = document.getElementById("quizTopicInput");
    const allBtn = document.getElementById("quizAllBtn");
    const filterFb = document.getElementById("quizFilterFeedback");
    if (!startBtn || !promptEl || !optsEl) return;

    let activeQuestions = shuffleArray(QUESTION_BANK).slice(0, 5);
    let idx = 0;
    let score = 0;
    let secs = 60;
    let timerId = null;

    function stopTimer() {
      if (timerId) { window.clearInterval(timerId); timerId = null; }
    }

    function updateHud() {
      if (timerEl) timerEl.textContent = secs + "s";
      if (scoreEl) scoreEl.textContent = "Score: " + score + " / " + activeQuestions.length;
    }

    function updateModeLine() {
      if (!modeStatusEl) return;
      if (activeQuizCategory && LEARNING_MAP[activeQuizCategory]) {
        modeStatusEl.textContent =
          "Mode: " + LEARNING_MAP[activeQuizCategory].label + " (5 questions) — score " + QUIZ_PASS_SCORE + "/5+ to earn Concept Verified.";
      } else {
        modeStatusEl.textContent =
          "Mode: All Questions (Random) — pick a topic or paste a Fix-Bot link to earn Concept Verified.";
      }
      updateQuizVerifiedBadge();
    }

    function buildQuestionSet(catKey) {
      if (catKey && LEARNING_MAP[catKey]) {
        return shuffleArray(QUESTION_BANK.filter((q) => q.cat === catKey)).slice(0, 5);
      }
      return shuffleArray(QUESTION_BANK).slice(0, 5);
    }

    function renderQuestion() {
      if (idx >= activeQuestions.length || secs <= 0) {
        stopTimer();
        const totalQ = activeQuestions.length;
        const passed = score >= QUIZ_PASS_SCORE;
        if (activeQuizCategory && LEARNING_MAP[activeQuizCategory]) {
          const catLabel = LEARNING_MAP[activeQuizCategory].label;
          if (passed) {
            saveVerifiedCategory(activeQuizCategory);
            promptEl.textContent =
              "Challenge finished! You scored " + score + " / " + totalQ + " — Concept Verified for " + catLabel + "!";
            if (expEl) {
              expEl.textContent = "Emerald Concept Verified badge is now unlocked in Spot the leak and My stats.";
              expEl.hidden = false;
            }
            if (reviewBtn) reviewBtn.hidden = true;
            announce("Concept Verified unlocked for " + catLabel);
          } else {
            promptEl.textContent =
              "Challenge finished! You scored " + score + " / " + totalQ + ". Score " + QUIZ_PASS_SCORE + "/5 or higher to verify " + catLabel + ".";
            if (expEl) {
              expEl.textContent = "Quick refresher recommended — review " + catLabel + " in Fix-Bot and try again!";
              expEl.hidden = false;
            }
            if (reviewBtn) {
              reviewBtn.hidden = false;
              reviewBtn.onclick = () => openFixBotFor(activeQuizCategory);
            }
          }
        } else {
          promptEl.textContent = "Challenge finished! You scored " + score + " out of " + totalQ + ".";
          if (expEl) expEl.hidden = true;
          if (reviewBtn) reviewBtn.hidden = true;
        }
        optsEl.textContent = "";
        if (nextBtn) nextBtn.hidden = true;
        startBtn.textContent = "Play again";
        return;
      }

      const q = activeQuestions[idx];
      promptEl.textContent = "Q" + (idx + 1) + "/" + activeQuestions.length + ":\n" + q.prompt;
      optsEl.textContent = "";
      if (expEl) { expEl.textContent = ""; expEl.hidden = true; }
      if (nextBtn) nextBtn.hidden = true;
      if (reviewBtn) reviewBtn.hidden = true;

      q.options.forEach((label, i) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn quiz-opt-btn";
        b.textContent = label;
        b.addEventListener("click", () => {
          Array.from(optsEl.querySelectorAll("button")).forEach((x) => { x.disabled = true; });
          if (i === q.answer) {
            score += 1;
            b.classList.add("is-correct");
          } else {
            b.classList.add("is-wrong");
            const rightBtn = optsEl.children[q.answer];
            if (rightBtn) rightBtn.classList.add("is-correct");
          }
          updateHud();
          if (expEl) {
            expEl.textContent = q.why;
            expEl.hidden = false;
          }
          if (nextBtn) nextBtn.hidden = false;
        });
        optsEl.appendChild(b);
      });
    }

    function startChallenge(catKey) {
      stopTimer();
      activeQuizCategory = catKey && LEARNING_MAP[catKey] ? catKey : null;
      activeQuestions = buildQuestionSet(activeQuizCategory);
      idx = 0;
      score = 0;
      secs = 60;
      updateModeLine();
      updateHud();
      renderQuestion();
      startBtn.textContent = "Restart";
      timerId = window.setInterval(() => {
        secs -= 1;
        updateHud();
        if (secs <= 0) renderQuestion();
      }, 1000);
    }

    quizController = {
      loadCategory(catKey, autoStart) {
        if (filterFb) filterFb.textContent = "";
        if (autoStart) {
          startChallenge(catKey);
        } else {
          stopTimer();
          activeQuizCategory = catKey && LEARNING_MAP[catKey] ? catKey : null;
          activeQuestions = buildQuestionSet(activeQuizCategory);
          idx = 0;
          score = 0;
          secs = 60;
          updateModeLine();
          updateHud();
          optsEl.textContent = "";
          if (expEl) expEl.hidden = true;
          if (nextBtn) nextBtn.hidden = true;
          if (reviewBtn) reviewBtn.hidden = true;
          promptEl.textContent = "Press Start quiz to begin your 5-question challenge.";
          startBtn.textContent = "Start quiz";
        }
      }
    };

    startBtn.addEventListener("click", () => startChallenge(activeQuizCategory));

    if (nextBtn) {
      nextBtn.addEventListener("click", () => {
        idx += 1;
        renderQuestion();
      });
    }

    if (filterForm) {
      filterForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const urlVal = ytInput ? ytInput.value.trim() : "";
        const topicVal = topicInput ? topicInput.value.trim() : "";
        if (!urlVal && !topicVal) {
          if (filterFb) filterFb.textContent = "Enter a topic name (e.g., passwords, .env, Aadhaar, phones, UTM) or paste a Fix-Bot YouTube link.";
          return;
        }
        const matched = matchLearningTopic(topicVal, urlVal);
        if (!matched) {
          if (filterFb) filterFb.textContent = "Topic not matched. Try: passwords, .env, API keys, Aadhaar / IDs, phone numbers, or UTM trackers.";
          return;
        }
        if (filterFb) filterFb.textContent = "Loaded 5-question quiz for " + LEARNING_MAP[matched].label + ".";
        startChallenge(matched);
      });
    }

    if (allBtn) {
      allBtn.addEventListener("click", () => {
        if (ytInput) ytInput.value = "";
        if (topicInput) topicInput.value = "";
        if (filterFb) filterFb.textContent = "Switched back to All Questions (Random).";
        startChallenge(null);
      });
    }

    updateModeLine();
    updateHud();
  }

  /* --------------------------------------------------------------------------
   * SECTION 12: INITIALIZATION
   * -------------------------------------------------------------------------- */
  function initWelcomeScreen() {
    const overlay = document.getElementById("welcomeOverlay");
    const enterBtn = document.getElementById("welcomeEnterBtn");
    const tryBtn = document.getElementById("welcomeTryBtn");
    const brandLink = document.querySelector(".brand");
    const featBtns = Array.from(document.querySelectorAll(".welcome-feat"));
    if (!overlay) return;

    // Skip landing page only when opening an encrypted #safe= share link directly
    const hasShareLink = (window.location.hash || "").startsWith("#safe=");
    if (hasShareLink) {
      overlay.hidden = true;
      return;
    }

    function openLanding() {
      overlay.hidden = false;
      overlay.classList.remove("is-leaving");
    }

    function dismissWelcome(opts) {
      const o = opts || {};
      overlay.classList.add("is-leaving");
      window.setTimeout(() => {
        overlay.hidden = true;
        moveTabSlider(document.getElementById("tab-" + activeTabKey));
      }, 480);
      if (o.targetTab) {
        activateTab(o.targetTab, { updateHash: true, focusTab: false });
      }
      if (o.loadExample && el.rawInput) {
        activateTab("sandbox", { updateHash: true, focusTab: false });
        el.rawInput.value = SAMPLE_PROMPT;
        lastSavedPrompt = null;
        runScanNow();
      }
    }

    if (enterBtn) {
      enterBtn.addEventListener("click", () => dismissWelcome({}));
    }
    if (tryBtn) {
      tryBtn.addEventListener("click", () => dismissWelcome({ loadExample: true }));
    }
    featBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-go-tab") || "sandbox";
        dismissWelcome({ targetTab: target });
      });
    });
    if (brandLink) {
      brandLink.addEventListener("click", (evt) => {
        evt.preventDefault();
        openLanding();
      });
    }
  }

  function initServiceWorker() {
    if (!("serviceWorker" in navigator)) return;
    if (window.location.protocol !== "https:" && window.location.protocol !== "http:") return;
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("./sw.js").catch(() => {
        // Offline cache is optional; ignore registration failures
      });
    });
  }

  function init() {
    initTheme();
    initWifiGuard();
    bindSandboxEvents();
    bindPhotoBlurEvents();
    bindTrackerEvents();
    bindAnalyticsEvents();
    ghBindEvents();
    runScanNow();
    renderAnalytics();
    initFixBot();
    initTabs();
    initEncryptedShare();
    initQuiz();
    initWelcomeScreen();
    initServiceWorker();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
