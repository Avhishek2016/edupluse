/**
 * EduShield: Extension Popup Logic (extension/popup.js)
 * 100% local — safe DOM rendering, zero innerHTML, integer-only stats.
 * Tabs: Sanitizer | Links | ID Blur | Stats
 */
(function () {
  "use strict";

  const ENABLED_KEY = "edushield_enabled";
  const COUNTS_KEY = "edushield_ext_counts";

  const SAMPLE_PROMPT =
    "Hi! I am a CSE student (Roll No 23B81A0501). My phone is +91 9876543210, email rahul.sharma@college.edu, ID 4321 8765 1234, and password is Rahul@1234.";

  const SAMPLE_URL =
    "https://example.edu/ai-notes?topic=dpdp-act&utm_source=whatsapp&fbclid=IwAR123abc&gclid=Cj0KCQ&_ga=2.12345&ref=classgroup";

  const TRACKER_KEYS = new Set([
    "fbclid",
    "gclid",
    "msclkid",
    "igshid",
    "mc_eid",
    "_ga",
    "ref"
  ]);

  const TOKEN_META = (window.EduShieldEngine && window.EduShieldEngine.TOKEN_META) || {};
  const TOKEN_LIST = (window.EduShieldEngine && window.EduShieldEngine.ALL_TOKENS) || [];
  const TOKEN_SPLIT_RE = TOKEN_LIST.length
    ? new RegExp("(" + TOKEN_LIST.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")")
    : /(\[PASSWORD_BLOCKED\])/;

  const el = {
    guardToggle: document.getElementById("guardToggle"),
    guardLabel: document.getElementById("guardLabel"),
    tabs: Array.from(document.querySelectorAll(".tab")),
    panels: {
      sanitizer: document.getElementById("panel-sanitizer"),
      links: document.getElementById("panel-links"),
      blur: document.getElementById("panel-blur"),
      stats: document.getElementById("panel-stats")
    },

    // Sanitizer
    popupInput: document.getElementById("popupInput"),
    samplePromptBtn: document.getElementById("samplePromptBtn"),
    outputWrap: document.getElementById("outputWrap"),
    popupOutput: document.getElementById("popupOutput"),
    findingsText: document.getElementById("findingsText"),
    riskBadge: document.getElementById("riskBadge"),
    copyBtn: document.getElementById("copyBtn"),
    clearBtn: document.getElementById("clearBtn"),
    feedback: document.getElementById("feedback"),

    // Links
    linkInput: document.getElementById("linkInput"),
    sampleUrlBtn: document.getElementById("sampleUrlBtn"),
    cleanLinkBtn: document.getElementById("cleanLinkBtn"),
    clearLinkBtn: document.getElementById("clearLinkBtn"),
    linkError: document.getElementById("linkError"),
    linkResult: document.getElementById("linkResult"),
    linkCountBadge: document.getElementById("linkCountBadge"),
    linkRemovedKeys: document.getElementById("linkRemovedKeys"),
    cleanedUrlBox: document.getElementById("cleanedUrlBox"),
    copyUrlBtn: document.getElementById("copyUrlBtn"),
    linkFeedback: document.getElementById("linkFeedback"),

    // ID Photo Blur
    idPhotoInput: document.getElementById("idPhotoInput"),
    photoStatus: document.getElementById("photoStatus"),
    photoError: document.getElementById("photoError"),
    idCanvas: document.getElementById("idCanvas"),
    canvasPlaceholder: document.getElementById("canvasPlaceholder"),
    downloadBlurBtn: document.getElementById("downloadBlurBtn"),
    clearPhotoBtn: document.getElementById("clearPhotoBtn"),

    // Stats
    resetBtn: document.getElementById("resetBtn"),
    statsFeedback: document.getElementById("statsFeedback"),
    statEmails: document.getElementById("statEmails"),
    statPhones: document.getElementById("statPhones"),
    statRollNos: document.getElementById("statRollNos"),
    statIds: document.getElementById("statIds"),
    statPasswords: document.getElementById("statPasswords"),
    statTrackers: document.getElementById("statTrackers"),
    statTotal: document.getElementById("statTotal")
  };

  let lastResult = window.EduShieldEngine.scanAndMask("");
  let lastCleanedUrl = "";
  let currentObjectUrl = null;
  let memoryCounts = { emails: 0, phones: 0, rollNos: 0, govIds: 0, passwords: 0, trackers: 0 };

  function setTempFeedback(node, msg) {
    if (!node) return;
    node.textContent = msg;
    window.setTimeout(() => {
      if (node.textContent === msg) node.textContent = "";
    }, 2200);
  }

  function hasChromeStorage() {
    return Boolean(window.chrome && chrome.storage && chrome.storage.local);
  }

  function renderStats(counts) {
    const c = counts || memoryCounts;
    const vals = {
      emails: Number(c.emails) || 0,
      phones: Number(c.phones) || 0,
      rollNos: Number(c.rollNos) || 0,
      govIds: Number(c.govIds) || 0,
      passwords: Number(c.passwords) || 0,
      trackers: Number(c.trackers) || 0
    };
    memoryCounts = vals;
    el.statEmails.textContent = String(vals.emails);
    el.statPhones.textContent = String(vals.phones);
    el.statRollNos.textContent = String(vals.rollNos);
    el.statIds.textContent = String(vals.govIds);
    el.statPasswords.textContent = String(vals.passwords);
    el.statTrackers.textContent = String(vals.trackers);
    el.statTotal.textContent = String(
      vals.emails + vals.phones + vals.rollNos + vals.govIds + vals.passwords + vals.trackers
    );
  }

  function addCounts(delta) {
    const next = {
      emails: memoryCounts.emails + (delta.emails || 0),
      phones: memoryCounts.phones + (delta.phones || 0),
      rollNos: memoryCounts.rollNos + (delta.rollNos || 0),
      govIds: memoryCounts.govIds + (delta.govIds || 0),
      passwords: memoryCounts.passwords + (delta.passwords || 0),
      trackers: memoryCounts.trackers + (delta.trackers || 0)
    };
    renderStats(next);
    if (hasChromeStorage()) {
      chrome.storage.local.set({ [COUNTS_KEY]: next });
    }
  }

  function updateToggleLabel(enabled) {
    el.guardLabel.textContent = enabled ? "ON" : "OFF";
    el.guardLabel.style.color = enabled ? "#34D399" : "#94A3B8";
  }

  function activateTab(key) {
    el.tabs.forEach((btn) => {
      const active = btn.getAttribute("data-tab") === key;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    Object.keys(el.panels).forEach((name) => {
      const panel = el.panels[name];
      if (!panel) return;
      const active = name === key;
      panel.hidden = !active;
      panel.classList.toggle("is-active", active);
    });
  }

  /* ---------- Tab 1: Quick Sanitizer ---------- */
  function renderTokens(target, text) {
    target.textContent = "";
    const fragment = document.createDocumentFragment();
    text.split(TOKEN_SPLIT_RE).forEach((part) => {
      if (!part) return;
      const meta = TOKEN_META[part];
      if (meta && meta.chipClass) {
        const span = document.createElement("span");
        span.className = "token " + meta.chipClass;
        span.textContent = part;
        fragment.appendChild(span);
      } else {
        fragment.appendChild(document.createTextNode(part));
      }
    });
    target.appendChild(fragment);
  }

  function runScan() {
    const raw = el.popupInput.value;
    lastResult = window.EduShieldEngine.scanAndMask(raw);

    el.riskBadge.classList.remove("badge-low", "badge-medium", "badge-high");
    el.riskBadge.classList.add(
      lastResult.riskLevel === "HIGH"
        ? "badge-high"
        : lastResult.riskLevel === "MEDIUM"
          ? "badge-medium"
          : "badge-low"
    );
    el.riskBadge.textContent = lastResult.riskLevel;

    if (!raw.trim()) {
      el.outputWrap.hidden = true;
      el.copyBtn.disabled = true;
      return;
    }

    el.outputWrap.hidden = false;
    el.copyBtn.disabled = false;
    el.findingsText.textContent =
      lastResult.totalLeaks > 0 ? lastResult.findings.join(" \u00B7 ") : "No leaks found";
    renderTokens(el.popupOutput, lastResult.cleanedText);
  }

  /* ---------- Tab 2: URL Tracker Stripper ---------- */
  function isTrackerParam(name) {
    const k = String(name).toLowerCase();
    return k.startsWith("utm_") || TRACKER_KEYS.has(k);
  }

  function cleanUrl() {
    el.linkError.hidden = true;
    const raw = el.linkInput.value.trim();
    if (!raw) {
      el.linkResult.hidden = true;
      el.linkError.textContent = "Please paste a URL first.";
      el.linkError.hidden = false;
      return;
    }

    let parsed;
    try {
      const candidate = /^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(raw) ? raw : "https://" + raw;
      parsed = new URL(candidate);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("bad protocol");
      }
      if (!parsed.hostname || (!parsed.hostname.includes(".") && parsed.hostname !== "localhost")) {
        throw new Error("bad hostname");
      }
    } catch (_err) {
      el.linkResult.hidden = true;
      el.linkError.textContent = "Enter a valid http:// or https:// URL.";
      el.linkError.hidden = false;
      return;
    }

    const removed = [];
    const kept = new URLSearchParams();
    parsed.searchParams.forEach((value, key) => {
      if (isTrackerParam(key)) {
        removed.push(key);
      } else {
        kept.append(key, value);
      }
    });

    const qs = kept.toString();
    parsed.search = qs ? "?" + qs : "";
    lastCleanedUrl = parsed.toString();

    el.cleanedUrlBox.textContent = lastCleanedUrl;
    el.linkCountBadge.textContent =
      removed.length + (removed.length === 1 ? " tracker removed" : " trackers removed");
    el.linkRemovedKeys.textContent =
      removed.length > 0 ? Array.from(new Set(removed)).join(", ") : "Already clean";
    el.linkResult.hidden = false;

    if (removed.length > 0) {
      addCounts({ trackers: removed.length });
    }
  }

  /* ---------- Tab 3: Local ID Photo Blur ---------- */
  function revokePhotoUrl() {
    if (currentObjectUrl) {
      try {
        URL.revokeObjectURL(currentObjectUrl);
      } catch (_err) {
        // Ignore
      }
      currentObjectUrl = null;
    }
  }

  function resetPhoto() {
    revokePhotoUrl();
    el.idPhotoInput.value = "";
    const ctx = el.idCanvas.getContext("2d");
    if (ctx) ctx.clearRect(0, 0, el.idCanvas.width, el.idCanvas.height);
    el.idCanvas.width = 320;
    el.idCanvas.height = 160;
    el.canvasPlaceholder.hidden = false;
    el.downloadBlurBtn.disabled = true;
    el.clearPhotoBtn.disabled = true;
    el.photoStatus.textContent = "No image";
    el.photoError.hidden = true;
  }

  function blurImageToCanvas(img) {
    const ctx = el.idCanvas.getContext("2d");
    if (!ctx) return false;
    const maxW = 360;
    const maxH = 220;
    const scale = Math.min(1, maxW / (img.naturalWidth || 320), maxH / (img.naturalHeight || 160));
    const w = Math.max(1, Math.round((img.naturalWidth || 320) * scale));
    const h = Math.max(1, Math.round((img.naturalHeight || 160) * scale));
    el.idCanvas.width = w;
    el.idCanvas.height = h;
    ctx.clearRect(0, 0, w, h);

    if (typeof ctx.filter === "string") {
      ctx.filter = "blur(10px)";
      ctx.drawImage(img, 0, 0, w, h);
      ctx.filter = "none";
    } else {
      const off = document.createElement("canvas");
      off.width = Math.max(8, Math.round(w * 0.08));
      off.height = Math.max(8, Math.round(h * 0.08));
      const offCtx = off.getContext("2d");
      if (offCtx) {
        offCtx.drawImage(img, 0, 0, off.width, off.height);
        ctx.drawImage(off, 0, 0, w, h);
      } else {
        ctx.drawImage(img, 0, 0, w, h);
      }
    }
    return true;
  }

  /* ---------- Event Wiring ---------- */
  el.tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      activateTab(btn.getAttribute("data-tab") || "sanitizer");
    });
  });

  el.guardToggle.addEventListener("change", () => {
    const enabled = el.guardToggle.checked;
    updateToggleLabel(enabled);
    if (hasChromeStorage()) {
      chrome.storage.local.set({ [ENABLED_KEY]: enabled });
    }
  });

  // Sanitizer events
  el.popupInput.addEventListener("input", runScan);
  el.samplePromptBtn.addEventListener("click", () => {
    el.popupInput.value = SAMPLE_PROMPT;
    runScan();
  });
  el.copyBtn.addEventListener("click", async () => {
    if (!lastResult.cleanedText) return;
    try {
      await navigator.clipboard.writeText(lastResult.cleanedText);
      if (lastResult.totalLeaks > 0) addCounts(lastResult.counts);
      setTempFeedback(el.feedback, "Sanitized prompt copied!");
    } catch (_err) {
      setTempFeedback(el.feedback, "Select the safe prompt and copy manually.");
    }
  });
  el.clearBtn.addEventListener("click", () => {
    el.popupInput.value = "";
    runScan();
    el.popupInput.focus();
  });

  // Link Stripper events
  el.sampleUrlBtn.addEventListener("click", () => {
    el.linkInput.value = SAMPLE_URL;
    el.linkError.hidden = true;
    cleanUrl();
  });
  el.cleanLinkBtn.addEventListener("click", cleanUrl);
  el.clearLinkBtn.addEventListener("click", () => {
    el.linkInput.value = "";
    el.linkResult.hidden = true;
    el.linkError.hidden = true;
    lastCleanedUrl = "";
  });
  el.copyUrlBtn.addEventListener("click", async () => {
    if (!lastCleanedUrl) return;
    try {
      await navigator.clipboard.writeText(lastCleanedUrl);
      setTempFeedback(el.linkFeedback, "Clean link copied!");
    } catch (_err) {
      setTempFeedback(el.linkFeedback, "Copy failed — select manually.");
    }
  });

  // ID Blur events
  el.idPhotoInput.addEventListener("change", () => {
    const file = el.idPhotoInput.files && el.idPhotoInput.files[0];
    if (!file) return;
    if (!file.type || !file.type.startsWith("image/")) {
      resetPhoto();
      el.photoError.textContent = "Please choose a valid image file.";
      el.photoError.hidden = false;
      return;
    }
    revokePhotoUrl();
    currentObjectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      if (blurImageToCanvas(img)) {
        el.canvasPlaceholder.hidden = true;
        el.downloadBlurBtn.disabled = false;
        el.clearPhotoBtn.disabled = false;
        el.photoStatus.textContent = "Blurred locally";
        el.photoError.hidden = true;
      }
      revokePhotoUrl();
    };
    img.onerror = () => {
      resetPhoto();
      el.photoError.textContent = "Could not load that image.";
      el.photoError.hidden = false;
    };
    img.src = currentObjectUrl;
  });

  el.downloadBlurBtn.addEventListener("click", () => {
    try {
      const link = document.createElement("a");
      link.href = el.idCanvas.toDataURL("image/png");
      link.download = "edushield-blurred-id.png";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    } catch (_err) {
      el.photoError.textContent = "Could not export blurred image.";
      el.photoError.hidden = false;
    }
  });
  el.clearPhotoBtn.addEventListener("click", resetPhoto);

  // Stats events
  el.resetBtn.addEventListener("click", () => {
    const zero = { emails: 0, phones: 0, rollNos: 0, govIds: 0, passwords: 0, trackers: 0 };
    renderStats(zero);
    if (hasChromeStorage()) {
      chrome.storage.local.set({ [COUNTS_KEY]: zero });
    }
    setTempFeedback(el.statsFeedback, "Extension counts reset to 0.");
  });

  // Init
  if (hasChromeStorage()) {
    chrome.storage.local.get({ [ENABLED_KEY]: true, [COUNTS_KEY]: memoryCounts }, (items) => {
      const enabled = Boolean(items[ENABLED_KEY]);
      el.guardToggle.checked = enabled;
      updateToggleLabel(enabled);
      renderStats(items[COUNTS_KEY]);
    });
  } else {
    updateToggleLabel(true);
    renderStats(memoryCounts);
  }
  runScan();
})();
