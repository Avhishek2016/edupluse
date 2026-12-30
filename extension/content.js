/**
 * EduShield: Content Script (extension/content.js)
 * Intercepts paste events on supported AI chat sites and masks PII/secrets
 * locally before text enters the prompt box.
 *
 * Fail-closed guarantee: if masking or insertion throws/fails on any rich-text
 * editor, the paste stays BLOCKED and a warning toast is shown — raw text is
 * never allowed through on error.
 */
(function () {
  "use strict";

  const ENABLED_KEY = "edushield_enabled";
  const COUNTS_KEY = "edushield_ext_counts";
  const TOAST_ID = "edushield-ext-toast";

  let isGuardEnabled = true;
  let toastTimer = null;

  function loadEnabledState() {
    try {
      chrome.storage.local.get({ [ENABLED_KEY]: true }, (items) => {
        isGuardEnabled = Boolean(items[ENABLED_KEY]);
      });
    } catch (_err) {
      isGuardEnabled = true;
    }
  }

  function listenForStateChanges() {
    try {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName !== "local") return;
        if (changes[ENABLED_KEY]) {
          isGuardEnabled = Boolean(changes[ENABLED_KEY].newValue);
        }
      });
    } catch (_err) {
      // Ignore outside extension context
    }
  }

  function incrementCounts(delta) {
    try {
      const defaults = { emails: 0, phones: 0, rollNos: 0, govIds: 0, passwords: 0, trackers: 0 };
      chrome.storage.local.get({ [COUNTS_KEY]: defaults }, (items) => {
        const cur = items[COUNTS_KEY] || defaults;
        const next = {
          emails: (Number(cur.emails) || 0) + (delta.emails || 0),
          phones: (Number(cur.phones) || 0) + (delta.phones || 0),
          rollNos: (Number(cur.rollNos) || 0) + (delta.rollNos || 0),
          govIds: (Number(cur.govIds) || 0) + (delta.govIds || 0),
          passwords: (Number(cur.passwords) || 0) + (delta.passwords || 0),
          trackers: Number(cur.trackers) || 0
        };
        chrome.storage.local.set({ [COUNTS_KEY]: next });
      });
    } catch (_err) {
      // Ignore storage errors
    }
  }

  function findEditableElement(node) {
    if (!node) return null;
    const el = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
    if (!el) return null;

    const tag = el.tagName ? el.tagName.toLowerCase() : "";
    if (tag === "textarea") return el;
    if (tag === "input") {
      const type = (el.getAttribute("type") || "text").toLowerCase();
      return type === "text" || type === "search" || type === "url" || type === "email" ? el : null;
    }
    if (el.isContentEditable) {
      return el;
    }
    if (typeof el.closest === "function") {
      const ce = el.closest('[contenteditable="true"], [contenteditable=""], [role="textbox"]');
      if (ce) return ce;
    }
    return null;
  }

  function insertTextSafely(target, text) {
    const tag = target.tagName ? target.tagName.toLowerCase() : "";
    if (tag === "textarea" || tag === "input") {
      const start = typeof target.selectionStart === "number" ? target.selectionStart : target.value.length;
      const end = typeof target.selectionEnd === "number" ? target.selectionEnd : target.value.length;
      if (typeof target.setRangeText === "function") {
        target.setRangeText(text, start, end, "end");
      } else {
        target.value = target.value.slice(0, start) + text + target.value.slice(end);
      }
      target.dispatchEvent(new Event("input", { bubbles: true }));
      target.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    }

    // Rich-text / contenteditable editors (ProseMirror, Lexical, Slate, Quill, etc.)
    try {
      if (typeof target.focus === "function") target.focus();

      // 1. Try modern synthetic paste via DataTransfer on a ClipboardEvent? No, avoid infinite loop.
      // Try execCommand('insertText'), which works cleanly with ProseMirror/Lexical/React editors.
      if (typeof document.execCommand === "function") {
        const beforeText = target.textContent || "";
        const ok = document.execCommand("insertText", false, text);
        const afterText = target.textContent || "";
        if (ok && afterText !== beforeText) {
          return true;
        }
      }

      // 2. Try Selection + Range insertion fallback
      const sel = window.getSelection();
      if (sel && sel.rangeCount > 0) {
        const range = sel.getRangeAt(0);
        if (target.contains(range.commonAncestorContainer)) {
          range.deleteContents();
          const textNode = document.createTextNode(text);
          range.insertNode(textNode);
          range.setStartAfter(textNode);
          range.collapse(true);
          sel.removeAllRanges();
          sel.addRange(range);
          target.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: text }));
          return true;
        }
      }
    } catch (_err) {
      return false;
    }
    return false;
  }

  function showToast(titleText, detailText, isWarning) {
    let toast = document.getElementById(TOAST_ID);
    if (!toast) {
      toast = document.createElement("div");
      toast.id = TOAST_ID;
      toast.setAttribute("role", "status");
      toast.setAttribute("aria-live", "polite");
      Object.assign(toast.style, {
        position: "fixed",
        right: "18px",
        bottom: "18px",
        zIndex: "2147483647",
        maxWidth: "340px",
        padding: "11px 14px",
        borderRadius: "10px",
        background: "#0F172A",
        color: "#F8FAFC",
        border: "1px solid #10B981",
        boxShadow: "0 12px 32px rgba(0, 0, 0, 0.45)",
        fontFamily: 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif',
        fontSize: "13px",
        lineHeight: "1.4"
      });
      document.documentElement.appendChild(toast);
    }

    toast.style.borderColor = isWarning ? "#EF4444" : "#10B981";
    toast.textContent = "";

    const title = document.createElement("div");
    title.style.fontWeight = "700";
    title.style.color = isWarning ? "#FCA5A5" : "#34D399";
    title.textContent = titleText;

    const detail = document.createElement("div");
    detail.style.fontSize = "12px";
    detail.style.color = "#CBD5E1";
    detail.style.marginTop = "2px";
    detail.textContent = detailText;

    toast.appendChild(title);
    toast.appendChild(detail);

    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      if (toast && toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, isWarning ? 6000 : 4000);
  }

  function onPaste(event) {
    if (!isGuardEnabled) return;

    const editable = findEditableElement(event.target);
    if (!editable) return;

    const clipboardData = event.clipboardData || window.clipboardData;
    if (!clipboardData) return;

    let rawText = "";
    try {
      rawText = clipboardData.getData("text/plain");
    } catch (_err) {
      // Fail closed if clipboard cannot be read safely
      event.preventDefault();
      event.stopPropagation();
      showToast(
        "EduShield blocked paste",
        "Could not inspect clipboard text safely. Use the EduShield popup to sanitize first.",
        true
      );
      return;
    }

    if (!rawText) return;

    // Fail closed if engine is unavailable or throws
    let result;
    try {
      if (!window.EduShieldEngine || typeof window.EduShieldEngine.scanAndMask !== "function") {
        throw new Error("Engine unavailable");
      }
      result = window.EduShieldEngine.scanAndMask(rawText);
    } catch (_err) {
      event.preventDefault();
      event.stopPropagation();
      showToast(
        "EduShield blocked paste",
        "Privacy scanner failed to run. Reload the page or sanitize in the EduShield popup.",
        true
      );
      return;
    }

    if (result.totalLeaks === 0) return;

    // Always block the raw paste when leaks were found
    event.preventDefault();
    event.stopPropagation();

    const inserted = insertTextSafely(editable, result.cleanedText);
    if (!inserted) {
      showToast(
        "EduShield blocked unsafe paste (" + result.totalLeaks + " item(s))",
        "Could not auto-insert into this editor. Open the EduShield popup to sanitize & copy safely.",
        true
      );
      return;
    }

    incrementCounts(result.counts);
    showToast(
      "EduShield masked " +
        result.totalLeaks +
        (result.totalLeaks === 1 ? " sensitive item" : " sensitive items"),
      result.findings.join(" \u00B7 "),
      result.riskLevel === "HIGH"
    );
  }

  loadEnabledState();
  listenForStateChanges();
  document.addEventListener("paste", onPaste, true);
})();
