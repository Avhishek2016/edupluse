/**
 * ============================================================================
 * EduShield: Shared Zero-Server Privacy Engine (engine.js)
 * ============================================================================
 * Canonical single-pass, span-based detection engine used identically by:
 *   - Web App (index.html + app.js)
 *   - Chrome MV3 Extension (extension/content.js + extension/popup.js)
 *
 * Keep root engine.js and extension/engine.js byte-for-byte identical.
 *
 * Features:
 *   - 1:1 Devanagari digit normalization (preserves exact string indices)
 *   - Luhn checksum validation for payment cards (runs before 12-digit IDs)
 *   - Verhoeff checksum + context check for Indian Aadhaar numbers
 *   - Value-only masking for passwords, passcodes, and URL credentials
 *   - Context-aware detection for DOB, Voter ID, Passport, IFSC, Bank Account
 *   - Single-pass overlap resolver so no partial fragments remain
 * ============================================================================
 */
(function (globalScope) {
  "use strict";

  /* --------------------------------------------------------------------------
   * 1. DIGIT NORMALIZATION & CHECKSUM VALIDATORS
   * -------------------------------------------------------------------------- */
  function normalizeDevanagariDigits(text) {
    return String(text || "").replace(/[\u0966-\u096F]/g, function (ch) {
      return String(ch.charCodeAt(0) - 0x0966);
    });
  }

  function stripSeparators(val) {
    return String(val || "").replace(/[\s-]/g, "");
  }

  function luhnCheck(numStr) {
    var digits = stripSeparators(numStr);
    if (!/^\d{13,19}$/.test(digits)) return false;
    var sum = 0;
    var shouldDouble = false;
    for (var i = digits.length - 1; i >= 0; i -= 1) {
      var d = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  // Standard Verhoeff dihedral group D5 tables for Aadhaar validation
  var VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
  ];

  var VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
  ];

  function verhoeffCheck(numStr) {
    var digits = stripSeparators(numStr);
    if (!/^\d{12}$/.test(digits)) return false;
    var c = 0;
    for (var i = 0; i < digits.length; i += 1) {
      var d = digits.charCodeAt(digits.length - 1 - i) - 48;
      c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]];
    }
    return c === 0;
  }

  function hasContextBefore(normText, index, contextRegex, windowSize) {
    var start = Math.max(0, index - (windowSize || 40));
    return contextRegex.test(normText.slice(start, index));
  }

  function isPlaceholderValue(val) {
    var cleaned = String(val || "").trim().replace(/^['"]|['"]$/g, "");
    if (!cleaned) return true;
    if (/^(?:your[_-]?key|placeholder|changeme|change_me|example|xxxx+|\*{4,})$/i.test(cleaned)) {
      return true;
    }
    if (/^(?:process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i.test(cleaned)) {
      return true;
    }
    if (/^<[^<>]+>$/.test(cleaned) || /^\$\{[^{}]+\}$/.test(cleaned)) {
      return true;
    }
    return false;
  }

  /* --------------------------------------------------------------------------
   * 2. TOKEN METADATA & UPI HANDLES
   * -------------------------------------------------------------------------- */
  var TOKEN_META = {
    "[PRIVATE_KEY_HIDDEN]": { key: "secrets", countKey: "passwords", label: "Private Key", chipClass: "token-password", isHighRisk: true },
    "[API_KEY_HIDDEN]": { key: "secrets", countKey: "passwords", label: "API Key", chipClass: "token-password", isHighRisk: true },
    "[PASSWORD_BLOCKED]": { key: "password", countKey: "passwords", label: "Password", chipClass: "token-password", isHighRisk: true },
    "[CARD_HIDDEN]": { key: "id", countKey: "govIds", label: "Card", chipClass: "token-password", isHighRisk: true },
    "[BANK_ACCT_HIDDEN]": { key: "id", countKey: "govIds", label: "Bank Acct", chipClass: "token-password", isHighRisk: true },
    "[PASSPORT_HIDDEN]": { key: "id", countKey: "govIds", label: "Passport", chipClass: "token-id", isHighRisk: true },
    "[EMAIL_HIDDEN]": { key: "email", countKey: "emails", label: "Email", chipClass: "token-email", isHighRisk: false },
    "[UPI_HIDDEN]": { key: "id", countKey: "govIds", label: "UPI ID", chipClass: "token-id", isHighRisk: false },
    "[PAN_HIDDEN]": { key: "id", countKey: "govIds", label: "PAN", chipClass: "token-id", isHighRisk: false },
    "[VOTER_ID_HIDDEN]": { key: "id", countKey: "govIds", label: "Voter ID", chipClass: "token-id", isHighRisk: false },
    "[IFSC_HIDDEN]": { key: "id", countKey: "govIds", label: "IFSC", chipClass: "token-id", isHighRisk: false },
    "[ID_HIDDEN]": { key: "id", countKey: "govIds", label: "Aadhaar/ID", chipClass: "token-id", isHighRisk: false },
    "[PHONE_HIDDEN]": { key: "phone", countKey: "phones", label: "Phone", chipClass: "token-phone", isHighRisk: false },
    "[DOB_HIDDEN]": { key: "id", countKey: "govIds", label: "DOB", chipClass: "token-id", isHighRisk: false },
    "[ROLL_NO_HIDDEN]": { key: "rollNo", countKey: "rollNos", label: "Roll No", chipClass: "token-roll", isHighRisk: false }
  };

  var ALL_TOKENS = Object.keys(TOKEN_META);
  var UPI_HANDLES = [
    "ybl", "ibl", "axl", "okaxis", "okhdfcbank", "okicici", "oksbi", "paytm", "upi",
    "icici", "apl", "fbl", "axisbank", "sbi", "hdfcbank", "kotak", "indus", "freecharge",
    "airtel", "jio", "postbank", "barodampay", "federal", "rbl", "hsbc", "citi",
    "yesbank", "pnb", "cnrb", "unionbank", "idfcbank", "mahb", "slice", "fam",
    "jupiter", "niyo", "cred", "mbk", "naviaxis", "pingpay", "waaxis", "wahdfcbank",
    "waicici", "wasbi", "ptyes", "ptaxis", "pthdfc", "ptsbi", "payzapp", "yapl"
  ].join("|");

  /* --------------------------------------------------------------------------
   * 3. CANDIDATE MATCH COLLECTION (SPAN-BASED, PRIORITY ORDERED)
   * -------------------------------------------------------------------------- */
  function collectAllMatches(normText) {
    var candidates = [];

    function pushMatch(start, end, token, priority) {
      if (start < 0 || end <= start || end > normText.length) return;
      var meta = TOKEN_META[token];
      candidates.push({
        start: start,
        end: end,
        token: token,
        priority: priority,
        length: end - start,
        key: meta.key,
        countKey: meta.countKey,
        label: meta.label,
        isHighRisk: meta.isHighRisk
      });
    }

    function forEachRegex(re, cb) {
      re.lastIndex = 0;
      var m;
      while ((m = re.exec(normText)) !== null) {
        cb(m);
        if (m[0].length === 0) re.lastIndex += 1;
      }
    }

    // P1: PEM Private Key blocks (multi-line or single header)
    forEachRegex(
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|$)/g,
      function (m) {
        pushMatch(m.index, m.index + m[0].length, "[PRIVATE_KEY_HIDDEN]", 1);
      }
    );

    // P2: Credentials inside connection URLs (mask ONLY the password segment)
    forEachRegex(
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|ftps?):\/\/([^:\s/@]*):([^@\s/]+)@/gi,
      function (m) {
        var pwStart = m.index + m[0].length - 1 - m[2].length;
        var pwEnd = pwStart + m[2].length;
        if (!isPlaceholderValue(m[2])) {
          pushMatch(pwStart, pwEnd, "[PASSWORD_BLOCKED]", 2);
        }
      }
    );

    // P3: API Keys & Tokens (OpenAI, Anthropic, GitHub classic & fine-grained, Google, AWS AKIA/ASIA, JWT)
    var secretRegexes = [
      /\bsk-proj-[A-Za-z0-9_-]{16,}\b/g,
      /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
      /\bsk-[A-Za-z0-9_-]{20,}\b/g,
      /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
      /\bgh[posu]_[A-Za-z0-9]{30,}\b/g,
      /\bAIza[0-9A-Za-z_-]{35}\b/g,
      /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
    ];
    secretRegexes.forEach(function (re) {
      forEachRegex(re, function (m) {
        pushMatch(m.index, m.index + m[0].length, "[API_KEY_HIDDEN]", 3);
      });
    });

    // P4: Passwords, DB_PASSWORD=X, pwd, passcode (mask ONLY the value, keep "is" / ":" / "=")
    // Handles: "my password is X", "DB_PASSWORD=X", "pwd: X", "passcode = X"
    forEachRegex(
      /(\b[A-Za-z0-9_]*(?:password|passwd|passcode|pwd)\s*(?:is\b|[:=])\s*['"]?)([^\s'"`,;]+)/gi,
      function (m) {
        var prefix = m[1];
        var val = m[2];
        if (!val || val.length < 2) return;
        // Skip common English words following "is" when no punctuation/digit is present
        if (/\bis\s*$/i.test(prefix) && /^(?:not|the|a|an|too|very|strong|weak|required|missing|empty|wrong|incorrect|reset|expired|changed|hidden|secret|safe|stored|hashed|encrypted|compromised|leaked)$/i.test(val)) {
          return;
        }
        if (isPlaceholderValue(val)) return;
        var valStart = m.index + prefix.length;
        var valEnd = valStart + val.length;
        pushMatch(valStart, valEnd, "[PASSWORD_BLOCKED]", 4);
      }
    );

    // P5: Payment Cards (13-19 digits, spaced or hyphenated, MUST pass Luhn) — before Aadhaar!
    forEachRegex(/\b\d(?:[\s-]?\d){12,18}\b/g, function (m) {
      var digitsOnly = stripSeparators(m[0]);
      if (digitsOnly.length >= 13 && digitsOnly.length <= 19 && luhnCheck(digitsOnly)) {
        pushMatch(m.index, m.index + m[0].length, "[CARD_HIDDEN]", 5);
      }
    });

    // P6: Email addresses
    forEachRegex(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g, function (m) {
      pushMatch(m.index, m.index + m[0].length, "[EMAIL_HIDDEN]", 6);
    });

    // P7: Indian UPI IDs (after Email so domain.tld stays Email)
    var upiRe = new RegExp("\\b[a-zA-Z0-9._-]{2,}@(?:" + UPI_HANDLES + ")\\b", "gi");
    forEachRegex(upiRe, function (m) {
      pushMatch(m.index, m.index + m[0].length, "[UPI_HIDDEN]", 7);
    });

    // P8: Indian PAN Card (uppercase always; lowercase only with PAN context)
    var panCtx = /\b(?:pan(?:\s*(?:no|number|card|id))?|tax\s*id|permanent\s*account)\b[:\s-]*/i;
    forEachRegex(/\b[A-Za-z]{5}\d{4}[A-Za-z]\b/g, function (m) {
      var isUpper = /^[A-Z]{5}\d{4}[A-Z]$/.test(m[0]);
      if (isUpper || hasContextBefore(normText, m.index, panCtx, 32)) {
        pushMatch(m.index, m.index + m[0].length, "[PAN_HIDDEN]", 8);
      }
    });

    // P9: Indian Passport (context-aware to avoid false positives on short codes)
    var passportCtx = /\b(?:passport(?:\s*(?:no|number|id))?)\b[:\s-]*/i;
    forEachRegex(/\b[A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9]\b/g, function (m) {
      if (hasContextBefore(normText, m.index, passportCtx, 32)) {
        pushMatch(m.index, m.index + m[0].length, "[PASSPORT_HIDDEN]", 9);
      }
    });

    // P10: Voter ID / EPIC (3 letters + 7 digits; uppercase always, lowercase with context)
    var voterCtx = /\b(?:voter(?:\s*id)?|epic(?:\s*(?:no|number))?|elector(?:'s)?\s*(?:id|card))\b[:\s-]*/i;
    forEachRegex(/\b[A-Za-z]{3}\d{7}\b/g, function (m) {
      var isUpper = /^[A-Z]{3}\d{7}$/.test(m[0]);
      if (isUpper || hasContextBefore(normText, m.index, voterCtx, 32)) {
        pushMatch(m.index, m.index + m[0].length, "[VOTER_ID_HIDDEN]", 10);
      }
    });

    // P11: IFSC Code (4 letters + '0' + 6 alphanumeric; uppercase always, lowercase with context)
    var ifscCtx = /\b(?:ifsc(?:\s*(?:code|no))?|bank\s*code)\b[:\s-]*/i;
    forEachRegex(/\b[A-Za-z]{4}0[A-Za-z0-9]{6}\b/g, function (m) {
      var isUpper = /^[A-Z]{4}0[A-Z0-9]{6}$/.test(m[0]);
      if (isUpper || hasContextBefore(normText, m.index, ifscCtx, 28)) {
        pushMatch(m.index, m.index + m[0].length, "[IFSC_HIDDEN]", 11);
      }
    });

    // P12: Aadhaar 12-digit ID (plain, spaced, or hyphenated, Devanagari supported)
    // Mask if Verhoeff passes OR if Aadhaar context is present near it.
    var aadhaarCtx = /\b(?:aadhaar|aadhar|adhaar|uidai|uid)(?:\s*(?:no|number|card|id))?\b[:\s-]*/i;
    forEachRegex(/(?<!\d)(\d{4}[\s-]?\d{4}[\s-]?\d{4})(?!\d)/g, function (m) {
      var rawVal = m[1];
      var validVerhoeff = verhoeffCheck(rawVal);
      var hasCtx = hasContextBefore(normText, m.index, aadhaarCtx, 36);
      if (validVerhoeff || hasCtx) {
        pushMatch(m.index, m.index + rawVal.length, "[ID_HIDDEN]", 12);
      }
    });

    // P13: Bank Account Number (context-aware: 9-18 digits)
    var bankCtx = /\b(?:a\/c|acct|acc|account|bank\s*(?:a\/c|acct|account|no|number)|savings?\s*(?:a\/c|account)|current\s*(?:a\/c|account))(?:\s*(?:no|number|#))?\b[:\s-]*/i;
    forEachRegex(/(?<!\d)(\d{9,18})(?!\d)/g, function (m) {
      if (hasContextBefore(normText, m.index, bankCtx, 36)) {
        pushMatch(m.index, m.index + m[1].length, "[BANK_ACCT_HIDDEN]", 13);
      }
    });

    // P14: Indian Phone Numbers (+91 optional, spaced/hyphenated e.g. +91 98765 43210, 98765-43210)
    forEachRegex(/(?<!\d)((?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}|(?:\+91[\s-]?)?[6-9]\d{9})(?!\d)/g, function (m) {
      pushMatch(m.index, m.index + m[1].length, "[PHONE_HIDDEN]", 14);
    });

    // P15: Date of Birth (context-aware so plain years / project dates aren't masked)
    var dobCtx = /\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|birth\s*date|birthday|born(?:\s+on)?)\b[:\s-]*/i;
    forEachRegex(
      /\b(?:\d{1,2}[\/\-.]\d{1,2}[\/\-.](?:19|20)\d{2}|(?:19|20)\d{2}[\/\-.]\d{1,2}[\/\-.]\d{1,2}|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\s+(?:19|20)\d{2})\b/gi,
      function (m) {
        if (hasContextBefore(normText, m.index, dobCtx, 28)) {
          pushMatch(m.index, m.index + m[0].length, "[DOB_HIDDEN]", 15);
        }
      }
    );

    // P16: College Roll Number (e.g., 23B81A0501)
    forEachRegex(/\b\d{2}[A-Za-z]\d{2}[A-Za-z]\d{4}\b/g, function (m) {
      pushMatch(m.index, m.index + m[0].length, "[ROLL_NO_HIDDEN]", 16);
    });

    return candidates;
  }

  /* --------------------------------------------------------------------------
   * 4. OVERLAP RESOLVER & PUBLIC API
   * -------------------------------------------------------------------------- */
  function resolveOverlaps(candidates) {
    // Higher priority first (smaller number), then longer span, then earlier start
    candidates.sort(function (a, b) {
      if (a.priority !== b.priority) return a.priority - b.priority;
      if (a.length !== b.length) return b.length - a.length;
      return a.start - b.start;
    });

    var accepted = [];
    for (var i = 0; i < candidates.length; i += 1) {
      var cand = candidates[i];
      var overlaps = false;
      for (var j = 0; j < accepted.length; j += 1) {
        var acc = accepted[j];
        if (cand.start < acc.end && cand.end > acc.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        accepted.push(cand);
      }
    }

    accepted.sort(function (a, b) {
      return a.start - b.start;
    });
    return accepted;
  }

  function scanAndMask(inputText) {
    var raw = typeof inputText === "string" ? inputText : "";
    var pluralCounts = { emails: 0, phones: 0, rollNos: 0, govIds: 0, passwords: 0 };
    var singularCounts = { email: 0, phone: 0, rollNo: 0, id: 0, password: 0, secrets: 0 };

    if (!raw.trim()) {
      return {
        raw: raw,
        sanitized: "",
        cleanedText: "",
        counts: pluralCounts,
        singularCounts: singularCounts,
        totalFindings: 0,
        totalLeaks: 0,
        findings: [],
        matches: [],
        riskLevel: "LOW"
      };
    }

    var normText = normalizeDevanagariDigits(raw);
    var resolved = resolveOverlaps(collectAllMatches(normText));

    // Reconstruct output in a single forward pass
    var out = [];
    var cursor = 0;
    var labelCounts = Object.create(null);
    var labelOrder = [];
    var highRiskHit = false;

    for (var i = 0; i < resolved.length; i += 1) {
      var m = resolved[i];
      out.push(raw.slice(cursor, m.start));
      out.push(m.token);
      cursor = m.end;

      pluralCounts[m.countKey] += 1;
      singularCounts[m.key] += 1;
      if (m.isHighRisk) highRiskHit = true;

      if (!labelCounts[m.label]) {
        labelCounts[m.label] = 0;
        labelOrder.push(m.label);
      }
      labelCounts[m.label] += 1;
    }
    out.push(raw.slice(cursor));

    var sanitized = out.join("");
    var total = resolved.length;
    var findings = labelOrder.map(function (lbl) {
      return lbl + ": " + labelCounts[lbl];
    });

    var riskLevel = "LOW";
    if (total >= 3 || highRiskHit) {
      riskLevel = "HIGH";
    } else if (total >= 1) {
      riskLevel = "MEDIUM";
    }

    return {
      raw: raw,
      sanitized: sanitized,
      cleanedText: sanitized,
      counts: pluralCounts,
      singularCounts: singularCounts,
      totalFindings: total,
      totalLeaks: total,
      findings: findings,
      matches: resolved,
      riskLevel: riskLevel
    };
  }

  globalScope.EduShieldEngine = {
    TOKEN_META: TOKEN_META,
    ALL_TOKENS: ALL_TOKENS,
    normalizeDevanagariDigits: normalizeDevanagariDigits,
    luhnCheck: luhnCheck,
    verhoeffCheck: verhoeffCheck,
    scanAndMask: scanAndMask
  };
})(typeof window !== "undefined" ? window : globalThis);
