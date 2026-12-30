# EduShield — Classroom AI Privacy Guard

A **100% client-side, zero-server** privacy toolkit that protects students and educators from accidentally leaking personal data, financial handles, passwords, and API keys when using AI tools.

## Key Features

### Web App (`index.html`)
1. **Live Safe-AI Sandbox** — Masks sensitive data locally as you type (with safe DOM token chips, no `innerHTML`) and scores risk as `LOW`, `MEDIUM`, or `HIGH`.
2. **ID Photo Local Blur** — Blurs student ID cards/photos inside browser memory via HTML5 `<canvas>` (with a pixel-blur fallback) and exports a blurred PNG.
3. **URL Tracker Link Stripper** — Removes `utm_*`, `fbclid`, `gclid`, `msclkid`, `igshid`, `mc_eid`, `_ga`, and `ref` parameters locally.
4. **GitHub Repo Privacy & Secret Scanner** — Scans up to 12 public text/code files client-side (plus an offline demo sample) with masked before/after diffs and a remediation checklist.
5. **Analytics & 5-Pillar Protection** — Tracks **only integer counts** in `localStorage` (`edushield_counts`) with Chart.js visualizations and an offline CSS-bar fallback.

### Chrome Extension (`extension/`)
- **Manifest V3** with minimal permissions (`storage` only).
- **Auto-Paste Guard** (`extension/content.js`) — Automatically masks sensitive text before pasting into ChatGPT, Claude, Gemini, Copilot, Perplexity, DeepSeek, and Poe.
- **4-Tab Popup** (`extension/popup.html`) — Sanitizer, Links, ID Blur, and Stats with an ON/OFF toggle and blocked-item counters.

## What EduShield Detects
- **API Keys & Tokens** (`sk-...`, `ghp_...`, `AKIA...`) → `[API_KEY_HIDDEN]`
- **Passwords** (`password is / : / = ...`) → `[PASSWORD_BLOCKED]`
- **Email Addresses** → `[EMAIL_HIDDEN]`
- **UPI IDs** (`@ybl`, `@okaxis`, `@okhdfcbank`, `@okicici`, `@oksbi`, `@paytm`, `@upi`, etc.) → `[UPI_HIDDEN]`
- **Indian PAN Cards** (`ABCDE1234F`) → `[PAN_HIDDEN]`
- **12-Digit Aadhaar-style IDs** → `[ID_HIDDEN]`
- **Indian Phone Numbers** (`+91` / 10-digit) → `[PHONE_HIDDEN]`
- **College Roll Numbers** (e.g., `23B81A0501`) → `[ROLL_NO_HIDDEN]`

## Quick Start

### Run the Web App
Open [index.html](index.html) directly in any modern browser (no backend or build step required).

### Run the Engine Test Suite
Open [tests.html](tests.html) directly in a browser to run all synthetic privacy-engine checks locally.

### Load the Chrome Extension
1. Open `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked** and select the `extension/` folder

## Privacy & DPDP Act Alignment
- **Zero-server execution:** Raw text and images never leave the browser.
- **Safe rendering:** All dynamic output uses `createElement` + `textContent` to prevent XSS.
- **Data minimisation:** Only user-resettable integer counts are persisted locally.
