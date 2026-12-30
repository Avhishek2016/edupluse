/**
 * EduShield - Dashboard Logic (app.js)
 * 100% Client-Side | Zero Server Calls | Stores Only Integer Leak Counts
 */

const STORAGE_KEY = "edushield_leak_counts";

// DOM Elements
const rawInput = document.getElementById("rawInput");
const sanitizedOutput = document.getElementById("sanitizedOutput");
const cleanedBadge = document.getElementById("cleanedBadge");
const riskLabel = document.getElementById("riskLabel");
const meterFill = document.getElementById("meterFill");
const riskSummary = document.getElementById("riskSummary");

const loadSampleBtn = document.getElementById("loadSampleBtn");
const copySafeBtn = document.getElementById("copySafeBtn");
const logStatsBtn = document.getElementById("logStatsBtn");
const resetStatsBtn = document.getElementById("resetStatsBtn");

// Canvas Elements (ID Photo Local Blur)
const idPhotoInput = document.getElementById("idPhotoInput");
const blurBtn = document.getElementById("blurBtn");
const idCanvas = document.getElementById("idCanvas");
const canvasPlaceholder = document.getElementById("canvasPlaceholder");
const ctx = idCanvas.getContext("2d");

let latestResult = EduShieldEngine.scanAndMask("");
let loadedImage = null;

// ---------------- 1. LIVE SAFE-AI SANDBOX ----------------

// Highlights masked tokens with color-coded pill badges
function formatWithTokenBadges(text) {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replaceAll("[EMAIL_HIDDEN]", '<span class="token token-email">[EMAIL_HIDDEN]</span>')
    .replaceAll("[PHONE_HIDDEN]", '<span class="token token-phone">[PHONE_HIDDEN]</span>')
    .replaceAll("[ROLL_NO_HIDDEN]", '<span class="token token-roll">[ROLL_NO_HIDDEN]</span>')
    .replaceAll("[ID_HIDDEN]", '<span class="token token-id">[ID_HIDDEN]</span>')
    .replaceAll("[PASSWORD_BLOCKED]", '<span class="token token-password">[PASSWORD_BLOCKED]</span>');
}

function runLiveScan() {
  const text = rawInput.value;
  latestResult = EduShieldEngine.scanAndMask(text);

  if (!text.trim()) {
    sanitizedOutput.textContent = "Your masked, safe prompt will appear here automatically as you type...";
    cleanedBadge.textContent = "Waiting for input";
    riskLabel.textContent = "LOW RISK";
    riskLabel.className = "risk-low";
    meterFill.style.width = "5%";
    meterFill.style.background = "#10B981";
    riskSummary.textContent = "0 leaks detected in current prompt.";
    return;
  }

  sanitizedOutput.innerHTML = formatWithTokenBadges(latestResult.cleanedText);
  cleanedBadge.textContent =
    latestResult.totalLeaks > 0
      ? `Cleaned (${latestResult.totalLeaks} masked)`
      : "Clean — No PII found";

  // Update Threat Risk Meter
  if (latestResult.riskLevel === "HIGH") {
    riskLabel.textContent = "HIGH RISK DETECTED";
    riskLabel.className = "risk-high";
    meterFill.style.width = "92%";
    meterFill.style.background = "#EF4444";
  } else if (latestResult.riskLevel === "MEDIUM") {
    riskLabel.textContent = "MEDIUM RISK";
    riskLabel.className = "risk-medium";
    meterFill.style.width = "55%";
    meterFill.style.background = "#F59E0B";
  } else {
    riskLabel.textContent = "LOW RISK (SAFE)";
    riskLabel.className = "risk-low";
    meterFill.style.width = "12%";
    meterFill.style.background = "#10B981";
  }

  riskSummary.textContent =
    latestResult.findings.length > 0
      ? `Detected: ${latestResult.findings.join(", ")}.`
      : "No sensitive patterns found.";
}

rawInput.addEventListener("input", runLiveScan);

// Pre-fills a realistic Indian student prompt for fast live demos
loadSampleBtn.addEventListener("click", () => {
  rawInput.value =
    "Hi, I am a CSE student (Roll No: 23B81A0501). My phone is +91 98765 43210 and my email is rahul.s@college.edu. My portal password: studentPass#2026. Can you help me debug my Java assignment?";
  runLiveScan();
});

copySafeBtn.addEventListener("click", () => {
  if (!latestResult.cleanedText) return;
  navigator.clipboard.writeText(latestResult.cleanedText);
  copySafeBtn.textContent = "Copied Safe Prompt!";
  setTimeout(() => {
    copySafeBtn.textContent = "Copy Sanitized Prompt";
  }, 1500);
});

// ---------------- 2. LOCAL ID PHOTO BLUR (CANVAS API) ----------------

idPhotoInput.addEventListener("change", (event) => {
  const file = event.target.files[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onload = (e) => {
    const img = new Image();
    img.onload = () => {
      loadedImage = img;
      ctx.filter = "none";
      ctx.clearRect(0, 0, idCanvas.width, idCanvas.height);
      ctx.drawImage(img, 0, 0, idCanvas.width, idCanvas.height);
      canvasPlaceholder.style.display = "none";
      blurBtn.disabled = false;
    };
    img.src = e.target.result;
  };
  reader.readAsDataURL(file);
});

blurBtn.addEventListener("click", () => {
  if (!loadedImage) return;
  ctx.clearRect(0, 0, idCanvas.width, idCanvas.height);
  ctx.filter = "blur(12px)";
  ctx.drawImage(loadedImage, 0, 0, idCanvas.width, idCanvas.height);
  ctx.filter = "none";
});

// ---------------- 3. ANONYMIZED LOCAL ANALYTICS (CHART.JS) ----------------

function getStoredCounts() {
  const defaults = { emails: 0, phones: 0, rollNos: 0, govIds: 0, passwords: 0 };
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? { ...defaults, ...JSON.parse(raw) } : defaults;
  } catch {
    return defaults;
  }
}

function saveCounts(counts) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(counts));
}

const barCtx = document.getElementById("barChart").getContext("2d");
const doughnutCtx = document.getElementById("doughnutChart").getContext("2d");

const labels = ["Emails", "Phones (+91)", "Roll Numbers", "ID Patterns", "Passwords/Keys"];
const colors = ["#0D9488", "#2563EB", "#10B981", "#F59E0B", "#EF4444"];

const barChart = new Chart(barCtx, {
  type: "bar",
  data: {
    labels,
    datasets: [{ label: "Leaks Prevented", data: [0, 0, 0, 0, 0], backgroundColor: colors, borderRadius: 6 }]
  },
  options: {
    indexAxis: "y",
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: { x: { beginAtZero: true, ticks: { precision: 0 } } }
  }
});

const doughnutChart = new Chart(doughnutCtx, {
  type: "doughnut",
  data: {
    labels,
    datasets: [{ data: [0, 0, 0, 0, 0], backgroundColor: colors, borderWidth: 1 }]
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { position: "bottom", labels: { boxWidth: 12, font: { size: 11 } } } }
  }
});

function refreshCharts() {
  const c = getStoredCounts();
  const dataArray = [c.emails, c.phones, c.rollNos, c.govIds, c.passwords];
  barChart.data.datasets[0].data = dataArray;
  doughnutChart.data.datasets[0].data = dataArray;
  barChart.update();
  doughnutChart.update();
}

logStatsBtn.addEventListener("click", () => {
  if (latestResult.totalLeaks === 0) return;
  const current = getStoredCounts();
  const updated = {
    emails: current.emails + latestResult.counts.emails,
    phones: current.phones + latestResult.counts.phones,
    rollNos: current.rollNos + latestResult.counts.rollNos,
    govIds: current.govIds + latestResult.counts.govIds,
    passwords: current.passwords + latestResult.counts.passwords
  };
  saveCounts(updated);
  refreshCharts();
});

resetStatsBtn.addEventListener("click", () => {
  saveCounts({ emails: 0, phones: 0, rollNos: 0, govIds: 0, passwords: 0 });
  refreshCharts();
});

// Initialize charts on page load
refreshCharts();
