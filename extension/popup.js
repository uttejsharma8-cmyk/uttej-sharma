
const checkButton = document.getElementById("check-button");
const statusElement = document.getElementById("status");
const statusCard = document.getElementById("status-card");
const statusIcon = document.getElementById("status-icon");
const siteUrlElement = document.getElementById("site-url");
const messageElement = document.getElementById("message");

const maliciousElement = document.getElementById("malicious");
const suspiciousElement = document.getElementById("suspicious");
const harmlessElement = document.getElementById("harmless");

const historyContainer = document.getElementById("scan-history");
const clearHistoryButton = document.getElementById("clear-history");

checkButton.addEventListener("click", checkCurrentWebsite);
clearHistoryButton.addEventListener("click", clearHistory);

renderHistory();
renderStatistics();

async function checkCurrentWebsite() {
  checkButton.disabled = true;
  checkButton.innerHTML = "<span>↻</span> Checking website...";
  messageElement.textContent = "Contacting the security backend...";

  try {
    const tabs = await chrome.tabs.query({
      active: true,
      currentWindow: true
    });

    const tab = tabs[0];

    if (!tab || !tab.url) {
      throw new Error("Could not find the current website.");
    }

    const url = new URL(tab.url);

    if (!["http:", "https:"].includes(url.protocol)) {
      throw new Error(
        "Open an HTTP or HTTPS website before checking."
      );
    }

    siteUrlElement.textContent = url.href;
    statusElement.textContent = "Checking...";
    statusIcon.textContent = "⏳";

    const result = await chrome.runtime.sendMessage({
      action: "CHECK_WEBSITE",
      url: url.href
    });

    if (
      !result ||
      result.status === "error" ||
      !result.reputation ||
      result.reputation.status === "error"
    ) {
      throw new Error(
        result?.message || "The website check failed."
      );
    }

    const reputation = result.reputation;

    const malicious = Number(reputation.malicious) || 0;
    const suspicious = Number(reputation.suspicious) || 0;
    const harmless = Number(reputation.harmless) || 0;

    let status;

    if (reputation.status === "checked" && malicious > 0) {
      status = "Malicious detections reported";
    } else if (reputation.status === "checked" && suspicious > 0) {
      status = "Suspicious activity reported";
    } else if (reputation.status === "checked") {
      status = "No malicious detections reported";
    } else if (reputation.status === "not_found") {
      status = "No existing VirusTotal report";
    } else {
      status = "Reputation not verified";
    }

    statusElement.textContent = status;
    siteUrlElement.textContent = result.url || url.href;

    maliciousElement.textContent =
      reputation.status === "checked" ? malicious : "—";

    suspiciousElement.textContent =
      reputation.status === "checked" ? suspicious : "—";

    harmlessElement.textContent =
      reputation.status === "checked" ? harmless : "—";

    updateStatusStyle(reputation.status, malicious, suspicious);

    const warnings = Array.isArray(result.warnings)
      ? result.warnings
      : [];

    messageElement.textContent = [
      ...warnings,
      reputation.message || result.message || ""
    ].filter(Boolean).join(" ");

    const savedScan = {
      url: result.url || url.href,
      status,
      malicious,
      suspicious,
      harmless,
      time: Date.now()
    };

    const data = await chrome.storage.local.get({
      scanHistory: []
    });

    const history = Array.isArray(data.scanHistory)
      ? data.scanHistory
      : [];

    history.unshift(savedScan);

    await chrome.storage.local.set({
      scanHistory: history.slice(0, 10)
    });

    await renderHistory();
    await renderStatistics();

  } catch (error) {
    statusElement.textContent = "Check unsuccessful";
    statusIcon.textContent = "⚠️";
    siteUrlElement.textContent = "Unable to verify this website.";
    messageElement.textContent = error.message;

    maliciousElement.textContent = "—";
    suspiciousElement.textContent = "—";
    harmlessElement.textContent = "—";

    statusCard.style.background =
      "linear-gradient(135deg, #92400e, #d97706)";

  } finally {
    checkButton.disabled = false;
    checkButton.innerHTML = "<span>↻</span> Check Current Website";
  }
}

function updateStatusStyle(reputationStatus, malicious, suspicious) {
  if (reputationStatus !== "checked") {
    statusCard.style.background =
      "linear-gradient(135deg, #475569, #64748b)";
    statusIcon.textContent = "❔";
    return;
  }

  if (malicious > 0) {
    statusCard.style.background =
      "linear-gradient(135deg, #991b1b, #dc2626)";
    statusIcon.textContent = "🚨";
  } else if (suspicious > 0) {
    statusCard.style.background =
      "linear-gradient(135deg, #92400e, #d97706)";
    statusIcon.textContent = "⚠️";
  } else {
    statusCard.style.background =
      "linear-gradient(135deg, #166534, #22c55e)";
    statusIcon.textContent = "✓";
  }
}

async function renderHistory() {
  const data = await chrome.storage.local.get({
    scanHistory: []
  });

  const history = Array.isArray(data.scanHistory)
    ? data.scanHistory
    : [];

  historyContainer.replaceChildren();

  if (history.length === 0) {
    const emptyMessage = document.createElement("p");
    emptyMessage.className = "empty-history";
    emptyMessage.textContent = "No scans saved yet.";
    historyContainer.appendChild(emptyMessage);
    return;
  }

  history.forEach(scan => {
    const item = document.createElement("div");
    item.className = "history-item";

    const url = document.createElement("div");
    url.className = "history-url";
    url.textContent = scan.url || "Unknown URL";

    const status = document.createElement("div");
    status.className = "history-status";
    status.textContent =
      `${scan.status || "Unknown"} | ` +
      `Malicious: ${Number(scan.malicious) || 0} | ` +
      `Suspicious: ${Number(scan.suspicious) || 0} | ` +
      `Harmless: ${Number(scan.harmless) || 0}`;

    const time = document.createElement("div");
    time.className = "history-time";
    time.textContent = scan.time
      ? new Date(scan.time).toLocaleString()
      : "Time unavailable";

    item.append(url, status, time);
    historyContainer.appendChild(item);
  });
}

async function renderStatistics() {
  const data = await chrome.storage.local.get({
    scanHistory: []
  });

  const history = Array.isArray(data.scanHistory)
    ? data.scanHistory
    : [];

  const total = history.length;

  const maliciousCount = history.filter(scan =>
    scan.status === "Malicious detections reported"
  ).length;

  const suspiciousCount = history.filter(scan =>
    scan.status === "Suspicious activity reported"
  ).length;

  const cleanCount = history.filter(scan =>
    scan.status === "No malicious detections reported" &&
    Number(scan.malicious) === 0 &&
    Number(scan.suspicious) === 0
  ).length;

  document.getElementById("total-scans").textContent = total;
  document.getElementById("malicious-scans").textContent =
    maliciousCount;
  document.getElementById("suspicious-scans").textContent =
    suspiciousCount;
  document.getElementById("clean-scans").textContent = cleanCount;
}

async function clearHistory() {
  const confirmed = confirm(
    "Are you sure you want to clear all scan history?"
  );

  if (!confirmed) {
    return;
  }

  await chrome.storage.local.set({
    scanHistory: []
  });

  await renderHistory();
  await renderStatistics();

  messageElement.textContent = "Scan history cleared.";
}
