
(async function () {
  const existing = document.getElementById("csg-warning");
  if (existing) existing.remove();

  const pageUrl = window.location.href;

  let result;

  try {
    result = await chrome.runtime.sendMessage({
      action: "CHECK_WEBSITE",
      url: pageUrl
    });
  } catch (error) {
    console.error("CSG: Backend communication failed:", error);
    return;
  }

  if (!result || result.status === "error" || !result.reputation) {
    showMessage(
      "WEBSITE NOT VERIFIED",
      "Unable to verify this website. Check whether the Flask backend is running.",
      "#334155",
      "#94a3b8"
    );
    return;
  }

  const reputation = result.reputation;
  const warnings = Array.isArray(result.warnings)
    ? result.warnings
    : [];

  const malicious = Number(reputation.malicious) || 0;
  const suspicious = Number(reputation.suspicious) || 0;
  const harmless = Number(reputation.harmless) || 0;

  let title = "REPUTATION NOT VERIFIED";
  let background = "#334155";
  let borderColor = "#94a3b8";
  let dangerous = false;

  if (reputation.status === "checked" && malicious > 0) {
    title = "MALICIOUS DETECTIONS REPORTED";
    background = "#7f1d1d";
    borderColor = "#ef4444";
    dangerous = true;
  } else if (reputation.status === "checked" && suspicious > 0) {
    title = "SUSPICIOUS ACTIVITY REPORTED";
    background = "#78350f";
    borderColor = "#f59e0b";
  } else if (reputation.status === "not_found") {
    title = "NO EXISTING VIRUSTOTAL REPORT";
  } else if (warnings.length > 0) {
    title = "URL WARNING SIGNS FOUND";
    background = "#78350f";
    borderColor = "#f59e0b";
  } else if (reputation.status === "checked") {
    title = "NO MALICIOUS DETECTIONS REPORTED";
    background = "#14532d";
    borderColor = "#22c55e";
  }

  const banner = document.createElement("div");
  banner.id = "csg-warning";

  Object.assign(banner.style, {
    position: "fixed",
    top: "15px",
    right: "15px",
    zIndex: "2147483647",
    width: "340px",
    maxWidth: "calc(100vw - 40px)",
    maxHeight: "80vh",
    overflowY: "auto",
    boxSizing: "border-box",
    padding: "18px",
    background: background,
    color: "#ffffff",
    border: `2px solid ${borderColor}`,
    borderRadius: "12px",
    boxShadow: "0 4px 18px rgba(0,0,0,0.35)",
    fontFamily: "Arial, sans-serif",
    fontSize: "14px",
    lineHeight: "1.5"
  });

  function addText(text, options = {}) {
    const element = document.createElement("div");
    element.textContent = text;

    if (options.bold) element.style.fontWeight = "bold";
    if (options.marginTop) element.style.marginTop = options.marginTop;
    if (options.fontSize) element.style.fontSize = options.fontSize;
    if (options.breakWord) element.style.overflowWrap = "anywhere";

    banner.appendChild(element);
    return element;
  }

  function addButton(text, onClick, color, textColor) {
    const button = document.createElement("button");
    button.textContent = text;

    Object.assign(button.style, {
      padding: "9px 12px",
      background: color,
      color: textColor,
      border: "none",
      borderRadius: "6px",
      cursor: "pointer",
      fontWeight: "bold",
      fontSize: "13px",
      marginTop: "12px",
      marginRight: "6px"
    });

    button.addEventListener("click", onClick);
    banner.appendChild(button);
  }

  addText("Chrome Security Guard", {
    bold: true,
    fontSize: "18px"
  });

  addText(title, {
    bold: true,
    marginTop: "12px"
  });

  addText(`Checked URL: ${result.url || pageUrl}`, {
    marginTop: "10px",
    breakWord: true
  });

  addText(
    reputation.message ||
    result.message ||
    "No additional reputation details available.",
    { marginTop: "10px" }
  );

  if (reputation.status === "checked") {
    addText(`Malicious: ${malicious}`, { marginTop: "10px" });
    addText(`Suspicious: ${suspicious}`);
    addText(`Harmless: ${harmless}`);
  }

  if (warnings.length > 0) {
    addText("Warning signs:", {
      bold: true,
      marginTop: "12px"
    });

    warnings.forEach(function (warning) {
      addText(`• ${String(warning)}`, { marginTop: "4px" });
    });
  }

  addText(
    "VirusTotal results may be incomplete. A clean or missing report does not guarantee safety.",
    { marginTop: "12px" }
  );

  if (dangerous) {
    addText(
      "Recommended: leave this website and avoid entering passwords or payment details.",
      { bold: true, marginTop: "10px" }
    );

    addButton(
      "Leave Website",
      function () {
        window.location.href = "https://www.google.com/";
      },
      "#ffffff",
      "#7f1d1d"
    );

    addButton(
      "Continue Anyway",
      function () {
        banner.remove();
      },
      "#991b1b",
      "#ffffff"
    );
  } else {
    addButton(
      "Dismiss",
      function () {
        banner.remove();
      },
      "#ffffff",
      "#111827"
    );
  }

  function showMessage(title, message, bg, border) {
    const box = document.createElement("div");
    box.id = "csg-warning";

    Object.assign(box.style, {
      position: "fixed",
      top: "15px",
      right: "15px",
      zIndex: "2147483647",
      maxWidth: "340px",
      padding: "18px",
      background: bg,
      color: "#ffffff",
      border: `2px solid ${border}`,
      borderRadius: "12px",
      fontFamily: "Arial, sans-serif",
      lineHeight: "1.5",
      boxShadow: "0 4px 18px rgba(0,0,0,0.35)"
    });

    const heading = document.createElement("strong");
    heading.textContent = title;

    const detail = document.createElement("p");
    detail.textContent = message;

    const close = document.createElement("button");
    close.textContent = "Dismiss";
    close.addEventListener("click", () => box.remove());

    box.append(heading, detail, close);

    if (document.body) {
      document.body.appendChild(box);
    }
  }

  if (document.body) {
    document.body.appendChild(banner);
  }
})();
