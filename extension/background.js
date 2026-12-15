
const BACKEND_URL = "http://127.0.0.1:5000";

const pendingChecks = new Map();
const completedChecks = new Map();

const CACHE_DURATION = 5 * 60 * 1000; // 5 minutes

chrome.runtime.onInstalled.addListener(() => {
  console.log("Chrome Security Guard installed successfully!");
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.action !== "CHECK_WEBSITE") {
    return;
  }

  if (typeof message.url !== "string") {
    sendResponse({
      status: "error",
      message: "A valid website URL is required."
    });
    return;
  }

  checkWebsite(message.url)
    .then(sendResponse)
    .catch(error => {
      console.error("CSG check failed:", error);

      sendResponse({
        status: "error",
        message: error.message || "Website check failed."
      });
    });

  return true;
});

async function checkWebsite(rawUrl) {
  let parsedUrl;

  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new Error("The supplied URL is invalid.");
  }

  if (!["http:", "https:"].includes(parsedUrl.protocol)) {
    throw new Error("Only HTTP and HTTPS websites can be checked.");
  }

  const url = parsedUrl.href;
  const now = Date.now();

  // Step 1: Reuse a recent completed result.
  const cached = completedChecks.get(url);

  if (cached && now - cached.time < CACHE_DURATION) {
    console.log("CSG: Using cached website report:", url);
    return cached.result;
  }

  // Step 2: Avoid duplicate requests for the same URL.
  if (pendingChecks.has(url)) {
    console.log("CSG: Reusing an in-progress request:", url);
    return pendingChecks.get(url);
  }

  // Step 3: Request a report from the Flask backend.
  const request = fetchWebsiteReport(url)
    .then(result => {
      // Cache successful responses only.
      if (result && result.reputation &&
          result.reputation.status !== "error") {
        completedChecks.set(url, {
          result,
          time: Date.now()
        });
      }

      return result;
    })
    .finally(() => {
      pendingChecks.delete(url);
    });

  pendingChecks.set(url, request);

  return request;
}

async function fetchWebsiteReport(url) {
  const endpoint =
    `${BACKEND_URL}/check?url=${encodeURIComponent(url)}`;

  const controller = new AbortController();

  const timeoutId = setTimeout(() => {
    controller.abort();
  }, 20000);

  try {
    const response = await fetch(endpoint, {
      method: "GET",
      signal: controller.signal
    });

    if (!response.ok) {
      throw new Error(
        `Backend returned HTTP ${response.status}.`
      );
    }

    const result = await response.json();

    if (!result || typeof result !== "object") {
      throw new Error("Invalid response from the backend.");
    }

    console.log("CSG: Website report received:", result);

    return result;

  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error(
        "The website check timed out. Please try again."
      );
    }

    throw error;

  } finally {
    clearTimeout(timeoutId);
  }
}
