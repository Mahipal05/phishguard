const DEFAULT_API = "http://localhost:8000";
const DEFAULT_KEY = "phishguard-demo-key-2027";

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.action === "checkUrl") {
    chrome.storage.sync.get({ apiUrl: DEFAULT_API, apiKey: DEFAULT_KEY }, async (cfg) => {
      try {
        const res = await fetch(`${cfg.apiUrl}/api/v1/check`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-API-Key": cfg.apiKey },
          body: JSON.stringify({ url: msg.url, username: "chrome-staff" })
        });
        sendResponse(await res.json());
      } catch (err) {
        sendResponse({ verdict: "safe", reasons: [] });
      }
    });
    return true;
  }
  if (msg.action === "reportFp") {
    chrome.storage.sync.get({ apiUrl: DEFAULT_API, apiKey: DEFAULT_KEY }, async (cfg) => {
      await fetch(`${cfg.apiUrl}/api/v1/report`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": cfg.apiKey },
        body: JSON.stringify({ url: msg.url, username: "chrome-staff", note: msg.note || "Reported from warning page" })
      });
      sendResponse({ ok: true });
    });
    return true;
  }
});
