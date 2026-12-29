document.addEventListener("click", (e) => {
  const link = e.target.closest("a[href]");
  if (!link) return;
  const href = link.href;
  if (!href.startsWith("http://") && !href.startsWith("https://")) return;
  e.preventDefault();
  chrome.runtime.sendMessage({ action: "checkUrl", url: href }, (res) => {
    if (!res || res.verdict === "safe") {
      window.location.href = href;
    } else {
      const params = new URLSearchParams({ url: href, reasons: JSON.stringify(res.reasons || []), score: String(res.score || 0) });
      window.location.href = chrome.runtime.getURL("warning.html") + "?" + params.toString();
    }
  });
}, true);
