chrome.storage.sync.get({ apiUrl: "http://localhost:8000", apiKey: "phishguard-demo-key-2027" }, (cfg) => {
  document.getElementById("apiUrl").value = cfg.apiUrl;
  document.getElementById("apiKey").value = cfg.apiKey;
});
document.getElementById("save").onclick = () => {
  chrome.storage.sync.set({
    apiUrl: document.getElementById("apiUrl").value.trim(),
    apiKey: document.getElementById("apiKey").value.trim()
  }, () => { document.getElementById("msg").textContent = "Saved!"; });
};
