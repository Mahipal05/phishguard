const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("url") || "";
const reasons = JSON.parse(params.get("reasons") || "[]");
document.getElementById("target").textContent = "Blocked URL: " + targetUrl;
const ul = document.getElementById("reasons");
reasons.forEach((r) => { const li = document.createElement("li"); li.textContent = r; ul.appendChild(li); });
document.getElementById("back").onclick = () => history.back();
document.getElementById("proceed").onclick = () => { window.location.href = targetUrl; };
document.getElementById("report").onclick = () => {
  chrome.runtime.sendMessage({ action: "reportFp", url: targetUrl }, () => {
    document.getElementById("status").textContent = "False-positive report sent to your IT admin console.";
  });
};
