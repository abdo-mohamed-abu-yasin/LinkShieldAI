// Dashboard data is loaded from the authenticated user's Supabase rows.
async function updateDashboard() {
  try {
    const { data, error } = await LSAuth.client.from("scan_history").select("url,prediction,risk,created_at").order("created_at", { ascending: false }).limit(1000);
    if (error) throw error;
    const history = data || [];
    const total = history.length;
    const legitimate = history.filter(x => x.prediction === "Legitimate").length;
    const phishing = history.filter(x => x.prediction === "Phishing").length;
    document.getElementById("totalScans").textContent = total;
    document.getElementById("legitimateScans").textContent = legitimate;
    document.getElementById("phishingScans").textContent = phishing;
    document.getElementById("phishingRate").textContent = (total ? (phishing / total * 100).toFixed(1) : "0") + "%";
    displayRecentScans(history);
  } catch (error) {
    const target = document.getElementById("recentScans");
    if (target) target.textContent = "Could not load dashboard data: " + error.message;
  }
}
function displayRecentScans(history) {
  const target = document.getElementById("recentScans");
  target.replaceChildren();
  if (!history.length) { target.textContent = "No recent scans available."; return; }
  history.slice(0, 5).forEach(scan => {
    const card = document.createElement("div");
    card.className = "recent-scan-card " + (scan.prediction === "Phishing" ? "phishing-card" : "legitimate-card");
    const title = document.createElement("h3"); title.textContent = scan.prediction;
    const url = document.createElement("p"); url.textContent = scan.url;
    const risk = document.createElement("p"); risk.textContent = "Risk: " + scan.risk;
    const date = document.createElement("p"); date.textContent = new Date(scan.created_at).toLocaleString();
    card.append(title, url, risk, date); target.appendChild(card);
  });
}
updateDashboard();
