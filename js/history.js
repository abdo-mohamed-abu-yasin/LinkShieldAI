// Scan history is stored in Supabase and protected by Row Level Security.
const historyContainer = document.getElementById("historyContainer");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");
const historySearch = document.getElementById("historySearch");
const historyFilter = document.getElementById("historyFilter");
let cachedHistory = [];

async function getScanHistory() {
  if (!window.LSAuth?.configured) throw new Error("Supabase is not configured.");
  const { data, error } = await LSAuth.client.from("scan_history").select("id,url,prediction,risk,confidence,phishing_probability,legitimate_probability,created_at").order("created_at", { ascending: false }).limit(100);
  if (error) throw error;
  return data.map(row => ({ id: row.id, url: row.url, prediction: row.prediction, risk: row.risk, confidence: row.confidence, phishingProbability: row.phishing_probability, legitimateProbability: row.legitimate_probability, date: new Date(row.created_at).toLocaleString() }));
}

async function saveScan(result) {
  if (!window.LSAuth?.configured) throw new Error("Supabase is not configured.");
  const { data: { user }, error: userError } = await LSAuth.client.auth.getUser();
  if (userError || !user) throw new Error("Please log in before saving a scan.");
  const { error } = await LSAuth.client.from("scan_history").insert({ user_id: user.id, url: result.url, prediction: result.prediction, risk: result.risk, confidence: result.confidence, phishing_probability: result.phishingProbability, legitimate_probability: result.legitimateProbability });
  if (error) throw error;
}

async function displayHistory() {
  if (!historyContainer) return;
  historyContainer.textContent = "Loading your private scan history…";
  try {
    cachedHistory = await getScanHistory();
    const searchValue = historySearch.value.trim().toLowerCase();
    const filterValue = historyFilter.value;
    const filtered = cachedHistory.filter(scan => scan.url.toLowerCase().includes(searchValue) && (filterValue === "all" || scan.prediction === filterValue));
    historyContainer.replaceChildren();
    if (!filtered.length) { historyContainer.textContent = "No matching scan history found."; return; }
    filtered.forEach(scan => {
      const card = document.createElement("div");
      card.className = "history-card " + (scan.prediction === "Phishing" ? "phishing-card" : "legitimate-card");
      const title = document.createElement("h3"); title.textContent = scan.prediction;
      const url = document.createElement("p"); url.textContent = scan.url;
      const risk = document.createElement("p"); risk.textContent = "Risk Level: " + scan.risk;
      const confidence = document.createElement("p"); if (Number(scan.confidence) < 100) confidence.textContent = "Confidence: " + Number(scan.confidence).toFixed(2) + "%";
      const date = document.createElement("p"); date.textContent = scan.date;
      const del = document.createElement("button"); del.type = "button"; del.textContent = "Delete";
      del.addEventListener("click", async () => { const { error } = await LSAuth.client.from("scan_history").delete().eq("id", scan.id); if (error) alert("Could not delete this scan."); else displayHistory(); });
      card.append(title, url, risk, confidence, date, del); historyContainer.appendChild(card);
    });
  } catch (error) { historyContainer.textContent = error.message || "Could not load scan history."; }
}

async function clearHistory() {
  if (!confirm("Delete all of your scan history? This cannot be undone.")) return;
  const { error } = await LSAuth.client.from("scan_history").delete().not("id", "is", null);
  if (error) alert("Could not clear history: " + error.message); else displayHistory();
}
if (historySearch) historySearch.addEventListener("input", displayHistory);
if (historyFilter) historyFilter.addEventListener("change", displayHistory);
if (clearHistoryBtn) clearHistoryBtn.addEventListener("click", clearHistory);
displayHistory();
