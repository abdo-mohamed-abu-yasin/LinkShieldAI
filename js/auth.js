/* LinkShieldAI authentication and page access control. */
(function () {
  const url = window.LINKSHIELD_SUPABASE_URL;
  const key = window.LINKSHIELD_SUPABASE_ANON_KEY;
  const protectedPages = ["scanner.html", "history.html", "dashboard.html"];
  const page = location.pathname.split("/").pop() || "index.html";
  const isConfigured = url && key && !url.includes("YOUR_") && !key.includes("YOUR_");

  if (!window.supabase || !isConfigured) {
    window.LSAuth = {
      configured: false,
      client: null,
      getUser: async () => null,
      requireUser: () => {
        if (protectedPages.includes(page)) location.replace("login.html?next=" + encodeURIComponent(page));
      }
    };
    if (protectedPages.includes(page)) {
      document.addEventListener("DOMContentLoaded", () => {
        document.body.innerHTML = '<main class="auth-shell"><section class="auth-card"><h1>Setup required</h1><p>Supabase is not configured yet. Add your Project URL and Publishable key in <code>js/supabase-config.js</code>, then reload.</p><a class="auth-submit" href="login.html">Go to Login</a></section></main>';
      });
    }
    return;
  }

  const client = window.supabase.createClient(url, key, {
    auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true }
  });

  async function getUser() {
    const { data, error } = await client.auth.getUser();
    if (error) return null;
    return data.user || null;
  }

  async function requireUser() {
    if (!protectedPages.includes(page)) return;
    const user = await getUser();
    if (!user) location.replace("login.html?next=" + encodeURIComponent(page));
  }

  function renderNav(user) {
    const nav = document.querySelector(".navbar");
    if (!nav) return;
    const old = nav.querySelector(".auth-nav-actions");
    if (old) old.remove();
    const box = document.createElement("div");
    box.className = "auth-nav-actions";
    if (user) {
      const label = document.createElement("span");
      label.className = "auth-user-label";
      label.textContent = user.email || "Signed in";
      const logout = document.createElement("button");
      logout.type = "button";
      logout.className = "nav-btn auth-logout";
      logout.textContent = "Log Out";
      logout.addEventListener("click", async () => {
        logout.disabled = true;
        const { error } = await client.auth.signOut();
        if (error) { alert("Could not log out. Please try again."); logout.disabled = false; return; }
        location.href = "login.html";
      });
      box.append(label, logout);
    } else {
      const login = document.createElement("a");
      login.className = "nav-btn";
      login.href = "login.html";
      login.textContent = "Log In";
      box.append(login);
    }
    nav.append(box);
  }

  window.LSAuth = { configured: true, client, getUser, requireUser };
  client.auth.getSession().then(({ data }) => renderNav(data.session?.user || null));
  client.auth.onAuthStateChange((_event, session) => renderNav(session?.user || null));
  requireUser();
})();
