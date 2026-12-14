(() => {
  const form = document.getElementById("authForm");
  const message = document.getElementById("authMessage");
  const submit = document.getElementById("submitBtn");
  const switchMode = document.getElementById("switchMode");
  let signUpMode = false;

  function show(text, isError = false) { message.textContent = text; message.className = "auth-message " + (isError ? "error" : "success"); }
  function setMode(value) {
    signUpMode = value;
    document.getElementById("formTitle").textContent = value ? "Create your account" : "Welcome back";
    document.getElementById("formIntro").textContent = value ? "Create an account to keep your URL scan history private." : "Log in to securely access your URL scans and dashboard.";
    submit.textContent = value ? "Create Account" : "Log In";
    document.getElementById("switchText").textContent = value ? "Already have an account?" : "Don't have an account?";
    switchMode.textContent = value ? "Log in" : "Create account";
    document.getElementById("password").autocomplete = value ? "new-password" : "current-password";
    message.textContent = "";
  }
  switchMode.addEventListener("click", () => setMode(!signUpMode));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!window.LSAuth?.configured) { show("Supabase setup is incomplete. Configure js/supabase-config.js first.", true); return; }
    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;
    if (password.length < 8) { show("Password must contain at least 8 characters.", true); return; }
    submit.disabled = true; submit.textContent = "Please wait…";
    try {
      if (signUpMode) {
        const { data, error } = await LSAuth.client.auth.signUp({ email, password });
        if (error) throw error;
        if (data.session) {
          show("Account created. You are now signed in.");
          location.href = "scanner.html";
        } else {
          show("Account created. Check your email to confirm your address, then log in.");
          setMode(false);
        }
      } else {
        const { error } = await LSAuth.client.auth.signInWithPassword({ email, password });
        if (error) throw error;
        const params = new URLSearchParams(location.search);
        const next = params.get("next");
        const allowed = ["scanner.html", "history.html", "dashboard.html"];
        location.href = allowed.includes(next) ? next : "scanner.html";
      }
    } catch (error) {
      show(error.message || "Authentication failed. Please try again.", true);
    } finally {
      submit.disabled = false; submit.textContent = signUpMode ? "Create Account" : "Log In";
    }
  });

  if (window.LSAuth?.configured) {
    LSAuth.getUser().then(user => { if (user) location.replace("scanner.html"); });
  }
})();
