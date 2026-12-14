# LinkShieldAI — Supabase setup

The source code is prepared for Supabase Auth and per-user scan history. It is **not connected to a live Supabase project** until you complete these steps.

## 1. Create a Supabase project
1. Open https://supabase.com/dashboard and create a project.
2. In Project Settings → API (or Connect), copy the Project URL and the **Publishable key** (legacy `anon` key is also accepted).
3. Open `js/supabase-config.js` and replace the two `YOUR_...` values.
4. Never put a `service_role` or secret key in any browser file or commit it to Git.

## 2. Create the protected scan-history table
1. Open Supabase → SQL Editor → New query.
2. Paste all of `supabase/schema.sql` and run it.
3. Confirm `public.scan_history` exists and RLS is enabled.

## 3. Authentication settings
In Authentication → URL Configuration, set the Site URL to your deployed HTTPS site (for local testing use your local server URL) and add the relevant redirect URLs. For email confirmation, use the Supabase email confirmation flow and configure SMTP before production use.

## 4. Run the website
Use VS Code Live Server or another local web server. Do not open the HTML files with `file://`. Open `login.html`, create an account, confirm the email if requested, then log in. Scanner, History, and Dashboard require an authenticated session.

## What is protected
- Supabase Auth handles account creation, password hashing, login, token refresh, and logout.
- Scan history is stored in Supabase, not in browser localStorage.
- RLS policies restrict select/insert/delete to rows whose `user_id` matches `auth.uid()`.
- The frontend never contains a service-role key.

## Important limitations / production checklist
- The browser must contain the Supabase Project URL and Publishable/anon key; this key is designed to be public. RLS is the critical database boundary.
- Client-side page guards improve navigation but are not the security boundary; database RLS is.
- Add CAPTCHA/bot protection and rate limits in Supabase Auth before public launch. Configure SMTP and review password/email policies.
- Serve the site over HTTPS. Add a Content Security Policy and other security headers at the hosting layer.
- If you later add privileged server operations, use a backend/Edge Function and keep secret keys server-side only.
- Existing `linkShieldHistory` data in localStorage is not automatically migrated; export it first if it must be kept.
