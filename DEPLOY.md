# Free Live Deployment Guide (Render + Vercel from GitHub)

Repository: `https://github.com/Teja-3101/mail_intellengence`

Because this project has a **Python FastAPI + scikit-learn backend** and a **Next.js 15 frontend**, deploy them as two connected free-tier services:

---

## Step 1 — Deploy Backend API (`api/`) on Render

1. Go to **https://render.com** → sign in with **GitHub**.
2. Click **New + → Blueprint** (or **Web Service**).
3. Select repository **`Teja-3101/mail_intellengence`**.
   - If using **Blueprint**, Render automatically reads [render.yaml](render.yaml).
   - If using **Web Service**, set:
     - **Runtime:** Python 3
     - **Build Command:** `pip install -r api/requirements.txt`
     - **Start Command:** `uvicorn app.main:app --app-dir api --host 0.0.0.0 --port $PORT`
     - **Env Vars:** `PYTHON_VERSION=3.12.8`, `AUTO_SEED_ON_STARTUP=true`
4. Click **Deploy**.
5. Once live, copy your backend URL (e.g., `https://email-intelligence-api.onrender.com`) and verify:
   - `https://<your-render-url>/api/stack`
   - `https://<your-render-url>/api/dashboard/metrics` (auto-seeds all 360 synthetic emails on first boot!)

*(Note: Free Render instances sleep after inactivity; first request may take ~30s to wake.)*

---

## Step 2 — Deploy Frontend (`web/`) on Vercel

1. Go to **https://vercel.com** → sign in with **GitHub**.
2. Click **Add New → Project** → import **`Teja-3101/mail_intellengence`**.
3. Set **Root Directory** to **`web`**.
4. Under **Environment Variables**, add:
   - **`NEXT_PUBLIC_API_BASE_URL`** = `https://<your-render-url>` *(no trailing slash!)*
   - **`FASTAPI_INTERNAL_URL`** = `https://<your-render-url>`
5. Click **Deploy**.

Your live public app URL will look like:
`https://mail-intellengence.vercel.app`

*(Optional: add that exact Vercel URL to `CORS_ORIGINS` in Render env vars as well — `*.vercel.app` is already allowed by default in `api/app/main.py`.)*

---

## Optional — Managed PostgreSQL & Redis (Free Tiers)

- **PostgreSQL 16:** create a free DB on **Neon** or **Supabase**, run `api/sql/init.sql`, and set `DATABASE_URL` in Render.
- **Redis 7:** create a free Redis instance on **Upstash**, and set `REDIS_URL` in Render.
