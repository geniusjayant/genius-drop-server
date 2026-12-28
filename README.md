# Genius Drop Free Public Signaling Server

Tiny zero-dependency WebSocket server for **Public Mode** (`WebRTC DataChannel` + free `STUN`).
No files ever pass through or are stored on this server — only tiny JSON signaling messages.

## Run Locally (Free Test)

```powershell
node server\signaling.js
```

Listens on `ws://0.0.0.0:47892` (health check: `http://127.0.0.1:47892/health`).

## Deploy Free (No Credit Card Required on Render Free / Similar Hosts)

1. Push this repo (or just the `server/` folder) to GitHub (via `github.com` web upload — no git CLI needed!).
2. On **render.com**, click **New → Web Service** (or **Blueprint** to auto-read `server/render.yaml`).
   - Root Directory: `server`
   - Build Command: *(leave blank — zero dependencies!)*
   - Start Command: `node signaling.js`
   - Plan: **Free**
3. Copy your `wss://your-service.onrender.com` URL and either paste it into **Genius Drop → Devices → Signaling URL**, or paste it into `DEFAULT_SIGNALING_URL` in `app-core/public-p2p.js` and rebuild so every user connects automatically with zero setup!

> **Note on Render Free Tier:** Free instances sleep after ~15 minutes of zero traffic and wake up in ~30–50 seconds on the next connection.
> **Note on Cross-Carrier 4G/5G NATs:** Free STUN connects ~80% of cross-internet devices directly. For strict symmetric carrier NATs (`CGNAT ↔ CGNAT`), plug in a free **Cloudflare Realtime TURN** credential (**1,000 GB/month free**).

## Privacy & Abuse Protection

- Raw IP addresses and exact GPS coordinates are never stored or broadcast to other devices.
- Nearby matching uses either a **Room Code**, a rounded **~1.1 km geo grid** (`lat/lng` rounded to `0.01°`, only if the user grants Location), or a **SHA-256 hash of the public IP**.
- **Public Mode** always requires receiver **Accept / Decline** before any WebRTC file stream begins, enforces a 5-second decline cooldown and 8 requests/min limit, and supports client-side sender blocking.
