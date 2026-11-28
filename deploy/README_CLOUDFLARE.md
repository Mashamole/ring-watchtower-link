# Cloudflare Tunnel Setup for Raspberry Pi

This guide covers exposing your local Watchtower Ring Video Analyzer (`http://127.0.0.1:8080`) over HTTPS using `cloudflared`, without opening router ports or managing TLS certificates.

---

## Option A: Quick Tunnel (Immediate Testing, No Purchased Domain)

Use a temporary `*.trycloudflare.com` HTTPS URL to verify account linking, live WebRTC streaming, and webhooks right away.

1. Ensure the FastAPI app is running locally on port `8080`:
   ```bash
   source .venv/bin/activate
   uvicorn main:app --host 127.0.0.1 --port 8080
   ```
2. In a separate terminal (keep this running independently so restarting Python keeps the same hostname), start a Quick Tunnel:
   ```bash
   cloudflared tunnel --url http://localhost:8080
   ```
3. Copy the printed `https://<random-subdomain>.trycloudflare.com` URL.

> **Note:** Quick Tunnel URLs change if `cloudflared` itself restarts or the Pi reboots. Use Option B (or a free static tunnel like Tailscale Funnel / ngrok) if you need a permanent hostname across reboots.

---

## Option B: Managed Tunnel (Permanent 24/7 Hosting with Custom Domain)

1. Sign in to the **Cloudflare Zero Trust Dashboard** -> **Networks** -> **Tunnels** -> **Create a tunnel**.
2. Choose **Cloudflared**, name your tunnel (e.g., `ring-pi-analyzer`), and save.
3. Under **Public Hostname**, route your subdomain (e.g., `ring.yourdomain.com`) to **Service Type:** `HTTP` and **URL:** `localhost:8080`.
4. Install `cloudflared` as a `systemd` service on the Pi:
   ```bash
   sudo cloudflared service install <YOUR_CLOUDFLARE_TUNNEL_TOKEN>
   sudo systemctl enable --now cloudflared
   ```

---

## Amazon / Ring Developer Portal URLs (Watchtower Order)

Replace `YOUR_TUNNEL_DOMAIN` with your Cloudflare domain (or Quick Tunnel host) and paste these 4 URLs into the **Account linking** page of the Ring / Amazon Developer Console:

1. **Account Link URL:**
   `https://YOUR_TUNNEL_DOMAIN/ring/link`
2. **App Homepage URL:**
   `https://YOUR_TUNNEL_DOMAIN/` *(or `https://YOUR_TUNNEL_DOMAIN/home`)*
3. **Token Exchange URL:**
   `https://YOUR_TUNNEL_DOMAIN/oauth/token` *(alias `/ring/token` also supported)*
4. **Webhook URL:**
   `https://YOUR_TUNNEL_DOMAIN/webhooks/ring` *(alias `/ring/webhook` also supported)*
