# SMS Forwarder API

A Node.js/Express API + web dashboard for receiving and viewing forwarded SMS messages from an Android app (e.g. SMS Forwarder). Backed by Supabase.

---

## Quick Start (local)

```bash
npm install
cp .env.example .env      # fill in your values
npm start                 # or: npm run dev  (auto-restart)
```

Open http://localhost:3000

---

## Environment Variables

| Variable           | Required | Description                                  |
|--------------------|----------|----------------------------------------------|
| `API_SECRET`       | ✅       | Shared secret between server and Android app |
| `SUPABASE_URL`     | ✅       | Your Supabase project URL                    |
| `SUPABASE_ANON_KEY`| ✅       | Your Supabase anon/public key                |
| `PORT`             | —        | Port (default: 3000; set by host)            |
| `LOG_TO_FILE`      | —        | `true` to write SMS to `sms_log.jsonl`       |
| `PASSWORD_SALT`    | —        | Custom salt for password hashing             |
| `SMS_ENC_KEY`      | —        | Custom XOR key matching Android app          |

Generate a strong API_SECRET:
```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

---

## Supabase Setup

You need two tables in your Supabase project:

### `users`
```sql
create table users (
  id             serial primary key,
  username       text not null unique,
  password       text not null,          -- sha256(salt + password)
  role           text not null default 'user',  -- 'user' or 'admin'
  is_deactivated boolean not null default false
);
```

### `sms_logs`
```sql
create table sms_logs (
  id           serial primary key,
  user_id      integer references users(id),
  sender       text not null,
  body         text not null,
  timestamp    timestamptz not null default now(),
  status       text not null default 'Received',
  forwarded_to text
);
```

---

## API Endpoints

### `POST /api/sms`
Receive a forwarded SMS. Called by the Android app.

**Header:** `x-api-secret: <API_SECRET>`

**Body (JSON):**
```json
{
  "sender":    "+254700000000",
  "body":      "Your OTP is 123456",
  "recipient": "user@example.com",
  "username":  "john",
  "timestamp": "2025-01-01T12:00:00Z"   // optional
}
```

**Response:** `{ "status": "ok", "id": 1 }`

---

### `GET /api/sms`
Retrieve stored SMS messages.

**Header:** `x-api-secret: <API_SECRET>`

**Query params:** `?username=john&limit=50&offset=0`

---

### `GET /health`
Uptime check. Returns `{ status: "ok", uptime: ..., stored: ... }`.

---

## Hosting on Render (free tier — recommended)

1. Push your code to a GitHub repository (don't commit `.env`).
2. Go to https://render.com → **New → Web Service**.
3. Connect your GitHub repo.
4. Set:
   - **Build command:** `npm install`
   - **Start command:** `npm start`
   - **Environment:** Node
5. Add environment variables under **Environment → Add Environment Variable**:
   - `API_SECRET`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`
6. Click **Deploy**. Render gives you a public URL like `https://your-app.onrender.com`.

> ⚠️ Free tier spins down after 15 min of inactivity. Use a cron ping service (e.g. UptimeRobot) to keep it awake.

---

## Hosting on Railway

1. Install Railway CLI: `npm i -g @railway/cli`
2. `railway login && railway init`
3. `railway up`
4. Add env vars in the Railway dashboard under **Variables**.
5. Railway auto-detects Node and assigns a public URL.

---

## Hosting on a VPS (Ubuntu) with PM2 + Nginx

```bash
# On your VPS
git clone https://github.com/youruser/sms-api.git
cd sms-api
npm install --omit=dev
cp .env.example .env && nano .env   # fill in values

# Install PM2
npm install -g pm2
pm2 start server.js --name sms-api
pm2 save && pm2 startup

# Nginx reverse proxy (port 80 → 3000)
sudo apt install nginx -y
sudo nano /etc/nginx/sites-available/sms-api
```

Nginx config:
```nginx
server {
    listen 80;
    server_name yourdomain.com;
    location / {
        proxy_pass http://localhost:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/sms-api /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
# Add SSL with: sudo certbot --nginx -d yourdomain.com
```

---

## Security Notes

- The XOR "encryption" used between the Android app and server is obfuscation only, not real encryption. Switch to AES-256-GCM on both sides when possible.
- Session tokens are URL-based (Base64) and expire after 8 hours.
- Use HTTPS in production — all platforms above provide it free.
