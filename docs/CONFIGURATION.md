[← Back to README](../README.md)

# Configuration

### Server Configuration

**Environment Variables:**

The server reads the following environment variables at startup (see `CONFIG` in `server/app.py`):

| Variable | Description | Default |
|----------|-------------|---------|
| `PORT` | Server port | `5000` |
| `FLASK_SECRET_KEY` | Flask session secret key. If unset, the server loads a persisted key from `server/.flask_secret_key` (created with `0600` permissions on first run), falling back to an ephemeral random key when the filesystem is read-only. | Persisted / random |
| `ATOMICC2_ADMIN_TOKEN` | Shared token agents present as `X-AGENT-TOKEN` to authenticate. **Change this before deploying.** | `ChangeThisAdminToken!` |
| `DB_FILE` | Path to the SQLite data store | `server/data_store.sqlite3` |

> **Note:** The server always binds `0.0.0.0` and runs with `debug=False`; these are not configurable via environment variables. The atomic library path is fixed at `server/atomic/atomics` (clone the Atomic Red Team library there, as described in [INSTALLATION.md](INSTALLATION.md)); it is not overridable by an environment variable.

### Agent Configuration

Edit these constants in `agent.go` before building:

```go
const (
    ServerURL              = "http://192.168.1.100:5000"  // Server address
    AdminToken             = "ChangeThisAdminToken!"       // Authentication token
    AtomicsDir             = "./atomics"                   // Local atomics path
    PollInterval           = 7 * time.Second              // Task poll interval
    FiledropPoll           = 5 * time.Second              // File poll interval
    InvokeAtomicModuleDir  = "./Invoke-AtomicRedTeam"     // Module directory
)
```
### Production Deployment with TLS

The server speaks plain HTTP on `PORT` (default `5000`) and has **no built-in TLS** - `app.py` is a Flask application with no `--ssl` option and does not parse command-line flags. For HTTPS you terminate TLS in front of it with a reverse proxy (Nginx below). This is also how you move the public listener off the Werkzeug development server that `app.py` starts.

#### Recommended: Nginx + Let's Encrypt (`certbot --nginx`)

This is the simplest path; it provisions the certificate, writes the HTTPS vhost, adds the HTTP -> HTTPS redirect, and sets up automatic renewal in one step.

**1. Install Nginx and Certbot:**

```bash
sudo apt install -y nginx certbot python3-certbot-nginx
```

**2. Add a minimal HTTP server block** at `/etc/nginx/sites-available/redteamsimmer` that proxies to the app on localhost (Certbot rewrites this to add TLS):

```nginx
server {
    listen 80;
    server_name redteamsimmer.yourdomain.com;
    client_max_body_size 50M;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;   # long-running tests
    }
}
```

**3. Enable the site and obtain the certificate:**

```bash
sudo ln -s /etc/nginx/sites-available/redteamsimmer /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl restart nginx

# The domain's DNS must already point at this host, and port 80 must be
# reachable from the internet for the HTTP-01 challenge.
sudo certbot --nginx -d redteamsimmer.yourdomain.com \
  --non-interactive --agree-tos --register-unsafely-without-email --redirect
```

Certbot provisions the cert under `/etc/letsencrypt/live/redteamsimmer.yourdomain.com/`, adds the `listen 443 ssl` block and the 80 -> 443 redirect, and installs a `certbot.timer` systemd timer that renews automatically. Confirm renewal works with:

```bash
sudo certbot renew --dry-run
```

> Swap `--register-unsafely-without-email` for `--email you@example.com` if you want Let's Encrypt expiry reminders.

**Point the agent at HTTPS** - edit `agent.go` before building:

```go
ServerURL = "https://redteamsimmer.yourdomain.com"
```

#### Run RedTeamSimmer as a systemd service

Keep the app running on `127.0.0.1:5000` across reboots so only Nginx is exposed publicly:

```ini
# /etc/systemd/system/redteamsimmer.service
[Unit]
Description=RedTeamSimmer Adversary Emulation Platform
After=network.target

[Service]
Type=simple
User=redteamsimmer
WorkingDirectory=/opt/RedTeamSimmer/server
Environment=PORT=5000
Environment=ATOMICC2_ADMIN_TOKEN=change-me-to-a-long-random-token
ExecStart=/opt/RedTeamSimmer/venv/bin/python /opt/RedTeamSimmer/server/app.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now redteamsimmer
```

#### Alternative: Nginx with your own (or self-signed) certificate

If you already hold a certificate - commercial, internal CA, or self-signed - configure the vhost by hand instead of using Certbot:

```bash
# Example self-signed cert for internal use only:
sudo mkdir -p /etc/ssl/redteamsimmer
sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /etc/ssl/redteamsimmer/server.key \
  -out /etc/ssl/redteamsimmer/server.crt \
  -subj "/C=US/ST=State/L=City/O=Organization/CN=redteamsimmer.local"
```

```nginx
server {
    listen 443 ssl http2;
    server_name redteamsimmer.yourdomain.com;

    ssl_certificate     /etc/ssl/redteamsimmer/server.crt;
    ssl_certificate_key /etc/ssl/redteamsimmer/server.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    # Security headers
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_connect_timeout 75s;
    }
}

server {
    listen 80;
    server_name redteamsimmer.yourdomain.com;
    return 301 https://$host$request_uri;
}
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

> **Self-signed note:** agents reject a self-signed certificate unless you install the issuing CA on the target system or disable certificate verification in the agent.
