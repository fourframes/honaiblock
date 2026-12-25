# honaiblock: A Cloudflare Worker that automatically blocks on Canary Token Triggers

This project provides a **Cloudflare Worker** that can be targeted by a Canary Token and automatically blocks the sender’s IP address using Cloudflare’s API. It’s designed for **honeypot deployments** ([fourframes/honaipot](https://github.com/fourframes/honaipot)) or other security automation scenarios where suspicious activity should both trigger an alert and be mitigated in real time.

## Features

- **Receive and parse Canary Token Webhooks:** Can be used as a target for a canary token webhook and extract the triggering IP.
- **Blocks attacker IPs:** Uses the Cloudflare API to add the extracted IP to a list (which can be used in firewall block rules)

## Usage

### 1. Deploy the Worker

Create a new Worker in your Cloudflare dashboard, and add the script.

### 2. Set Required Variables

Configure the following in your Worker’s environment or `wrangler.toml` secrets:

- **`LIST_ID`** – The ID of the list in which the IPs should be added.
- **`API_KEY`** – Cloudflare API Token. It only needs the permission **Account Filter Lists: Edit** for this one account.
- **`WEBHOOK_SECRET`** – Long random string that callers must know, for example from `openssl rand -hex 32`. Without it, the Worker refuses every request.
- **`ACCOUNT_ID`** – The Cloudflare Account ID.
- **`NEVER_BLOCK`** (optional) – Comma-separated IPs or ranges that must never be blocked, such as your own: `203.0.113.7, 2001:db8:1::/48`.

Store `API_KEY` and `WEBHOOK_SECRET` as secrets, not as plain variables.

### 3. Set the Webhook URL

Use this as the webhook URL of your Canary Token:

```
https://<your-worker>.workers.dev/<WEBHOOK_SECRET>
```

Treat the whole URL like a password. The Worker answers every other request with `404`.

### 4. Create a Firewall Rule

Create a Firewall Rule which blocks the IPs on the defined list, and limit it to the hostname of your honeypot:

```
http.host eq "honeypot.example.com" and ip.src in $your_list
```

Without the hostname, anyone who gets a visitor to load your Canary Token link can lock that visitor out of all your sites.
