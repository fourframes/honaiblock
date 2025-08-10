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
- **`API_KEY`** – Cloudflare API Token (with permissions to manage firewall rules: Magic Firewall:Edit, Account Firewall Access Rules:Edit).  
- **`ACCOUNT_ID`** – The Cloudflare Account ID.  

### 3. Create a Firewall Rule

Create a Firewall Rule which blocks all IPs on the defined list. 