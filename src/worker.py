import hmac
import ipaddress
import json
from urllib.parse import urlparse

from js import Headers, Object, fetch
from workers import Response, WorkerEntrypoint


def is_authorized(url, secret):
    """Check the secret in the URL path: https://<worker>/<WEBHOOK_SECRET>"""
    path = urlparse(str(url)).path.strip("/")
    # An empty or missing secret must never match
    return bool(secret) and hmac.compare_digest(path.encode(), str(secret).encode())


def get_blockable_ip(value, never_block):
    """Return the IP if it is a single public address that may be blocked, else None"""
    try:
        ip = ipaddress.ip_address(str(value))  # rejects ranges such as 8.0.0.0/8
    except ValueError:
        return None

    networks = [ipaddress.ip_network(n.strip(), strict=False) for n in never_block.split(",") if n.strip()]
    if not ip.is_global or any(ip in network for network in networks):
        return None
    return str(ip)


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        # Same answer for a wrong method, path or secret, so the worker reveals nothing
        secret = getattr(self.env, "WEBHOOK_SECRET", None)
        if request.method != "POST" or not is_authorized(request.url, secret):
            return Response("Not found", status=404)

        # Parse JSON payload sent by the canary webhook
        try:
            payload = json.loads(await request.text())
            src_ip = payload.get("src_ip") or payload.get("ip")
        except Exception:
            return Response("Invalid JSON", status=200)

        ip_to_block = get_blockable_ip(src_ip, str(getattr(self.env, "NEVER_BLOCK", None) or ""))
        if ip_to_block is None:
            # Canarytokens tests a new webhook with 127.0.0.1 and needs a 200 here
            return Response("No blockable IP found in request", status=200)

        # Canarytokens hangs up after 2 seconds, which cancels a pending API call.
        # waitUntil lets the call finish after the response or a disconnect.
        self.ctx.waitUntil(self.add_to_list(ip_to_block))
        return Response(f"Blocking IP: {ip_to_block}", status=202)

    async def add_to_list(self, ip):
        """Add the IP to the Cloudflare list and log the result"""
        env = self.env
        url = f"https://api.cloudflare.com/client/v4/accounts/{env.ACCOUNT_ID}/rules/lists/{env.LIST_ID}/items"

        headers = Headers.new()
        headers.set("Authorization", f"Bearer {env.API_KEY}")
        headers.set("Content-Type", "application/json")

        options = Object.fromEntries([
            ["method", "POST"],
            ["headers", headers],
            ["body", json.dumps([{"ip": ip, "comment": "honaiblock"}])]
        ])

        try:
            response = await fetch(url, options)
            api_response = json.loads(await response.text())
        except Exception as e:
            print(f"Failed to block IP {ip}: {type(e).__name__}")
            return

        if api_response.get("success"):
            print(f"Blocked IP: {ip}")
        else:
            print(f"Failed to block IP {ip}: {api_response.get('errors')}")
