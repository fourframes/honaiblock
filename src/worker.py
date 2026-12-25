import hmac
import ipaddress
import json
from urllib.parse import urlparse

from js import Response, fetch, Headers, Object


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


async def on_fetch(request, env):
    # Same answer for a wrong method, path or secret, so the worker reveals nothing
    secret = getattr(env, "WEBHOOK_SECRET", None)
    if request.method != 'POST' or not is_authorized(request.url, secret):
        return Response.new("Not found", status=404)

    # Parse JSON payload sent by the canary webhook
    try:
        payload = json.loads(await request.text())
        src_ip = payload.get('src_ip') or payload.get('ip')
    except Exception:
        return Response.new("Invalid JSON", status=200)

    ip_to_block = get_blockable_ip(src_ip, str(getattr(env, "NEVER_BLOCK", None) or ""))
    if ip_to_block is None:
        # Canarytokens tests a new webhook with 127.0.0.1 and needs a 200 here
        return Response.new("No blockable IP found in request", status=200)

    # Now call the Cloudflare API to add this IP to your IP List
    url = f"https://api.cloudflare.com/client/v4/accounts/{env.ACCOUNT_ID}/rules/lists/{env.LIST_ID}/items"

    # Create JS Headers instance properly using .new()
    headers = Headers.new()
    headers.set("Authorization", f"Bearer {env.API_KEY}")
    headers.set("Content-Type", "application/json")

    options = Object.fromEntries([
        ["method", "POST"],
        ["headers", headers],
        ["body", json.dumps([{"ip": ip_to_block, "comment": "honaiblock"}])]
    ])

    try:
        response = await fetch(url, options)
        api_response = json.loads(await response.text())
    except Exception:
        return Response.new("Error while contacting Cloudflare API", status=500)

    if api_response.get("success"):
        return Response.new(f"Blocked IP: {ip_to_block}", status=200)
    return Response.new(f"Failed to block IP: {ip_to_block}", status=500)
