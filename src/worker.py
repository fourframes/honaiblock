import json
from js import Response, fetch, Headers, Object

async def on_fetch(request, env):
    if request.method == 'POST':
        # Parse JSON payload sent by the canary webhook
        try:
            # Read raw text from request body
            body_text = await request.text()
            
            # Parse it as JSON
            payload = json.loads(body_text)
            
            ip_to_block = payload.get('src_ip') or payload.get('ip') or None
        except Exception:
            
            return Response.new("Invalid JSON", status=200)

        if not ip_to_block:
            # print("No IP found in payload")
            return Response.new("No IP found in request", status=200)

        # Now call the Cloudflare API to add this IP to your IP List
        api_token = env.API_KEY
        account_id = env.ACCOUNT_ID
        list_id = env.LIST_ID

        url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/rules/lists/{list_id}/items"

        # Create JS Headers instance properly using .new()
        headers = Headers.new()
        headers.set("Authorization", f"Bearer {api_token}")
        headers.set("Content-Type", "application/json")

        # Prepare JSON body as string
        body = json.dumps([{"ip": ip_to_block}])
        
        # Make the POST request
        options = Object.fromEntries([
            ["method", "POST"],
            ["headers", headers],
            ["body", body]
        ])

        try:
            # print("Sending request...")
            response = await fetch(url, options)

            response_text = await response.text()

            api_response = json.loads(response_text)
            # print("API Response:", api_response)

            if api_response.get("success"):
                return Response.new(f"Blocked IP: {ip_to_block}", status=200)
            else:
                return Response.new(f"Failed to block IP: {ip_to_block}", status=500)

        except Exception as e:
            # print("Exception occurred:", str(e))
            return Response.new("Error while contacting Cloudflare API", status=500)

    return Response.new("Unhandled error", status=500)

