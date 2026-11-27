from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

app = FastAPI(title="Sharma Artisan Bakery (CyberGuard Demo Target)")

# In-memory toggle for live Before/After hackathon demonstrations
STATE = {"hardened": False}


def _apply_headers(response: Response) -> None:
    if STATE["hardened"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'self';"
        )
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.set_cookie(
            key="bakery_session",
            value="demo_session_token",
            httponly=True,
            secure=True,
            samesite="lax",
        )
    else:
        # Intentionally verbose runtime header + insecure cookie for demo
        response.headers["X-Powered-By"] = "PHP/7.2.34-legacy"
        response.set_cookie(
            key="bakery_session",
            value="demo_session_token",
            httponly=False,
            secure=False,
        )


@app.get("/", response_class=HTMLResponse)
async def homepage():
    hardened = STATE["hardened"]
    status_color = "#15803d" if hardened else "#b91c1c"
    status_label = "HARDENED (CyberGuard Patch Applied)" if hardened else "VULNERABLE (Default MSME Config)"
    btn_label = "Reset to Vulnerable Mode" if hardened else "Apply CyberGuard Hardening Patch"

    # Toggle between insecure plaintext assets/forms and secure HTTPS/relative paths
    form_action = "/order" if hardened else "http://sharma-bakery.example/order"
    mixed_script = "" if hardened else '<script src="http://cdn.sharma-bakery.example/promo.js"></script>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sharma Artisan Bakery — MSME Demo Portal</title>
  {mixed_script}
</head>
<body style="font-family: system-ui, sans-serif; max-width: 680px; margin: 48px auto; padding: 0 20px; color: #0f172a;">
  <h1>Sharma Artisan Bakery</h1>
  <p>Local MSME storefront portal used as an authorized live demonstration target for <strong>CyberGuard MSME</strong>.</p>

  <div style="border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin: 20px 0; background: #f8fafc;">
    <strong>Security Posture:</strong>
    <span style="color: {status_color}; font-weight: 700;">{status_label}</span>
    <form method="post" action="/toggle" style="margin-top: 12px;">
      <button type="submit" style="padding: 8px 16px; background: #1e3a8a; color: #fff; border: none; border-radius: 6px; cursor: pointer;">
        {btn_label}
      </button>
    </form>
  </div>

  <h2>Quick Cake Order Inquiry</h2>
  <form method="post" action="{form_action}" style="display: grid; gap: 10px; max-width: 360px;">
    <input type="text" name="customer" placeholder="Customer Name" />
    <input type="email" name="email" placeholder="Email Address" />
    <button type="button" style="padding: 8px; cursor: pointer;">Submit Inquiry (Demo Only)</button>
  </form>
</body>
</html>"""

    resp = HTMLResponse(content=html)
    _apply_headers(resp)
    return resp


@app.post("/toggle")
async def toggle_mode():
    """Flip between vulnerable and hardened state for live judging demos."""
    STATE["hardened"] = not STATE["hardened"]
    return RedirectResponse(url="/", status_code=303)


@app.get("/.env")
async def simulated_env_leak():
    """Simulates an accidentally deployed .env file when unhardened (dummy placeholder values only)."""
    if STATE["hardened"]:
        return PlainTextResponse("404 Not Found", status_code=404)

    dummy_env = (
        "# CYBERGUARD DEMO SIMULATION ONLY - NOT REAL CREDENTIALS\n"
        "APP_ENV=production\n"
        "DB_HOST=db.sharma-bakery.internal\n"
        "DB_USER=bakery_admin\n"
        "DEMO_PLACEHOLDER_KEY=cyberguard_test_token_12345\n"
    )
    return PlainTextResponse(content=dummy_env, media_type="text/plain")