import asyncio
import ipaddress
import json
import os
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(title="AgentReady free scanner", version="5.0")
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "https://leemarcus980818.github.io")
app.add_middleware(CORSMiddleware, allow_origins=[FRONTEND_ORIGIN], allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

class AuditRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)

def public_ip(ip):
    addr = ipaddress.ip_address(ip)
    return addr.is_global

async def resolve_public(host):
    try:
        answers = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        raise HTTPException(400, "Hostname cannot be resolved")
    addresses = {entry[4][0] for entry in answers}
    if not addresses or not all(public_ip(a) for a in addresses):
        raise HTTPException(400, "Private, reserved, or non-public addresses are prohibited")
    return addresses

async def fetch_page(raw_url):
    u = urlparse(raw_url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.port not in (None, 80, 443):
        raise HTTPException(400, "Supply a public HTTP(S) URL without credentials or custom ports")
    await resolve_public(u.hostname)
    # Trust no proxy settings; prohibit redirects, which could otherwise reach internal addresses.
    async with httpx.AsyncClient(timeout=httpx.Timeout(12), follow_redirects=False, trust_env=False, headers={"User-Agent": "AgentReadyAudit/5.0 (+public product-page analysis)", "Accept": "text/html"}) as client:
        try:
            # DNS is resolved again by httpx: production hardening should pin validated addresses.
            async with client.stream("GET", raw_url) as response:
                if 300 <= response.status_code < 400:
                    raise HTTPException(422, "Redirect detected; audit the final public URL directly")
                response.raise_for_status()
                if "text/html" not in response.headers.get("content-type", "").lower():
                    raise HTTPException(422, "URL did not return HTML")
                chunks = bytearray()
                async for chunk in response.aiter_bytes():
                    chunks.extend(chunk)
                    if len(chunks) > 2_000_000:
                        raise HTTPException(413, "Page exceeds 2 MB limit")
                return chunks.decode(response.encoding or "utf-8", errors="replace")
        except httpx.HTTPStatusError as exc:
            raise HTTPException(502, f"Upstream HTTP {exc.response.status_code}")
        except httpx.RequestError:
            raise HTTPException(502, "Could not retrieve target page")

def analyze(html, url):
    soup = BeautifulSoup(html, "html.parser")
    scripts = soup.find_all("script", attrs={"type": "application/ld+json"})
    objects = []
    def visit(x):
        if isinstance(x, list):
            for item in x: visit(item)
        elif isinstance(x, dict):
            objects.append(x)
            for item in x.values():
                if isinstance(item, (dict, list)): visit(item)
    malformed = 0
    for script in scripts:
        try: visit(json.loads(script.string or script.get_text()))
        except (ValueError, TypeError): malformed += 1
    def typ(o, t):
        value = o.get("@type", [])
        return any(str(v).split("/")[-1] == t for v in (value if isinstance(value, list) else [value]))
    products = [o for o in objects if typ(o, "Product")]
    offers = [o for o in objects if typ(o, "Offer")]
    text = soup.get_text(" ", strip=True)
    robots = " ".join(x.get("content", "") for x in soup.find_all("meta") if x.get("name", "").lower() == "robots").lower()
    captcha = any(x in html.lower() for x in ("recaptcha", "hcaptcha", "cf-turnstile"))
    controls = soup.select('button, input:not([type="hidden"]), select, textarea')
    labels = {x.get("for") for x in soup.select("label[for]")}
    unlabeled = [x for x in controls if not (x.get_text(strip=True) or x.get("aria-label") or x.get("title") or (x.get("id") in labels) or x.find_parent("label"))]
    checks = {
        "Access & rendering": [(len(text) >= 100, "Expose meaningful product text in initial HTML"), ("noindex" not in robots, "Review noindex robots meta"), (not captcha, "Review challenge markup")],
        "Product data": [(bool(products), "Add Product JSON-LD"), (any(o.get("price") is not None and o.get("priceCurrency") and o.get("availability") for o in offers), "Add complete Offer price, currency and availability"), (any(p.get("sku") or p.get("mpn") or any(k.startswith("gtin") for k in p) for p in products), "Add verified SKU/GTIN/MPN")],
        "Semantic controls": [(bool(controls), "Use native form controls"), (bool(controls) and not unlabeled, "Label interactive controls"), (not soup.select("div[onclick],span[onclick]"), "Replace clickable divs with semantic buttons")],
        "Checkout signals": [("guest checkout" in text.lower() or "no account required" in text.lower(), "Clarify guest checkout availability"), (not captcha, "Test checkout for challenge friction"), (any(t in text.lower() for t in ("shipping", "delivery", "tax")), "Disclose shipping and tax costs")],
        "Machine interfaces": [("llms.txt" in html.lower(), "Optionally publish llms.txt"), (any(typ(o, "BuyAction") for o in objects), "Consider structured BuyAction where relevant"), (any(t in html.lower() for t in ("openapi", "service-desc", "mcp")), "Document a real machine-facing integration")],
    }
    weights = [0.22, 0.28, 0.22, 0.18, 0.10]
    pillars = {name: round(100 * sum(ok for ok, _ in tests) / len(tests)) for name, tests in checks.items()}
    score = round(sum(value * weight for value, weight in zip(pillars.values(), weights)))
    issues = [{"pillar": name, "title": label, "recommendation": label + "; verify actual site behavior before publishing changes."} for name, tests in checks.items() for ok, label in tests if not ok]
    if malformed: issues.append({"pillar": "Product data", "title": "Fix malformed JSON-LD", "recommendation": f"{malformed} JSON-LD block(s) could not be parsed."})
    return {"url": url, "timestamp": datetime.now(timezone.utc).isoformat(), "score": score, "pillars": pillars, "issues": issues, "method": "initial HTML only", "limitations": "Heuristic score, not AI recommendation visibility or live checkout verification"}

@app.get("/health")
def health(): return {"status": "ok"}

@app.post("/api/audit")
async def audit(request: AuditRequest):
    html = await fetch_page(request.url)
    return analyze(html, request.url)
