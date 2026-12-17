# AgentReady v5.0 Free-first MVP

## What works
- Public product URL submission to a FastAPI backend
- HTML retrieval, JSON-LD parsing and five-pillar heuristic readiness scoring
- Actionable gaps and downloadable JSON report
- GitHub Pages-compatible static frontend

## Local test
```bash
cd backend
python -m venv .venv
# activate your environment
pip install -r requirements.txt
uvicorn main:app --reload
```
Open `index.html` from a local web server, set the API URL to `http://localhost:8000`, and scan a public product URL.

## Deploy
1. Copy `index.html`, `backend/`, and `render.yaml` to your GitHub repository root.
2. Commit and push to the branch configured for GitHub Pages.
3. In Render, create a Blueprint from the repository using `render.yaml`. Free plan availability and limitations depend on Render's current offering.
4. Copy the Render HTTPS service URL into the website's **Backend connection** field and select **Save endpoint**.
5. Test `/health` and then a public product page.

## Security and operational limitations
- **Do not expose this backend as an unrestricted public crawler in production.** Add authentication, rate limiting, quotas, and request logging before public launch.
- The implementation checks public DNS addresses and blocks redirects, but there is a DNS time-of-check/time-of-use risk because httpx resolves the host separately. For production, pin the validated resolved IP while retaining the original Host header and TLS SNI, or use a hardened outbound proxy with private-network egress denied.
- The scanner only examines initial HTML, not JavaScript-rendered content, robots.txt, checkout behavior, or actual AI assistant rankings.
- Scoring is a prototype heuristic and should not be represented as a validated readiness certification.
- No API key, payment method, or database is required for this initial phase.
