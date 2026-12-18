# CrawlSage — Observable Website Privacy Assessment (Ghana Act 843)

## 1. Overview

CrawlSage is an automated website privacy and security assessment prototype built around selected requirements of **Ghana's Data Protection Act, 2012 (Act 843)**. Given a public website URL, CrawlSage inspects client-facing behaviour in an isolated headless Chromium browser, evaluates observable indicators deterministically across 15 statutory sections, and optionally provides plain-language explanations and remediation steps via the Gemini Developer API.

## 2. Problem Addressed

Website operators in Ghana often lack accessible tools tailored specifically to Ghana's **Data Protection Act, 2012 (Act 843)** rather than foreign frameworks. At the same time, naive automated scanners frequently misrepresent missing website text as legal compliance verdicts or conflate technical network failures with legal violations. CrawlSage addresses both gaps by pairing isolated browser-evidence capture with a deterministic, evidence-backed rule engine and strict AI authority boundaries.

## 3. Main Capabilities

- **Isolated Multi-Scenario Consent Crawling:** Captures `initial_visit`, `accept_consent`, and `reject_consent` in separate Playwright browser contexts (plus separate `privacy_policy` discovery) so state never leaks across scenarios.
- **Privacy Policy & Collection-Point Inspection:** Discovers landing-page privacy links, extracts visible notice text separately from HTML, and inspects form-level disclosures.
- **Network, Tracker & Cookie Metadata Observation:** Logs network requests and classifies known tracker signatures post-collection using EasyPrivacy (`rules/easyprivacy.txt`), while recording cookie security attributes (`Secure`, `HttpOnly`, `SameSite`) without ever exposing cookie values.
- **SSRF & URL Security Controls:** Normalizes targets, enforces HTTP/HTTPS on ports `80`/`443`, rejects embedded credentials, and validates resolved IPs across user input, redirects, and browser subrequests with service workers disabled.
- **Deterministic 15-Section Act 843 Engine:** Evaluates Sections **17, 18, 19, 20, 21, 22, 23, 26, 28, 30, 31, 33, 35, 37, and 40** with linked evidence items, technical subchecks, and per-rule limitations.
- **Grounded Optional Gemini Explanations:** Summarizes deterministic findings and suggests remediation actions using structured JSON output while remaining strictly unable to add, remove, or alter deterministic statuses.

## 4. System Architecture

```text
Browser UI (Next.js / React / TypeScript)
   └─ POST /api/audit (Next.js server route reading BACKEND_URL)
         └─ POST /audit (FastAPI backend)
               ├─ URL & Async DNS SSRF Validation (scanners/url_security.py)
               ├─ Async Playwright Crawler (scanners/consent_crawler.py)
               │     ├─ initial_visit context
               │     ├─ accept_consent context
               │     ├─ reject_consent context
               │     └─ privacy_policy discovery context
               ├─ Deterministic Act 843 Rule Engine (engine.py + checks/ + rules/)
               └─ Optional Gemini AI Explainer (services/ai_explainer.py)
```

All execution is stateless and in-memory per audit request (no database, authentication layer, job queue, or persistent report storage).

## 5. Technology Stack

- **Backend (`backend/`):** Python 3.10+, FastAPI, Uvicorn, Pydantic v2, Async Python Playwright (Chromium), BeautifulSoup4 + `lxml`, `adblockparser`, `google-genai==3.9.0`.
- **Frontend (`frontend/`):** Next.js 15, React 19, TypeScript (strict), Tailwind CSS, Radix UI primitives, Lucide icons.

## 6. Environment Configuration

Real environment files (`.env`, `.env.local`) must never be committed or shared with secrets populated.

1. **Backend (`backend/.env`):** Copy `backend/.env.example` to `backend/.env`:

   ```env
   AI_ENABLED=false
   AI_PROVIDER=gemini
   GEMINI_API_KEY=
   GEMINI_MODEL=gemini-3.8-flash
   AI_TIMEOUT_SECONDS=20
   ```

   Set `AI_ENABLED=true` and supply your own `GEMINI_API_KEY` if you want optional Gemini explanations enabled. Pre-existing OS environment variables take precedence over values in `backend/.env`.

2. **Frontend (`frontend/.env.local`):** Copy `frontend/.env.local.example` to `frontend/.env.local`:

   ```env
   BACKEND_URL=http://127.0.0.1:8000
   ```

   `BACKEND_URL` is read exclusively server-side inside `frontend/app/api/audit/route.ts`.

## 7. Installation & Setup (Windows PowerShell)

### Backend Dependencies & Playwright Chromium

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m playwright install chromium
Copy-Item .env.example .env
```

### Frontend Dependencies

Requires Node.js (v20+ LTS recommended) and `pnpm`:

```powershell
cd ..\frontend
pnpm install --frozen-lockfile
Copy-Item .env.local.example .env.local
```

## 8. Running the Application Locally (Windows PowerShell)

**Terminal 1 — Start the FastAPI backend (`backend/`):**

On Windows, pass `--loop main:proactor_loop_factory` when using Uvicorn `--reload` so Playwright runs on a subprocess-capable `ProactorEventLoop`:

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn main:app --reload --loop main:proactor_loop_factory --host 127.0.0.1 --port 8000
```

*(Alternatively, `.\.venv\Scripts\python.exe main.py` starts Uvicorn with `proactor_loop_factory` preconfigured.)*

**Terminal 2 — Start the Next.js frontend (`frontend/`):**

```powershell
cd frontend
pnpm dev
```

Open `http://localhost:3000` in your browser. Health check: `GET http://127.0.0.1:8000/health` returns `{"status": "ok"}`.

## 9. How Website Assessment Works

1. **Validation:** Submitted URLs are normalized and checked against strict SSRF rules (public HTTP/HTTPS ports `80`/`443` only; private, loopback, link-local/metadata, and reserved IPs rejected).
2. **Evidence Collection:** Headless Chromium runs isolated contexts for the baseline visit, Accept-consent attempt, Reject-consent attempt, and top privacy-policy link.
3. **Deterministic Evaluation:** `engine.py` runs modular checks over DOM forms, response headers, cookie security flags, EasyPrivacy request matches, and privacy-policy disclosures across all 15 Act 843 sections.
4. **Optional AI Explanation:** Only after deterministic rules finish, sanitized findings (with query strings stripped and tokens/emails/phones redacted) are optionally passed to Gemini for plain-language explanations and remediation suggestions.

## 10. How Gemini Is Used

- Disabled by default (`AI_ENABLED=false`); deterministic assessments execute identically with AI off or unavailable.
- Configured with bounded retry handling for transient HTTP `502`/`503`/`504` responses inside `AI_TIMEOUT_SECONDS`.
- Returned explanations are schema-validated, restricted to existing deterministic rule IDs (unknown or duplicate IDs are discarded), and displayed clearly as advisory guidance.
- Upstream timeouts, missing keys, rate limits (`429`), authentication failures (`401`/`403`), or transient unavailability (`503`) degrade cleanly without affecting deterministic findings.

## 11. The Five Assessment Statuses

- **`PASS`**: The available evidence satisfied the relevant automated check.
- **`FAIL`**: The available evidence triggered a defined failure condition.
- **`NEEDS_REVIEW`**: Observable evidence is incomplete, ambiguous, or requires human/legal interpretation (including rules whose full statutory scope extends beyond external scanning).
- **`NOT_ASSESSED`**: The rule cannot be assessed from the available website observations or pertains to internal organisational processes (e.g., Sections 30 and 31).
- **`SCAN_ERROR`**: A technical failure (network error, timeout, or browser failure) prevented completing the check. Technical scan errors are never converted to `FAIL`.

## 12. Legal Disclaimer

CrawlSage inspects publicly observable client-side privacy and security indicators only. It is **not a legal audit** and does **not certify legal compliance** with Ghana's Data Protection Act, 2012 (Act 843). No overall compliance score or percentage is computed.

## 13. Technical & Assessment Limitations

- **Passive External Scope:** Automated crawling cannot inspect backend databases, internal governance workflows, processor contracts (Section 30), breach-notification readiness (Section 31), retention schedules, or authenticated multi-step user flows.
- **Filter-List Scope:** EasyPrivacy matching identifies known tracking signatures post-collection; zero tracker matches do not prove absence of first-party or server-side tracking.
- **SSRF / Transfer Boundaries:** Python pre-flight DNS checks and Chromium's own lookup remain subject to short-TTL DNS rebinding TOCTOU without a dedicated egress proxy, and `max_network_response_bytes` aborts oversized bodies post-fetch before browser rendering rather than via streaming TCP abort.
- **TLS Inspection:** Playwright's basic response API captures HTTPS scheme, status codes, headers, and navigation/TLS errors rather than full X.509 certificate chains.