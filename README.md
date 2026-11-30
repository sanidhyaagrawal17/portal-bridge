# portal-bridge

Stateless **AWS Lambda + API Gateway HTTP API (v2) + DynamoDB + SSM Parameter Store** web-portal integration adapter in Python.

Built to demonstrate real-world backend integration hygiene:
- **Multi-step HTTP session replay** (`requests.Session()`, `BeautifulSoup` hidden `csrf_token` extraction, `Referer`/`Origin`/`User-Agent` headers, explicit `(connect, read)` timeouts) verified live against the public sandbox `quotes.toscrape.com/login`.
- **Stateless AWS Lambda execution**: portal session cookies persist in **DynamoDB** (with TTL) instead of process memory, surviving cold starts and concurrent containers.
- **Zero-secret-leak CloudWatch logging**: structured JSON logger recursively redacts passwords, cookies, CSRF tokens, and `Authorization` headers before emission.
- **Fail-closed endpoint contract (`HTTP 501 pending_capture`)**: unverified or irreversible write endpoints (`POST /filings/submit`) explicitly refuse execution rather than fabricating fake schemas or triggering live writes.
- **Multi-step HAR trace analyzer (`har_analyzer.py`)**: filters static asset noise, maps ordered API sequences and cookie/CSRF handoffs, and redacts sensitive headers.
- **PDF extraction with Lambda payload guard (`parsers.py`)**: `PyMuPDF` + regex field extraction with an explicit **6 MB synchronous Lambda payload guard (`HTTP 413`)**.

---

## Live AWS Deployment (`eu-north-1`)

- **Base URL:** `https://ebo5647vtg.execute-api.eu-north-1.amazonaws.com`
- **Health Check:** `GET https://ebo5647vtg.execute-api.eu-north-1.amazonaws.com/health`
- **Fail-Closed Check:** `POST https://ebo5647vtg.execute-api.eu-north-1.amazonaws.com/filings/submit` → returns `HTTP 501` (`pending_capture`, `irreversible: true`)

## Architecture

```text
Client / Caller
   │
   ▼
API Gateway HTTP API (v2)  [eu-north-1]
   │
   ▼
AWS Lambda (Python 3.12, x86_64) ──► CloudWatch Logs (JSON, secret-redacted, 7d retention)
   ├──► DynamoDB (`portal-bridge-sessions`, PAY_PER_REQUEST + TTL)
   ├──► SSM Parameter Store (`/portal-bridge/*`, Standard tier)
   └──► BasePortalAdapter (`PORTAL_MODE=sandbox|live`)
          └── QuotesPortalAdapter (GET /login -> CSRF -> POST /login -> GET /)
```

## API Routes

| Method | Route | Behavior |
|---|---|---|
| `GET` | `/health` | Returns service status, active mode (`sandbox`/`live`), AWS region, and session backend. |
| `POST` | `/sessions/login` | Replays `GET /login` → CSRF extraction → `POST /login`, persists cookies + TTL in DynamoDB, returns `session_key`. |
| `GET` | `/records?session_key=...` | Loads cookies from DynamoDB across invocations and scrapes structured records (`401` if missing/expired). |
| `POST` | `/pdf/parse` | Accepts `{"pdf_base64": "..."}`, enforces AWS Lambda's 6 MB limit (`413`), and extracts fields via `PyMuPDF` + regex. |
| `POST` | `/filings/submit` | Registered as `pending_capture` (`irreversible=True`); fails closed with `HTTP 501` instead of stubbing. |

---

## Quick Start (Local & Offline Tests)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\pytest.exe
```

### Inspect a HAR Trace

```powershell
$env:PYTHONPATH="src"
.\.venv\Scripts\python.exe -c "import json; from portal_bridge.har_analyzer import analyze_har_file; print(json.dumps(analyze_har_file('fixtures/quotes_login_flow.har'), indent=2))"
```

### Deploy & Tear Down on AWS (`eu-north-1`)

Set scoped IAM credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION=eu-north-1`), then:

```powershell
.\.venv\Scripts\python.exe deploy\deploy.py
# To delete all provisioned AWS resources afterward:
.\.venv\Scripts\python.exe deploy\teardown.py
```

Also includes a production AWS Lambda `Dockerfile` (`public.ecr.aws/lambda/python:3.12`), AWS SAM `template.yaml`, and GitHub Actions CI (`.github/workflows/ci.yml`).
