# Splunk FortiGate Assistant

**Answer "who reached this server, through which firewall policy?" from your FortiGate logs in Splunk, without writing SPL.**

A small, self-hosted web app for SOC and network teams. Enter an IP, interface or policy ID, pick a report (or let an
optional LLM pick one), and get observed access, hit counts and timelines from FortiGate traffic logs. Every search is
read-only and built from fixed SPL templates. A language model can only *choose* a report; it never writes the query.

![Policy usage report](docs/screenshots/usage.png)

## Features

- **Five fixed reports**: policy access summary, individual events, actions by policy (close / reset / timeout / deny),
  hourly timeline, and **policy usage (hit count)** with first/last hit, blocked logs, distinct sources, destinations and ports, and bytes.
- **Click to investigate**: any IP, port, policy, firewall or interface in the results filters the next search.
  **Events** on a summary row opens the log lines behind it.
- **Honest numbers**: totals before the row cap (`200 of 3,947`), blocked share, top sources, destinations, ports and policies.
  Missing fields stay "N/A"; a reset is not shown as a block; allowed traffic is not shown as a successful login.
- **Sortable table and CSV export** (Excel-friendly, formula injection neutralised).
- **Example questions, recent searches** (stored in the browser, filters only, never the free-text question), shareable URLs.
- **Optional LLM review**: a writer model proposes two reports, an independent reviewer selects one or rejects the request.
  Works with any OpenAI-compatible endpoint (Ollama, vLLM, LiteLLM, OpenAI…), or with no model at all.
- **Demo mode** with synthetic data (RFC 5737 documentation addresses), so you can try it without Splunk.
- Time zone and display calendar (Gregorian or Persian) are configurable. Dark and light themes, works on phones.

| Event drill-down | Light theme | Phone |
|---|---|---|
| ![Events](docs/screenshots/drilldown.png) | ![Light theme](docs/screenshots/light.png) | ![Phone](docs/screenshots/mobile.png) |

## Quick start (demo, no Splunk needed)

```bash
git clone https://github.com/TejaratShayan/splunk-fortigate-assistant.git
cd splunk-fortigate-assistant
docker compose up --build
```

Open <http://127.0.0.1:8000> and search for destination `198.51.100.20` or policy `22`.

## Connect to your Splunk

1. Create a Splunk role that can **only search** the index holding FortiGate traffic logs (no write, no `rest`, no
   `run_collect`), and a token for a user with that role.
2. `cp .env.example .env` and set at least:

   ```ini
   SPLUNK_MODE=splunk
   SPLUNK_BASE_URL=https://splunk.example.com:8089
   SPLUNK_TOKEN=<token>
   FORTIGATE_SEARCH=index=fortigate sourcetype=fortigate_traffic
   TIMEZONE=Europe/Berlin
   ```

3. `docker compose up -d --build`

The app expects the standard FortiGate field names (`srcip`, `dstip`, `dstport`, `policyid`, `devname`, `devid`, `vd`,
`action`, `srcintf`, `dstintf`, `trandisp`, `transip`, `tranip`, `sentbyte`, `rcvdbyte`), as produced by the Fortinet
FortiGate Add-on for Splunk. `type=traffic` is added to every search.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SPLUNK_MODE` | `demo` | `demo` (synthetic data) or `splunk` |
| `SPLUNK_BASE_URL` | | Management URL, e.g. `https://splunk.example.com:8089` |
| `SPLUNK_TOKEN` / `SPLUNK_USERNAME` + `SPLUNK_PASSWORD` | | Credentials of a read-only search role |
| `SPLUNK_CA_FILE`, `SPLUNK_VERIFY_TLS` | `""`, `true` | Pin a self-signed certificate, or (not recommended) skip verification |
| `FORTIGATE_SEARCH` | `index=fortigate sourcetype=fortigate_traffic` | Plain search terms; pipes, macros and subsearches are refused |
| `EXCLUDED_SOURCES`, `EXCLUDED_SOURCES_LABEL` | | IPs/CIDRs hidden by one checkbox (scanners, monitoring) |
| `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_WRITER_MODEL`, `LLM_REVIEWER_MODEL` | | Optional OpenAI-compatible model review |
| `TIMEZONE`, `CALENDAR` | `UTC`, `gregory` | Day boundaries and display; `CALENDAR=persian` shows Jalali dates |
| `RATE_LIMIT_PER_10_MINUTES`, `MAX_ROWS`, `MAX_DAYS` | `15`, `200`, `30` | Per-user search limit, row cap, longest interval |
| `TRUSTED_USER_HEADER` | | Header set by your authenticating reverse proxy (limits become per user) |

## Security model

- **No free-form SPL.** Inputs are validated (IP addresses, integers, strict patterns for names), then inserted into
  fixed templates. A guard rejects write commands (`collect`, `outputlookup`, `delete`, `sendemail`, `rest`, `run`…),
  macros, subsearches and inline time modifiers, even if a template or setting were changed.
- **Models choose, code searches.** The LLM sees the question, the filters and the report descriptions and returns a
  report name. The reviewer can reject requests for writes, other data sources or unsupported claims. If a model
  answers anything else, no search runs.
- **Bounded reads**: time range capped (`MAX_DAYS`), rows capped (`MAX_ROWS`), per-user rate limit, at most four searches at once.
- **No secrets in the browser**: `/api/config` exposes only display settings.
- The app has **no login of its own**. Put it behind your SSO reverse proxy (oauth2-proxy, Keycloak Gatekeeper,
  Authelia…) and set `TRUSTED_USER_HEADER`. Bind it to localhost or an internal network only.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Architecture

```mermaid
flowchart LR
  UI[React UI] -->|filters + question| API[FastAPI]
  API -->|question, filters, report list| LLM[(Optional LLM<br/>writer + reviewer)]
  LLM -->|report name only| API
  API -->|fixed SPL template + guard| SPLUNK[(Splunk REST<br/>read-only role)]
  SPLUNK -->|rows| API -->|rows, totals, SPL| UI
```

- `backend/app/spl.py`: templates, guard, time windows, traffic/NAT status labels
- `backend/app/arena.py`: optional writer/reviewer model selection
- `backend/app/splunk.py`: one bounded `oneshot` search
- `backend/app/demo.py`: synthetic data generator for demo mode
- `frontend/src`: React UI (no UI framework; one CSS file)

## Development

```bash
# backend
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt && pytest -q
uvicorn app.main:app --reload            # http://127.0.0.1:8000/api/docs

# frontend (proxies /api to :8000)
cd frontend && npm install && npm run dev
npm test && npm run build                # build goes to backend/static
```

Screenshots are generated from demo mode: `node scripts/screenshots.mjs http://127.0.0.1:8000` (needs Playwright).

## Limitations

- Traffic logs only (not UTM, Application Control or event logs).
- Counts are log events, not sessions; FortiGate logging settings decide what is recorded.
- A policy absent from the usage report had no matching logs in the chosen scope. That does not prove it is unused.
- It does not read firewall configuration. "Would this be allowed?" needs FortiGate's own policy lookup.

## فارسی

یک ابزار متن‌باز و فقط-خواندنی برای تیم‌های SOC و شبکه: با وارد کردن IP، اینترفیس یا شمارهٔ Policy، از لاگ‌های
ترافیک FortiGate در Splunk نشان می‌دهد چه کسی از کدام Policy به کجا دسترسی داشته، هر Policy چقدر استفاده شده و روند
ساعتی چگونه است. هیچ SPL آزادی اجرا نمی‌شود و مدل زبانی (اختیاری) فقط نوع گزارش را انتخاب می‌کند. برای نمایش تاریخ
شمسی `CALENDAR=persian` و `TIMEZONE=Asia/Tehran` را تنظیم کنید.

## License

[Apache License 2.0](LICENSE). FortiGate and Fortinet are trademarks of Fortinet, Inc.; Splunk is a trademark of
Splunk LLC. This project is not affiliated with or endorsed by either company.
