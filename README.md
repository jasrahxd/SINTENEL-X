# SENTINEL X — Autonomous AI Cybersecurity Operations Centre

A local-first academic cybersecurity SOC prototype. It demonstrates a browser-trained logistic regression classifier, explainable behavioural rules, a four-stage agent orchestration workflow, CSV/log ingestion, incident management, and report export.

## Important scope note

This is a **demonstration prototype**, not a production SOC, antivirus product, or validated security detector. Its labelled training data is synthetic. The “agents” are specialised deterministic workflow modules that pass findings between stages; they are not separate LLMs. No API key, paid service, server, or external AI endpoint is required. The app does not execute containment actions on real systems.

## Run locally

1. Extract `SENTINEL_X.zip`.
2. Open the extracted folder in VS Code.
3. Recommended: install the VS Code **Live Server** extension.
4. Right-click `index.html` → **Open with Live Server**.
5. Or run a local static server from the project folder:
   - Python: `python -m http.server 5500`
   - Open `http://localhost:5500`

You can also open `index.html` directly in a modern browser, although a local server is recommended.

## Features

- Dashboard metrics, category chart, detection breakdown and recent events.
- In-browser logistic regression trained with gradient descent on synthetic labelled examples; includes a held-out test accuracy estimate.
- Feature extraction from failed logins, unique ports, outbound/inbound bytes, admin access and connection count.
- Risk score, severity and rule-based evidence explanations.
- CSV and basic text-log upload (up to 5 MB).
- Brute-force, data-exfiltration, port-scan and normal-activity demo scenarios.
- Four-stage workflow: Detection → Threat Intelligence → Investigation → Response.
- Incident search, filters, status updates, CSV export and incident detail reports.
- No credentials or network access needed for core functionality.

## CSV format

The included `sample_logs.csv` is the recommended template. Supported column names include:

`source_ip` (or `ip`), `event_type` (or `event`), `failed_logins` (or `failed`), `unique_ports` (or `ports`), `bytes_out` (or `outbound_bytes`), `bytes_in`, `admin_access` (or `admin`), `connections`, and optional `timestamp`.

Unknown or missing numerical fields default to zero (or a safe demo default for generated events). For meaningful predictions, use the supplied feature names and numerical values.

## Public deployment — Vercel (static site)

The app is entirely static, so Vercel can host it without a backend.

### Option A: GitHub → Vercel

1. Create a GitHub repository, e.g. `sentinel-x-soc`.
2. Upload the contents of this extracted folder to the repository root (not the ZIP itself).
3. Sign in to Vercel and choose **Add New → Project**.
4. Import the GitHub repository.
5. Framework preset: **Other**.
6. Build command: leave blank.
7. Output directory: `.` (project root).
8. Click **Deploy**.
9. Copy the generated `https://...vercel.app` URL and test it in an incognito/private browser window.

### Option B: Vercel CLI

Install Node.js, then run:

```bash
npm install -g vercel
cd SENTINEL_X
vercel
```

Follow the prompts. For a public production deployment:

```bash
vercel --prod
```

The included `vercel.json` provides static hosting configuration. If the Vercel dashboard requires a build command, leave it empty; do not use `npm run build`.

## Suggested live demo (2–3 minutes)

1. Open the public URL and show the overview metrics.
2. Open **Log Analyzer** → choose **Brute-force login**. Explain how repeated failed logins increase the model score.
3. Choose **Data exfiltration** and **Port scanning** to show different attack behaviours.
4. Open **AI Agents** → **Execute agent workflow**. Explain the four stages and show the execution trace.
5. Return to **Incidents**, investigate a flagged event, and mark it investigated.
6. Upload `sample_logs.csv` and export the analysis results.

## Architecture

```text
CSV / sample security events
          |
          v
Feature extraction (6 numerical features)
          |
          v
Browser logistic regression classifier
          |
          +----> Behavioural rule evidence
          |
          v
Risk score + severity
          |
          v
Detection Agent
          |
          v
Threat Intelligence Agent
          |
          v
Investigation Agent
          |
          v
Response Agent
          |
          v
Incident queue / recommendations / CSV report
```

## Limitations and future improvements

- Synthetic training data is for demonstration only; real-world validation requires representative, legally obtained telemetry and expert review.
- The indicator library is a local illustrative dataset, not a live threat-intelligence feed.
- The text-log parser is intentionally basic; CSV is preferred.
- The prototype does not connect to SIEM, EDR, firewalls, identity providers, or external LLMs.
- Production work would require authenticated APIs, secure log ingestion, model monitoring, threat-intelligence feeds, audit controls, and human-approved integrations.

## Project stack

- HTML5
- CSS3
- Vanilla JavaScript (ES6)
- Browser-side logistic regression (gradient descent)
- CSV/text parsing and Blob-based report export
- Vercel static hosting

No npm dependencies.
