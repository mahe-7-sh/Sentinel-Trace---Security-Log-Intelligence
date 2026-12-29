# Sentinel Trace: Security Log Intelligence

A React + TypeScript security dashboard with a Node.js backend for analysing authentication logs and detecting repeated failed-login patterns.

## Features

- Upload `.log`, `.txt`, and `.csv` files
- Drag-and-drop file analysis
- Node.js backend API for log analysis
- Scan history stored in SQLite
- Successful and failed login statistics
- Brute-force pattern detection
- Password spraying detection
- Empty file warning
- Configurable failure threshold and time window
- Search and risk filtering
- Security analysis report download
- Responsive dashboard UI
- Sample datasets for quick testing

## Log format

Each line should follow:

```text
YYYY-MM-DD HH:MM:SS,IP_ADDRESS,USERNAME,STATUS
```

Example:

```text
2026-09-09 10:01:10,192.168.1.25,admin,FAILED
```

Allowed status values:

- `SUCCESS`
- `FAILED`

## Run locally

Requires Node.js 24 or newer.

```bash
git clone https://github.com/mahe-7-sh/Sentinel-Trace---Security-Log-Intelligence.git
cd Sentinel-Trace---Security-Log-Intelligence
```

Install dependencies:

```bash
npm install
```

Start the backend (Node.js 24 or newer) in one terminal:

```bash
npm run server
```

Start the frontend in a second terminal:

```bash
npm run dev
```

Build for production:

```bash
npm run build
```

Preview the production build:

```bash
npm run preview
```

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/analyse` | Analyse a log and save a summary |
| GET | `/api/scans` | List the latest 20 scans |

## Data handling

Log text is sent to the backend for analysis. The database stores the file name, scan time and summary counts, not the log lines.

## Limitations

- Analyses uploaded files, not live log streams
- Does not detect attacks spread across many IP addresses
