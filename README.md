![ThreatNode: Browser extension for local threat signals](docs/readme-banner.svg)

ThreatNode is a Chrome/Edge extension (Manifest V3) with a small local FastAPI
backend. It looks for indicators of compromise on the pages you visit, warns
before a form is submitted to a known phishing URL, and flags risky downloads.
Everything runs on your own machine; the extension only talks to the backend
on `127.0.0.1:8000`.

> **Status: prototype.** The threat-intel lookups use a small built-in mock
> list, and download checks look at the file extension only. The backend is
> structured so a real feed, hash database or YARA scan can replace them.

[Features](#what-it-does) · [Run locally](#run-it) · [Project layout](#project-layout)

## What it does

| Part | Where | What it does |
| --- | --- | --- |
| IOC scanner | `extension/content_scripts/ioc_scanner.js` | Finds public IPv4 addresses and MD5 hashes in page text, checks them in one batch request and marks them with a verdict tooltip |
| Phishing shield | `extension/content_scripts/phishing_shield.js` | Holds a form's submit until its target URL is checked; if the check fails, the form is let through |
| Download check | `extension/background.js` | Sends each finished download's name and source to the backend for a verdict |
| Popup | `extension/popup/` | Shows whether the backend is online |
| Backend | `backend/main.py` | FastAPI service: `/api/v1/ioc/check`, `/ioc/check/batch`, `/phishing/check`, `/download/quarantine`, `/health`; per-client rate limiting |

## Run it

### 1. Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000
```

API docs: `http://127.0.0.1:8000/docs`

### 2. Extension

1. Open `chrome://extensions` (or `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.
4. Pin ThreatNode from the toolbar.

## Project layout

```
threat.ext/
├── backend/
│   ├── main.py
│   └── requirements.txt
└── extension/
    ├── manifest.json
    ├── background.js
    ├── content_scripts/
    │   ├── ioc_scanner.js
    │   ├── phishing_shield.js
    │   └── tooltip.css
    ├── popup/
    │   ├── popup.html
    │   └── popup.js
    └── icons/
```

## Next steps

- Replace the mock lists with a real feed (e.g. a local MISP export or abuse.ch lists)
- Hash downloaded files and check them against a local database or YARA rules
- Store results so the popup can show a history
