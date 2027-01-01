# ThreatNode: a browser extension that flags threat indicators

![ThreatNode: Browser extension for local threat signals](docs/readme-banner.svg)

ThreatNode is a Chrome and Edge extension with a small local FastAPI backend. It marks
suspicious IP addresses and file hashes on the pages you visit, stops login forms that
post to a known phishing address, and warns about risky downloads.

Everything runs on your own machine. The extension only talks to the backend on
`127.0.0.1:8000`.

> **Status: prototype.** The threat-intel lookups use a small built-in mock
> list, and download checks look at the file extension only. The backend is
> structured so a real feed, hash database or YARA scan can replace them.

| Indicators marked on the page | A form stopped before the password is sent |
| --- | --- |
| ![Two addresses and a hash highlighted in red and green](docs/ioc-scan.png) | ![Red banner saying the form submission was blocked](docs/phishing-block.png) |

Both pictures show a local demo page with values from the built-in list.

[Features](#what-it-does) · [Run locally](#run-it) · [Project layout](#project-layout)

## What it does

| Part | Where | What it does |
| --- | --- | --- |
| IOC scanner | `extension/content_scripts/ioc_scanner.js` | Finds public IPv4 addresses and MD5 hashes in page text, checks them in one batch request and marks them with a verdict tooltip |
| Phishing shield | `extension/content_scripts/phishing_shield.js` | Holds forms that have a password field until the target URL is checked. If the backend can't be reached, the form is let through |
| Download check | `extension/background.js` | Sends the name, path and source of each finished download to the backend and shows a warning. The file itself is not moved or opened |
| Popup | `extension/popup/` | Shows whether the backend is online |
| Backend | `backend/main.py` | FastAPI service: `/api/v1/ioc/check`, `/ioc/check/batch`, `/phishing/check`, `/download/quarantine`, `/health`; at most 120 requests a minute per client |

## How it works

```mermaid
flowchart LR
    P[Web page] --> C["Content scripts<br/>find IPs, hashes, login forms"]
    C --> B["Service worker<br/>background.js"]
    D[Finished download] --> B
    B -->|"HTTP on 127.0.0.1:8000"| F["FastAPI backend<br/>verdict"]
    F --> B
    B --> C
    B --> N[Desktop notification]
```

Two choices worth a look in the code: all indicators on a page go out in one batch request, and the warning banner is built with `textContent` instead of `innerHTML`, because the blocked URL comes from the page being blocked.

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

### 3. Try it

Open any page that contains the text `185.220.101.1` or `45.33.32.156`. Both are in the mock list, so they turn red.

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
