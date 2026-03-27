# ThreatNode — Browser Extension-Based Mini SOAR / CTI Sensor

A real-time threat intelligence sensor that lives in your browser. Scans pages for IOCs, blocks phishing forms, and quarantines suspicious downloads — all powered by a local FastAPI engine.

## Quick Start

### 1. Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

API docs available at: `http://127.0.0.1:8000/docs`

### 2. Chrome Extension

1. Open `chrome://extensions/`
2. Enable **Developer mode**
3. Click **Load unpacked** → select the `extension/` folder
4. Pin ThreatNode from the extensions toolbar

## Project Structure

```
threatNode/
├── backend/
│   ├── main.py              # FastAPI SOAR engine
│   └── requirements.txt
├── extension/
│   ├── manifest.json         # Chrome MV3 manifest
│   ├── background.js         # Service Worker (message router)
│   ├── content_scripts/
│   │   ├── ioc_scanner.js    # DOM IOC scanner + tooltip injection
│   │   ├── phishing_shield.js # Form interception
│   │   └── tooltip.css        # IOC verdict styles
│   ├── popup/
│   │   ├── popup.html         # Extension popup UI
│   │   └── popup.js
│   └── icons/                 # Extension icons (add 16/48/128 px PNGs)
└── README.md
```
