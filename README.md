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
│   ├── main.py             
│   └── requirements.txt
├── extension/
│   ├── manifest.json         
│   ├── background.js         
│   ├── content_scripts/
│   │   ├── ioc_scanner.js    
│   │   ├── phishing_shield.js 
│   │   └── tooltip.css        
│   ├── popup/
│   │   ├── popup.html         
│   │   └── popup.js
│   └── icons/                 
└── README.md
```
