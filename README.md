# NetSniff v3.1 — Network Monitoring & Threat Analysis

**Overview**

NetSniff captures network packets, persists them to a local SQLite database, runs simple threat detection, and exposes a dashboard and packet explorer over a Flask API + WebSocket.

**Requirements**

- Python 3.10+ (3.14 tested)
- Windows: Run terminal as Administrator for live packet capture
- Dependencies: `backend/requirements.txt`

**Setup**

1. Create and activate a virtual environment (Windows PowerShell example):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

2. Install Python dependencies:

```powershell
python -m pip install -r backend/requirements.txt
```

**Run**

From the project root (recommended):

```powershell
python backend/app.py
```

- The dashboard listens on `http://localhost:5000` by default.
- The app may require Administrator (Windows) / sudo (Linux/macOS) for packet capture.

**Database / Storage**

- By default the app writes data to `netsniff.db` in the current working directory.
- You can override the path with the `NETSNIFF_DB` environment variable, e.g. in PowerShell:

```powershell
$env:NETSNIFF_DB = "C:\path\to\my_netsniff.db"
python backend/app.py
```

**What is stored**

- `packets` table: one row per captured packet (metadata + short payload)
- `alerts` table: detected threat alerts
- `capture_sessions` table: session metadata

Writes to `packets` are buffered and flushed in batches; alerts are inserted immediately.

**API (selected endpoints)**

All API routes are under `/api` (examples):

- `GET /api/dashboard/all` — full dashboard payload
- `GET /api/dashboard/overview` — KPI header cards
- `GET /api/alerts` — recent alerts
- `GET /api/packets` — paginated packet explorer
- `POST /api/capture/start` — start capture
- `POST /api/capture/stop` — stop capture
- `GET /api/interfaces` — list network interfaces

See `backend/api/routes.py` for the full list.

**Notes & troubleshooting**

- If you get `ModuleNotFoundError: No module named 'backend'`, run the app from the project root: `python backend/app.py`.
- If `psutil` or other imports are reported missing, install dependencies with `pip` as shown above.
- Database file size depends on traffic volume; check `netsniff.db` after running to measure storage used.

---

If you want, I can add a short `docker-compose` or sample `.env` next.