# Project Nivasha — Zero-Trust Assessment System

Implementation coverage for all 36 integration sections is tracked in
[docs/ACCEPTANCE_MATRIX.md](docs/ACCEPTANCE_MATRIX.md).

## Secure production startup

```powershell
$env:APP_MODE="production"
$env:BOOTSTRAP_ADMIN_EMAIL="admin@example.org"
$env:BOOTSTRAP_ADMIN_PASSWORD="<strong-password>"
$env:SQLITE_TDE_KEY="<32-byte-aes-key>"
$env:AUDIT_HMAC_KEY="<independent-audit-key>"
$env:CORS_ORIGINS="https://your-admin-host.example"
npm run backend
```

The bootstrap account is created only when no `MAIN_ADMIN` exists. Production
mode never seeds demo students, questions, exams, submissions, or audit events.
The installed Electron application registers `nivasha-exam://student` for the
Student role on the global landing page.

Development uses `admin@nivasha.org` with `ADMIN_PASSWORD` (default:
`Nivasha-Dev-2026!`). Never use that credential in production.

An end-to-end, zero-trust examination platform engineered for high-stakes online and air-gapped assessments. The system enforces strict environment lockdown on student nodes, injects invisible forensic watermarks into exam papers to prevent and trace content leaks, evaluates real-time insider-threat risk, and provides an administrative dashboard with Role-Based Access Control (RBAC).

---

## Architecture Overview

```
+-------------------------------------------------------------------------+
|                              STUDENT NODE                               |
|  +-------------------------------------------------------------------+  |
|  |                    Electron Secure Kiosk App                      |  |
|  |  - Kiosk Mode & OS Lockdown     - Event & Shortcut Blockers       |  |
|  |  - Offline / Online Auto Sync   - Real-time Telemetry Collection  |  |
|  +---------------------------------+---------------------------------+  |
+------------------------------------|------------------------------------+
                                     | REST / JSON (HTTP 8080)
                                     v
+-------------------------------------------------------------------------+
|                        BACKEND SECURITY NODE                            |
|  +-------------------------------------------------------------------+  |
|  |                       FastAPI Core Server                         |  |
|  |  - Auth & Token Verification    - Steganographic Watermarking     |  |
|  |  - Dynamic Risk Evaluation      - SHA-256 Submission Receipts     |  |
|  +---------------------------------+---------------------------------+  |
|                                    | SQLite (aiosqlite)                 |
|                                    v                                    |
|  +-------------------------------------------------------------------+  |
|  |                        Database & Audit Logs                      |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+
                                     ^
                                     | HTTP / Vercel Web
+------------------------------------|------------------------------------+
|                         ADMINISTRATION NODE                             |
|  +-------------------------------------------------------------------+  |
|  |                       Admin Web Dashboard                         |  |
|  |  - Staff RBAC Control           - Student Registration & Inspector|  |
|  |  - Live Risk & Audit Telemetry  - Paper & Question Vault Mgmt    |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+
```

---

## Core Features & Modules

### 1. Locked-Down Kiosk (`/kiosk`)
- **Environment Isolation:** Electron app configured in full-screen kiosk mode, disabling task switching (`Alt+Tab`), developer tools, system shortcuts, and context menus.
- **Behavioral Event Detection:** Captures clipboard actions, loss of window focus, keyboard shortcut attempts, and system interrupts in real time.
- **Offline Resilience & Auto Sync:** Automatically caches student responses locally during network dropouts and syncs state upon connection restoration.

### 2. Backend Security Node (`/backend`, `/nivasha`)
- **FastAPI Async Server:** Asynchronous REST API managing student authentication, paper retrieval, telemetry, and submission handling.
- **Forensic Steganography (`steganography.py`):** Injects invisible zero-width Unicode characters into exam text before serving to student nodes. Any leaked question text can be traced forensically to a specific student UUID.
- **Insider Threat Risk Engine:** Evaluates security telemetry events continuously. Accumulates risk scores based on event severity (focus loss, clipboard copy, unauthorized hotkeys) and triggers automated session lockouts when threshold (>75) is exceeded.
- **Cryptographic Receipts:** Generates SHA-256 digital submission receipts linking student UUID, submission payload, and UTC timestamp.

### 3. Admin Dashboard (`/admin`)
- **Staff Role-Based Access Control (RBAC):** Multi-tiered authorization model supporting roles (`superadmin`, `inspector`, `proctor`, `auditor`).
- **Live Telemetry & Auditing:** Real-time visibility into active exam sessions, risk scores, security flags, and audit logs.
- **Vault & Paper Management:** Student management (registration, search, deletion), question vault management, and exam paper generation.

---

## Project Directory Structure

```
Zero-trust-exam/
├── admin/                 # Admin Dashboard Frontend (Static HTML/JS/CSS)
│   ├── dashboard.html     # Main RBAC Admin Control Center
│   ├── index.html         # Admin Login Page
│   └── vercel.json        # Vercel Deployment Configuration
├── backend/               # FastAPI Backend Service
│   ├── app/               # Application Modules (API, DB, Schemas, Security)
│   ├── data/              # SQLite Database Storage (`nivasha.db`)
│   ├── crypto.py          # Cryptographic Utilities & Token Handlers
│   ├── database.py        # Database Connection & Event Logging
│   ├── main.py            # FastAPI Application Entrypoint
│   ├── steganography.py   # Invisible Zero-Width Forensic Watermarking
│   └── requirements.txt   # Python Dependencies
├── kiosk/                 # Electron Kiosk App for Students
│   ├── app.js             # Kiosk Client Logic & UI Handling
│   ├── main.js            # Electron Main Process & Window Controls
│   ├── preload.js         # Secure Preload & IPC Bridge
│   └── styles.css         # Kiosk User Interface Styling
├── nivasha/               # Modular Security Services & Forensics Engine
├── tests/                 # Automated Test Suite (Pytest)
├── firebase.json          # Firebase Hosting Configuration
├── requirements.txt       # Global Python Dependencies
└── vercel.json            # Vercel Serverless Function Routing
```

---

## Setup & Installation

### Prerequisites
- **Node.js:** v18.x or higher
- **Python:** v3.10 or higher
- **Git**

### 1. Clone Repository
```bash
git clone https://github.com/NISHANTH-B-S-17/Zero-trust-exam.git
cd Zero-trust-exam
```

### 2. Backend Setup
```bash
# Install Python dependencies
pip install -r requirements.txt
# Alternatively: pip install -r backend/requirements.txt
```

### 3. Kiosk Setup
```bash
cd kiosk
npm install
cd ..
```

---

## Running the Application

### 1. Start Backend Security Node
```bash
cd backend
python -m uvicorn main:app --host 127.0.0.1 --port 8080 --reload
```
*Backend runs locally at:* `http://127.0.0.1:8080`

### 2. Launch Admin Dashboard
Options:
- **Local HTTP Server:**
  ```bash
  python -m http.server 8000 --directory admin
  ```
  Open `http://127.0.0.1:8000` in your browser.
- **Hosted Vercel UI:** Access via deployed Vercel URL (requires backend running locally for live telemetry).

### 3. Launch Student Kiosk Application
```bash
cd kiosk
npm start
```

---

## Running Tests

Execute the automated test suite covering API endpoints, forensic steganography, cryptographic operations, and Vercel routing:

```bash
pytest tests/
```

---

## Deployment & Hosting

- **Admin UI:** Deployed statically via **Vercel** (`admin/vercel.json` / root `vercel.json`) and **Firebase Hosting** (`firebase.json`).
- **Backend Node:** Designed to run locally on an air-gapped network or dedicated exam center server (`http://127.0.0.1:8080`).

---

## Security & Ethical Compliance Notice

This system includes dual-use security controls, process isolation mechanisms, and forensic tracking designed exclusively for authorized academic assessment integrity and defensive security testing. Ensure proper administrative authorization before running in production or network environments.
