# Zero Trust Exam Engine — 36-Section Acceptance Matrix

This matrix maps the integration brief to executable modules. `APP_MODE=production`
disables development fixtures and legacy compatibility authentication.

| § | Requirement | Implementation evidence |
|---|---|---|
| 1 | Repository audit | Canonical runtime is `backend/app/main.py`; legacy database/API imports now adapt to it. |
| 2 | Global login | Root `index.html` offers exactly Admin, Staff, and Student entry paths. |
| 3 | Staff login/RBAC | PBKDF2 credentials, opaque `Staff_Sessions`, database-derived roles, active-state checks, per-route permissions. |
| 4 | Student registration | Admin-only creation generates permanent `UUID-<time>-<128-bit random>` identifiers; caller UUID input is ignored. |
| 5 | Data domains | Identity (`Students`, `Staff_Users`, sessions) and exam/security tables share one canonical SQLite store. |
| 6 | Student kiosk launch | Student landing action uses `nivasha-exam://`; Electron registers the protocol and opens the secure terminal. |
| 7 | UUID authentication | Format, active state, assignment, exam status/window, duplicate session, and expiry are verified server-side. |
| 8 | Blank-paper fix | Authenticated `GET /api/v1/student/exam`; missing assignments/questions return explicit 409 errors. |
| 9 | Paper generation | Approved assigned vault questions feed deterministic balanced/IRT-aware forms; eight renderer types remain supported. |
| 10 | Vault security | Creators see owned questions, reviewers see assigned questions, controller/security roles cannot access the vault. |
| 11 | Exam configuration | Schedule, login time, duration, count, marks, allowed types, selection rules, and unlock policy are persisted. |
| 12 | Final five minutes | Production enforces server remaining time <=300, controller permission, audit event, affected count, and broadcast. |
| 13 | Dynamic counts/marks | Kiosk renders returned question count and per-question marks; exam totals come from configuration/assignment. |
| 14 | Kiosk lockdown | Fullscreen kiosk, sandbox/context isolation, navigation/popup/download/permission/devtool/shortcut controls. |
| 15 | Kiosk UI | Student identity, authoritative timer, metadata, dynamic renderer, palette, review state, navigation, and submission. |
| 16 | Timer | Server timestamps determine remaining time; heartbeat corrects display and zero triggers auto-submission. |
| 17 | Login countdown | Backend gates login and paper release separately; kiosk displays login and exam-start countdowns. |
| 18 | Watermarking | ZWSP, lexical variants, honeytokens, random mapping IDs, visible session marks, and forensic mappings. |
| 19 | Capture deterrence | Moving visible marks, interference layer, reduced-motion support, screenshot shortcut/focus/clipboard/print telemetry. |
| 20 | Risk engine | Configurable event weights/severity, 0–100 score, threshold audit, optional lock, and reconstruction anomaly score. |
| 21 | Dashboard | Database-derived candidate, active, idle, submission, vault, live-session, remaining-time, and risk data. |
| 22 | Student management | Create, edit, search/filter UI, assignment, seat/roll/UUID display, and recoverable deactivation. |
| 23 | Staff directory | Create/update/enable/disable, password reset, role assignment, session revocation, and reviewer assignment API. |
| 24 | Submissions | Encrypted responses, objective scoring, correct/wrong/unanswered/result, SHA-256 receipt and RSA-4096 signature. |
| 25 | Audit logs | Sensitive identity, exam, vault, unlock, submission, risk, forensic, security, and policy operations are recorded. |
| 26 | Forensic tracer | Text/OCR input, ZWSP inspection, layered attribution, exam/question mapping, confidence, JSON and PDF export. |
| 27 | Demo removal | Fixtures and compatibility tokens are development-only; production creates no demo records or fake responses. |
| 28 | API security | Staff/student bearer boundaries; UUID, exam, session, role, timing, marks, and unlock state are server-derived. |
| 29 | Database consistency | One `settings.DB_PATH`; old in-memory and SQLAlchemy entry points now resolve to the canonical application. |
| 30 | Offline operation | Electron OS-encrypted local state, encrypted server autosaves, queued retry, no client answer keys or fake receipts. |
| 31 | UI identity | Existing white/purple/lavender visual system, cards, badges, admin workspace, and kiosk layout are preserved. |
| 32 | Error handling | Backend detail responses propagate to kiosk/admin connectivity state; no silent production fallback. |
| 33 | Tests | API, RBAC, UUID, papers, types, submission, forensics, risk, kiosk and new zero-trust acceptance tests. |
| 34 | Acceptance flow | Admin registration/configuration → staff RBAC/control → kiosk session/paper → unlock → signed submission → trace. |
| 35 | Development rules | Electron/FastAPI/RBAC/IRT/crypto/watermarks/audit preserved; changes are migrations and integrations. |
| 36 | Handoff | Architecture, operation, security limits, endpoints, schema and test commands are documented in README and here. |

## Inherent and deployment limitations

- Software cannot prevent an external physical camera from photographing a display. The implementation deters capture and creates attribution/risk evidence; it does not automatically punish camera suspicion.
- Browser OCR uses Tesseract.js and needs its packaged assets or network access. Air-gapped deployments must vendor those assets during packaging.
- OS-level escape prevention ultimately depends on managed-device policy. Electron blocks application-level paths; Windows Assigned Access/AppLocker should be used for high-stakes deployments.
- Descriptive answers are retained for manual marking; exact-string objective scoring is not a substitute for human essay grading.
