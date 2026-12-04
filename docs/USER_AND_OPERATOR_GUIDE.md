# Zero Trust Exam Engine — User and Operator Guide

Version 2.0  
Audience: system administrators, examination staff, security staff, and students

## 1. What this system does

The Zero Trust Exam Engine is a local-first secure examination platform with three entry paths:

1. **Administrator** — configures the platform, users, exams, questions, security, and reports.
2. **Staff Member** — receives only the workspace allowed by the staff member's server-assigned RBAC role.
3. **Student Candidate** — launches the Electron secure kiosk and authenticates with a permanent Student UUID.

The platform consists of:

- A FastAPI backend security node at `http://127.0.0.1:8080`.
- A browser-based global login and staff/admin dashboard.
- An Electron student kiosk launched directly or through the `nivasha-exam://student` protocol.
- A SQLite database stored at `backend/data/nivasha.db` in a normal local deployment.

## 2. Requirements and first-time setup

Install:

- Python 3.10 or later.
- Node.js 18 or later.
- Git, if the project is obtained from a repository.

From the project directory, install dependencies:

```powershell
pip install -r requirements.txt
npm install
Set-Location kiosk
npm install
Set-Location ..
```

Register the custom kiosk protocol once on each student machine:

```powershell
npm run setup:kiosk
```

This registers `nivasha-exam://student`, which lets the **Launch Student Kiosk** button open Electron.

## 3. Starting the complete system

Use separate terminals. Starting one component does not automatically start the other components.

### Terminal 1 — backend security node

```powershell
npm run backend
```

Wait until the server reports that it is listening on `http://127.0.0.1:8080`.

### Terminal 2 — global login and dashboard web server

```powershell
npm run admin
```

Open `http://127.0.0.1:3000` in a browser.

### Terminal 3 — student kiosk, if not launching from the web portal

```powershell
npm run kiosk
```

Important: the current root `npm start` command launches the kiosk only. It does not start the backend and web server together.

## 4. Development login

Development mode creates or uses the following administrator identity:

- Email: `admin@nivasha.org`
- Password: the value of `ADMIN_PASSWORD`
- Default development password when the environment variable is absent: `Nivasha-Dev-2026!`

Never use the development password in production.

## 5. Production startup

Set unique secrets before starting the backend:

```powershell
$env:APP_MODE="production"
$env:BOOTSTRAP_ADMIN_EMAIL="admin@example.org"
$env:BOOTSTRAP_ADMIN_PASSWORD="<strong-unique-password>"
$env:SQLITE_TDE_KEY="<unique-32-byte-key>"
$env:AUDIT_HMAC_KEY="<separate-strong-audit-key>"
$env:CORS_ORIGINS="https://your-admin-host.example"
npm run backend
```

The bootstrap administrator is created only when no `MAIN_ADMIN` exists. Production mode does not create demo students, questions, exams, submissions, or audit events.

Back up the database and secrets securely. Losing an encryption key can make encrypted information unrecoverable. Do not commit passwords, keys, generated token files, or the production database to source control.

## 6. Global login page

Open the root portal and select one of the three cards.

### Administrator card

1. Enter the administrator email.
2. Enter the password.
3. Select **Open Command Centre**.
4. The backend authenticates the account and confirms that its role is `MAIN_ADMIN`.
5. A server-issued staff session token, role, and display name are stored in browser session storage.
6. The browser opens `admin/dashboard.html`.

### Staff Member card

1. Enter the permanent Staff ID issued when the account was created.
2. Select **Enter Workspace**. Non-administrator staff authenticate with the permanent Staff ID only.
4. The server returns the account's assigned role and the dashboard displays only allowed modules.

The role shown in the dashboard cannot be changed in the browser. Authorization is checked by the backend as well as hidden in the UI.

### Student Candidate card

1. Select **Launch Student Kiosk**.
2. Allow the browser to open the registered `nivasha-exam://student` application if prompted.
3. Enter the Student UUID inside the secure Electron kiosk, not on the public browser page.

If nothing opens, run `npm run setup:kiosk` once and try again. The kiosk can also be started with `npm run kiosk`.

## 7. Roles and permissions

### MAIN_ADMIN

The main administrator can access:

- Dashboard
- Exam management (the administrator cannot release final questions)
- Live sessions
- Student roster
- Submissions
- Audit logs
- Forensic tracer
- Question vault
- Node health
- Staff directory
- Personal settings

### QUESTION_CREATOR

The creator can access:

- Question Vault
- My Settings

Creators work with the questions they own. They do not receive general administrative, monitoring, or student-session access.

### QUESTION_REVIEWER

The reviewer can access:

- Question Vault
- My Settings

Reviewers approve or reject questions assigned for review. Approval is required before questions can be assigned to production examinations.

### EXAM_CONTROLLER

The controller can access:

- Dashboard
- Exams and final-five-minute control
- Student roster
- Live sessions
- My Settings

The controller supervises delivery and can perform the controlled final-five-minute release where the exam policy allows it.

### SECURITY_ADMIN

The security administrator can access:

- Dashboard
- Live sessions
- Audit logs
- Forensic tracer
- Node health
- My Settings

The security administrator monitors risk and investigates security evidence, but cannot access the Question Vault.

## 8. Administrator operating instructions

### Dashboard

The dashboard summarizes registered candidates, active examinations, idle sessions, completed submissions, vault information, recent audit activity, and risk information.

- Select **Refresh** to request current data immediately.
- The interface also polls the backend while open.
- **Connected** indicates that dashboard requests are reaching the backend.
- Select **Sign Out** to revoke the current staff session and return to login.

### Create a staff member

1. Open **Staff Directory**.
2. Select **Add Staff Member**.
3. Enter the person's name, email, and phone information requested by the form.
4. Assign one role: `QUESTION_CREATOR`, `QUESTION_REVIEWER`, `EXAM_CONTROLLER`, or `SECURITY_ADMIN`.
5. Submit the form.
6. Securely record and copy the generated permanent Staff ID while the one-time screen is open.
7. Give the Staff ID to the staff member through a protected channel. It will be masked afterward.

The directory also allows an administrator to enable or disable a staff account. Disabling an account prevents further authorized use. Staff IDs and roles are security-controlled fields.

### Register a student

1. Open **Student Roster**.
2. Select **Add Student**.
3. Enter the required identity, roll number, seat, and assignment information.
4. Select **Register & Generate UUID**.
5. Copy the generated permanent Student UUID.
6. Give the UUID to the correct student using an approved secure process.

The server generates the UUID; a caller cannot choose it. Use **Edit / Assign** to change the seat or assigned exam. **Deactivate** performs recoverable deactivation rather than unsafe record destruction.

### Configure an examination

1. Open **Exams & 5m Control**.
2. Select **Configure New Exam**.
3. Enter the title, duration, total question count, and total marks.
4. Set login-open time and examination start time accurately.
5. Choose the final release policy:
   - **Controller required** permits authorized final-five-minute release.
   - **Disabled** prevents that workflow.
6. Save the exam.
7. From the scheduled-examination list, select **Assign Questions** and provide approved question IDs.
8. Assign the exam to the intended students in **Student Roster**.

Only approved questions should be assigned. The backend validates examination timing and assignment when a student logs in.

### Add and approve questions

1. A `QUESTION_CREATOR` or `MAIN_ADMIN` opens **Question Vault**.
2. Select **Add New Question**.
3. Choose the supported question type and enter its subject, topic, difficulty, marks, text, answer data, and options as requested.
4. Save the question for review.
5. A `QUESTION_REVIEWER` or `MAIN_ADMIN` reviews the assigned item.
6. Select the approve or reject action.

Supported renderers include objective and written-response formats. Never place confidential answer keys in client-side code; paper responses intentionally exclude answer keys.

### Monitor live sessions

Open **Live Sessions** to inspect candidate identity, seat, state, remaining time, and risk score.

- Investigate elevated scores and their audit events before taking action.
- Use session lock/unlock controls only according to examination policy.
- A configured risk threshold may raise an alert.
- Automatic locking occurs only when `RISK_AUTO_LOCK=1` is configured.

### Release final questions

1. Confirm that the exam uses the controller-required policy.
2. Confirm that the server-reported remaining time is five minutes or less.
3. Open **Exams & 5m Control**.
4. Select the final-five-minute unlock action and enter the Exam ID.
5. Confirm the affected-session result and monitor delivery.

The server—not the browser clock—enforces the time window, role permission, policy, and audit event.

### Review submissions and receipts

Open **Submissions** to view completed attempts, objective results, timestamps, and cryptographic receipt information. Submission receipts use SHA-256 and are signed with RSA-4096 in the implemented submission path. Written/descriptive answers may still need manual marking.

### Review audit logs

Open **Audit Logs** to inspect recorded identity, staff, exam, vault, unlock, submission, risk, forensic, security, and policy operations. Audit entries use integrity protection, but access to the host, database, and secret keys must still be tightly controlled.

### Use the forensic tracer

1. Open **Forensic Tracer**.
2. Paste suspected leaked question text or provide the supported evidence input.
3. Select **Trace Leak**.
4. Review the detected watermark layers, candidate/exam/question mapping, and confidence information.
5. Export the completed result as JSON or PDF if required.

Run the trace before selecting an export format. Treat attribution as an investigation lead that must be corroborated, not automatic proof of misconduct.

### Node health and personal settings

- **Node Health** shows backend and security-node status information.
- **My Settings** permits supported profile updates.
- Permanent Staff ID and assigned role are read-only and can be changed only through an authorized administrative workflow.

## 9. Staff workflow by role

### Question creator workflow

1. Log in with the permanent Staff ID.
2. Open **Question Vault**.
3. Create complete, correctly marked questions.
4. Verify type, options, answer data, marks, subject, topic, and difficulty.
5. Submit for review.
6. Correct rejected items as instructed by the examination authority.

### Question reviewer workflow

1. Log in and open **Question Vault**.
2. Review only assigned questions.
3. Check correctness, ambiguity, marking, answer data, difficulty, and policy compliance.
4. Approve a production-ready question or reject it for correction.

### Exam controller workflow

1. Log in before the examination window.
2. Review the dashboard, assigned students, schedule, and live sessions.
3. Monitor session state and remaining time.
4. Apply approved lock/unlock actions when operationally necessary.
5. Perform final-five-minute release only when policy and server time permit it.
6. Record and escalate incidents through the authorized process.

### Security administrator workflow

1. Log in and confirm node health.
2. Monitor live sessions and risk scores.
3. Correlate suspicious telemetry with audit logs.
4. Use the forensic tracer for suspected leaked text.
5. Export evidence where authorized and preserve chain-of-custody information externally.
6. Do not treat a risk score or forensic match as a final disciplinary conclusion by itself.

## 10. Student instructions

### Before the examination

1. Use the assigned examination machine.
2. Make sure the backend security node is available and the kiosk is installed.
3. Keep the permanent Student UUID ready.
4. Remove unauthorized materials and devices.
5. Do not start before the authorized login window.

### Sign in

1. Launch the kiosk from the global portal or with `npm run kiosk` under supervision.
2. Enter the registered Student UUID.
3. Select the verification/start button.
4. If login is not yet open, wait for the countdown.
5. The backend checks UUID format, active status, exam assignment, exam/login window, duplicate session state, and session expiry.
6. After verification, the personalized examination paper loads.

If authentication fails, read the on-screen message and contact the invigilator. Do not repeatedly guess identifiers.

### Take the examination

- Read the question and metadata carefully.
- Select or enter an answer using the displayed renderer.
- Use **Save & Next** to continue.
- Use **Previous** to return to an earlier question.
- Use **Mark for Review** to flag a question for later attention.
- Use **Clear Response** when displayed to remove the current response.
- Use the question palette to move between questions and understand answered, visited, unvisited, and review states.
- Watch the authoritative remaining-time display.

The kiosk sends heartbeats to correct its timer against server time. At zero, the kiosk attempts automatic submission.

### Connectivity interruption

If the connection banner appears:

- Remain in the kiosk.
- Continue only as instructed by the invigilator.
- Do not close or refresh the application.
- Responses are stored in OS-protected local state and queued for synchronization where supported.
- The system retries when the backend becomes available.

The server does not provide fake production receipts. A valid server submission is required for the authoritative receipt.

### Submit

1. Select **Submit Exam**.
2. Review answered, unanswered, and marked-for-review counts.
3. Choose **Cancel** to continue or **Submit Exam** to confirm.
4. Wait for the submission receipt.
5. Record or present the receipt hash as directed.
6. Notify the invigilator before exiting the terminal.

Submission is final under the normal workflow. Do not close the kiosk while submission is processing.

## 11. Security features and how they work

### Authentication and RBAC

Staff credentials are verified by the backend and successful login creates an opaque staff session. Every protected operation checks the server-derived role. Student access uses a permanent generated UUID plus server-side assignment, time-window, state, and session checks.

### Payload and database protection

Sensitive responses and supported stored text use AES-256-GCM protection. Production deployments must supply and protect a unique `SQLITE_TDE_KEY`.

### Signed receipts

The backend creates a SHA-256 receipt that binds submission information and produces an RSA-4096 signature in the implemented secure submission workflow. A receipt can be checked through the receipt-verification API.

### Forensic watermarking

Personalized papers can contain multiple attribution layers, including invisible zero-width patterns, lexical variants, honeytokens, random mapping IDs, and visible session marks. The tracer attempts to associate recovered evidence with its delivery record.

### Risk engine

The kiosk reports events such as clipboard attempts, focus loss, prohibited shortcut attempts, and relevant environment violations. The backend applies configurable weights and maintains a score from 0 to 100. The default alert threshold is `60`; change it with `RISK_ALERT_THRESHOLD`. Set `RISK_AUTO_LOCK=1` only when automatic lock behavior has been tested and formally approved.

### Kiosk restrictions

Electron uses fullscreen kiosk behavior, context isolation, sandboxing, navigation and popup restrictions, download and permission controls, developer-tool restrictions, clipboard hygiene, and shortcut interception. `kiosk/lockdown.ps1` is available for an authorized Windows hardening workflow; inspect and test it before deployment.

### Audit integrity

Sensitive administrative and security actions are recorded and protected using an audit HMAC key. Use a separate production `AUDIT_HMAC_KEY`, restrict access, back it up securely, and retain logs according to institutional policy.

### Offline resilience

The kiosk can retain encrypted state locally and queue supported retry operations during a temporary outage. Offline resilience is a recovery feature, not permission to operate indefinitely without the authoritative backend.

## 12. Recommended end-to-end exam-day procedure

1. Start and health-check the backend.
2. Start the web portal.
3. Verify production configuration, time synchronization, database backup, and keys.
4. Confirm staff accounts and roles.
5. Confirm that questions are reviewed and approved.
6. Confirm exam configuration, marks, timing, and final-release policy.
7. Assign approved questions to the exam.
8. Assign students, seats, and the examination.
9. Test one non-production student on the actual kiosk image.
10. Launch kiosks on managed student machines.
11. Controllers and security staff monitor live sessions and audit data.
12. If configured, release final questions only during the enforced last-five-minute window.
13. Confirm submissions and receipt hashes before allowing candidates to leave.
14. Preserve database, audit, submission, and incident evidence after the session.
15. Sign staff out and stop services according to the site's shutdown procedure.

## 13. Troubleshooting

### Portal says the node is offline

- Confirm `npm run backend` is running.
- Open `http://127.0.0.1:8080/api/v1/health` locally.
- Check whether another program is using port 8080.
- Confirm firewall and CORS configuration for the intended deployment.

The green node text on the landing page is currently a visual label; use the health endpoint or dashboard connection status for an authoritative operational check.

### Administrator or staff login fails

- Confirm the backend is available.
- Use email for the Administrator card and permanent Staff ID for the Staff card.
- Confirm the account is active.
- Confirm production bootstrap variables were set before first production startup.
- Do not try to change the role selector in browser developer tools; the backend enforces the stored role.

### Student kiosk does not launch

- Run `npm run setup:kiosk` once.
- Allow the browser's external-application prompt.
- Confirm kiosk dependencies were installed.
- Start it directly with `npm run kiosk` if protocol launch is unavailable.

### Student verification fails

- Confirm the exact generated UUID.
- Confirm the student is active and assigned to the exam.
- Confirm the login window is open.
- Confirm the exam has approved assigned questions.
- Check for an existing or locked session.
- Check the backend error detail and live-session view.

### Examination paper is blank or unavailable

- Confirm an exam is assigned to the student.
- Confirm approved questions are assigned to that exam.
- Confirm configuration requests a valid question count and supported types.
- The backend should return an explicit conflict/error rather than silently returning a blank paper.

### Final-five-minute release fails

- Use an `EXAM_CONTROLLER` or `MAIN_ADMIN` account.
- Confirm the Exam ID.
- Confirm the policy is `controller_required`.
- Confirm server remaining time is 300 seconds or less.

### Forensic export fails

- Run a trace first.
- Confirm evidence produced a result.
- Confirm the backend is available and the staff role has forensic permission.

## 14. Current limitations

These are real system and deployment limits, not errors in normal use:

1. **No software-only kiosk is perfectly escape-proof.** Electron blocks many application-level paths, but high-stakes deployments also require managed Windows policy such as Assigned Access/AppLocker and restricted physical access.
2. **External cameras cannot be prevented.** A phone or hidden camera can photograph a screen. Visible and invisible marks support deterrence and investigation, not prevention.
3. **Forensic results are investigative leads.** A watermark match or confidence value is not automatic legal proof of who intentionally leaked material.
4. **Risk scores are indicators, not verdicts.** Focus loss or a blocked shortcut can have benign causes. Human review and institutional procedure remain necessary.
5. **OCR has deployment requirements.** Browser OCR depends on Tesseract.js assets. An air-gapped installation must package those assets locally; otherwise text should be pasted manually.
6. **Written answers need human marking.** Descriptive responses are retained for manual review. Exact-string objective scoring is not a substitute for evaluating essays.
7. **Localhost is a single-machine default.** `127.0.0.1:8080` works when the backend and client are on the same machine. A multi-machine exam center needs a deliberately configured trusted network endpoint, TLS, firewall rules, and matching CORS configuration.
8. **The landing node badge is not a live probe.** It currently displays the configured local address visually. The dashboard connection state and `/api/v1/health` endpoint are the reliable checks.
9. **Services are not orchestrated by the current root start script.** `npm start` launches the kiosk only; backend and web portal require their own processes.
10. **SQLite has scale boundaries.** It is suitable for local and moderate controlled deployments, but very large concurrent deployments require load, locking, backup, and recovery testing or a production database architecture.
11. **Serverless local storage may be temporary.** In Vercel/serverless mode the database and generated key/token paths use temporary storage. Durable production records require an external persistent data design.
12. **Offline mode has boundaries.** Local encrypted state and retry help with temporary interruptions, but authoritative authentication, paper release, policy enforcement, scoring, and signed receipts depend on the backend.
13. **Client-machine trust still matters.** A user with administrative or physical control of an unmanaged computer may bypass OS/application restrictions. Use institution-controlled devices.
14. **Key management is operationally critical.** Locally generated development keys are convenient, but production needs controlled provisioning, backup, rotation, access restrictions, and recovery procedures.
15. **Time accuracy is critical.** Exam windows and final release are server-derived, so the security node's system clock must be synchronized and protected.
16. **The platform does not replace examination governance.** Identity checks, invigilation, accessibility accommodations, incident response, appeals, evidence retention, privacy notices, and legal compliance must be supplied by the operating institution.

## 15. Testing and pre-deployment validation

Run the automated suite:

```powershell
python -m pytest tests -q
```

Also test manually on the exact production hardware:

- All five staff roles and rejected permissions.
- Student registration, assignment, login windows, duplicate sessions, and deactivation.
- Every question renderer used by the exam.
- Network loss and restoration.
- Timer correction and automatic submission.
- Manual submission and receipt verification.
- Risk events, lock/unlock, and audit visibility.
- Final-five-minute policy before and inside the allowed window.
- Forensic tracing and both export formats.
- Kiosk startup, protocol registration, fullscreen behavior, and OS policies.
- Backup restoration and secret recovery in a separate test environment.

Do not make the first complete end-to-end run on a live examination day.

## 16. Important API locations for operators

- Health: `GET /api/v1/health`
- Staff login/logout: `POST /api/v1/admin/auth/login`, `POST /api/v1/admin/auth/logout`
- Dashboard and live sessions: `GET /api/v1/admin/dashboard`, `GET /api/v1/admin/live-sessions`
- Staff: `/api/v1/admin/staff`
- Students: `/api/v1/admin/students`
- Exams: `/api/v1/admin/exams`
- Questions: `/api/v1/admin/questions`
- Submissions: `GET /api/v1/admin/submissions`
- Audit logs: `GET /api/v1/admin/audit-logs`
- Forensics: `POST /api/v1/admin/forensic/trace`
- Student authentication: `POST /api/v1/student/authenticate`
- Student paper: `GET /api/v1/student/exam`
- Heartbeat/autosave: `POST /api/v1/student/heartbeat`, `POST /api/v1/student/autosave`
- Submission: `POST /api/v1/student/submit`
- Receipt verification: `GET /api/v1/student/receipt/{receipt_hash}/verify`

These endpoints are implementation references. Normal users should use the dashboard and kiosk rather than calling APIs manually.

## 17. Support information to collect

When reporting a problem, provide:

- Application version and operating system.
- User role, without sharing the password or complete secret tokens.
- Exact time and timezone.
- Exam ID and, when appropriate, masked Student UUID or Staff ID.
- Exact on-screen error.
- Backend console error and relevant audit-event ID.
- Whether the backend health endpoint responded.
- Whether the issue reproduces in a safe test examination.

Never post production passwords, encryption keys, bearer tokens, complete student records, live papers, or unredacted forensic evidence in a public issue.
