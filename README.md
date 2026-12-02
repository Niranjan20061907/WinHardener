<div align="center">

<img src=".github/banner.svg" width="100%" alt="WinHardener: CIS Windows 11 auditing and remediation for air-gapped OT endpoints" />

<img src="https://img.shields.io/badge/CIS_Benchmark-Windows_11_v5.0.0-0D1219?style=flat-square&labelColor=080B10" alt="CIS Windows 11 v5.0.0" />
<img src="https://img.shields.io/badge/controls-57-0D1219?style=flat-square&labelColor=080B10" alt="57 controls" />
<img src="https://img.shields.io/badge/python-3.10+-0D1219?style=flat-square&logo=python&logoColor=00FF9C&labelColor=080B10" alt="Python 3.10+" />
<img src="https://img.shields.io/badge/flask-3.x-0D1219?style=flat-square&logo=flask&logoColor=00D9FF&labelColor=080B10" alt="Flask 3" />
<img src="https://img.shields.io/badge/runtime-air--gapped-0D1219?style=flat-square&labelColor=080B10" alt="Air-gapped runtime" />

[Overview](#overview) · [Features](#features) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Getting started](#getting-started) · [Coverage](#what-gets-audited) · [Roadmap](#roadmap)

<sub>Built during an OT Security &amp; Industrial Networking internship at <b>Rockwell Automation</b></sub>

</div>

## Overview

Manually auditing a Windows endpoint against a CIS Benchmark is slow, repetitive and easy to get wrong. In **OT/ICS environments**, HMIs, historians and engineering workstations are often standalone and air-gapped, so the manual process doesn't scale at all.

**WinHardener** is a self-contained Flask application. It scans a Windows 11 machine against **57 controls from the CIS Microsoft Windows 11 Stand-alone Benchmark v5.0.0**, shows a live compliance score, and remediates failing controls individually, per category or all at once (in under 10 seconds). It needs no internet connection, external services or CDNs at runtime, so it runs cleanly inside isolated industrial networks.

## Features

| Capability | Details |
|---|---|
| **Live compliance score** | Pass / fail / error breakdown across all 57 controls |
| **Remediation** | Apply or reset a single control, a whole category, or everything |
| **Custom values** | Override the target value of a numeric control; it is stored locally and used by future scans |
| **Role-based access** | Administrator (audit + remediation) vs. Guest (read-only audit and export) |
| **PDF compliance reports** | Generated on demand with `fpdf2`: CIS ID, required vs. current value, status |
| **Activity log** | Every policy change is timestamped and recorded to JSON, with a log viewer in the UI |
| **Air-gap ready** | No CDN, telemetry or network calls at runtime |
| **Benchmark-traceable** | Every control maps to its CIS v5.0.0 recommendation ID |

## Screenshots

**Login: role-based access control**

<img src="docs/screenshots/login.PNG" width="760" alt="Login page with administrator and guest roles" />

**Hardening dashboard:** live compliance score with per-category Apply / Reset and PDF export

<img src="docs/screenshots/dashboard.PNG" width="760" alt="Dashboard showing the live compliance score" />

**Compliance report (PDF export):** executive summary plus a control-by-control breakdown

<img src="docs/screenshots/report.PNG" width="760" alt="Exported PDF compliance report" />

## Architecture

![WinHardener architecture](docs/screenshots/architecture.svg)

```text
WinHardener/
├── app.py               Flask app: routing, session auth, RBAC, scan / apply / reset, PDF export
├── policies.py          CIS control definitions: IDs, target values, categories (never hardcoded in the executor)
├── policy_executor.py   Engine: reads and applies policy through secedit, net accounts, reg, sc.exe
├── requirements.txt     Flask, fpdf2
├── static/              dashboard.js, style.css
├── templates/           login, dashboard, policy_category, logs
└── data/                created at runtime (git-ignored): scan_results.json, activity_log.json, custom_values.json
```

Policy state is read and written only through `subprocess` calls to built-in Windows tools: `secedit`, `net accounts`, `reg` and `sc.exe`. No third-party Windows automation libraries are used, which keeps the tool dependency-light and safe to run on locked-down endpoints. Scan results in `data/` feed both the dashboard and the PDF export, so a report always matches what the screen shows.

## Getting started

**Prerequisites:** Windows 11, Python 3.10+, and an **elevated (Administrator)** terminal, which registry writes and policy application need.

```powershell
git clone https://github.com/Niranjan20061907/WinHardener.git
cd WinHardener
pip install -r requirements.txt

# optional but recommended: set your own session secret
$env:SECRET_KEY = "<random-string>"

python app.py
```

Open `http://127.0.0.1:5000`. Sign in as **admin** for audit and remediation, or choose **Continue as Guest** for a read-only audit.

> **Before using this outside a lab:** the admin account and its default password are defined in `app.py` (`USERS`). Change them, and set `SECRET_KEY`. The server binds to `127.0.0.1` only, with Flask debug mode enabled for development.

## What gets audited

| Category | Controls | What it checks |
|---|:---:|---|
| **Password policy** | 7 | Length, history, max/min age, complexity, reversible encryption |
| **Account lockout policy** | 4 | Lockout threshold, duration, observation window, admin lockout |
| **Local policy** | 2 | User rights assignment (log on locally, back up files and directories) |
| **System services** | 44 | Startup state of 44 Windows services per CIS guidance |
| **Total** | **57** | |

Each control resolves to **PASS** (meets the requirement), **FAIL** (doesn't meet it; remediation available) or **ERROR** (couldn't be read, e.g. permissions or OS edition mismatch).

## Why this matters for OT/ICS

Most Windows hardening tools assume an internet-connected, domain-joined machine. WinHardener is built for the opposite case:

- **Air-gap compatible:** no internet, no cloud dependencies, no telemetry
- **Standalone-endpoint focus:** HMI/SCADA workstations, historian nodes, engineering stations
- **Non-disruptive auditing:** guest mode scans without changing anything
- **Operator-controlled remediation:** Apply/Reset actions are explicit and never automatic

## Benchmark reference

Controls are implemented from the **CIS Microsoft Windows 11 Stand-alone Benchmark, Version 5.0.0** ([cisecurity.org](https://www.cisecurity.org)). Every control in `policies.py` carries its CIS recommendation ID (e.g. `1.1.1`, `2.3.1`) for traceability.

## Roadmap

- [ ] Audit Policy controls (Event Log, Windows audit settings)
- [ ] SMBv1 / NetBIOS detection, a key OT attack surface (e.g. WannaCry-class exploits)
- [ ] Scheduled scans with alerting
- [ ] Scan history and compliance trend charts

## Disclaimer

This tool modifies Windows Registry and Local/Group Policy settings. Always test in a non-production environment before applying it to operational systems. The author and Rockwell Automation are not responsible for system instability caused by applying CIS hardening controls to production OT endpoints.

---

<div align="center"><sub><code>01 // SECURITY ENGINEERING</code> · part of <a href="https://github.com/Niranjan20061907">Niranjan K's portfolio</a> · <a href="https://www.linkedin.com/in/niranjan-krishnarajarajan-768625332/">LinkedIn</a></sub></div>
