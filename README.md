<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:07111F,50:063B50,100:00D9FF&height=190&section=header&text=AEGIS%20SOC&fontSize=58&fontColor=EAFBFF&animation=twinkling&fontAlignY=38&desc=SECURITY%20OPERATIONS%20CENTER&descAlignY=60&descSize=17" width="100%" alt="AEGIS Security Operations Center banner"/>

<br/>

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=17&duration=3000&pause=900&color=00D9FF&center=true&vCenter=true&width=800&lines=MONITOR.+DETECT.+INVESTIGATE.+RESPOND.;A+DEFENSIVE+SECURITY+OPERATIONS+PLATFORM;FROM+SECURITY+EVENTS+TO+INVESTIGATIVE+ACTION" alt="Animated AEGIS introduction"/>

<br/>

![Defensive Security](https://img.shields.io/badge/Focus-Defensive%20Security-00D9FF?style=for-the-badge)
![Status](https://img.shields.io/badge/Environment-Demonstration-00BFA6?style=for-the-badge)
![Frontend](https://img.shields.io/badge/Frontend-React%20%7C%20TypeScript-3178C6?style=for-the-badge)
![Backend](https://img.shields.io/badge/Backend-Python%20%7C%20FastAPI-009688?style=for-the-badge)

<br/>

**A unified Security Operations Center demonstration platform for monitoring, detecting, investigating and responding to simulated security activity.**

</div>

---

## 🛡️ About AEGIS

AEGIS is a defensive security operations dashboard designed to demonstrate how a Security Operations Center (SOC) analyst can move from security-event monitoring to investigation, response and reporting.

The platform brings multiple SOC workflows together in one interface, combining a React and TypeScript frontend with a Python FastAPI backend.

It is designed as a practical learning and demonstration environment for defensive security operations.

> **Environment classification:** AEGIS uses simulated demonstration data. It is not represented as a production SIEM or as a live enterprise security monitoring service.

## ⚡ Core Capabilities

| Capability | Description |
|---|---|
| 🌐 Security Monitoring | Review security activity through the SOC dashboard and event stream. |
| 🚨 Incident Detection | Review detected events and investigate incident priorities and statuses. |
| 🔎 Investigation | Examine incident details and maintain investigation records. |
| 📁 Case Management | Create and update cases and attach investigation evidence. |
| 🧠 Threat Intelligence | Work with indicators of compromise (IOCs) and threat analytics. |
| 🖥️ Asset Visibility | Review tracked assets and associated security information. |
| ⚔️ Response Simulation | Demonstrate defensive response and mitigation workflows. |
| 📑 Reporting | Generate demonstration summaries and export report data as CSV. |
| 🔐 Authentication | Demonstrate login, sessions and role-based access controls. |
| 🧾 Audit Trail | Review audit records and verify audit-chain integrity. |

## 🔄 SOC Operations Lifecycle

<div align="center">

| STAGE | OPERATION |
|:---:|---|
| 01 | 🌐 **MONITOR** — Observe security events and activity. |
| 02 | 🚨 **DETECT** — Identify suspicious activity and incidents. |
| 03 | 🔎 **INVESTIGATE** — Examine evidence, indicators and incident context. |
| 04 | ⚔️ **RESPOND** — Demonstrate mitigation and response actions. |
| 05 | 📑 **REPORT** — Document findings and produce operational summaries. |

</div>

## 🧰 Technology Stack

<div align="center">

### Frontend

<img src="https://skillicons.dev/icons?i=react,typescript,vite,html,css&theme=dark" alt="React TypeScript Vite HTML CSS technology icons"/>

### Backend and Data

<img src="https://skillicons.dev/icons?i=python,fastapi,sqlite&theme=dark" alt="Python FastAPI SQLite technology icons"/>

### Development and Version Control

<img src="https://skillicons.dev/icons?i=git,github,vscode,linux&theme=dark" alt="Git GitHub VS Code Linux technology icons"/>

</div>

### Animated Technology Orbit

<div align="center">

<img src="./assets/tech-orbit.svg" width="100%" alt="Animated AEGIS technology orbit showing React, TypeScript, Python, FastAPI, SQLite and Vite"/>

</div>

## 🏗️ Architecture

```text
AEGIS SOC
│
├── Frontend
│   ├── React
│   ├── TypeScript
│   ├── Vite
│   └── CSS
│
├── Backend
│   ├── Python
│   ├── FastAPI
│   ├── SQLAlchemy
│   └── Pydantic
│
├── Database
│   └── SQLite
│
└── Operations
    ├── Monitoring
    ├── Detection
    ├── Investigation
    ├── Response Simulation
    ├── Threat Analytics
    └── Reporting
```

## 🚀 Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/Ireogueche/soc-operations-dashboard.git
cd soc-operations-dashboard
```

### 2. Install frontend dependencies

```bash
npm install
```

### 3. Configure the Python backend

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

### 4. Start the backend

```bash
uvicorn backend.main:app --reload
```

The API documentation is normally available at:

- API documentation: `http://127.0.0.1:8000/docs`
- API root: `http://127.0.0.1:8000`

### 5. Start the frontend

Open a second terminal in the project directory:

```bash
npm run dev
```

Open the local development URL printed by Vite.

## 📊 Demonstration Reporting

AEGIS includes a demonstration reporting workflow.

The designated demonstration report is:

| Field | Value |
|---|---|
| Report name | Demonstration Summary |
| Report ID | `AEGIS-DEMO-001` |
| Classification | Simulated demonstration data |
| Contents | Executive summary, incident/event/asset statistics, priority observations and recommended analyst actions |
| Output | Print and save report functionality |

The incident response workflow is intended to contribute mitigation steps and verification results to incident records and reports.

## 🔐 Security Scope

AEGIS is a defensive security demonstration project.

- Demonstrates SOC workflows using simulated activity.
- Provides investigation and case-management workflows.
- Demonstrates audit records and integrity verification.
- Includes demonstration authentication and role controls.
- Does not claim to provide live enterprise telemetry.
- Does not claim to replace a production SIEM, EDR or incident-response platform.

## 🧪 Development Checks

Run the following checks from the project directory:

```bash
npm run lint
npm run build
```

Run backend tests with:

```bash
source .venv/bin/activate
pytest
```

## 🗺️ Project Direction

AEGIS aims to demonstrate a connected defensive-security workflow in which analysts can:

- Monitor security activity.
- Detect and prioritize incidents.
- Investigate suspicious events.
- Preserve evidence and manage cases.
- Demonstrate mitigation and response.
- Review audit history.
- Produce structured reports.

The focus is operational visibility, clear investigation workflows and practical defensive-security learning.

## 🤝 Contributing

Contributions, suggestions and improvements are welcome.

1. Fork the repository.
2. Create a feature branch.
3. Make focused changes.
4. Test the changes.
5. Submit a pull request.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=18&duration=2800&pause=1000&color=00D9FF&center=true&vCenter=true&width=700&lines=DEFEND.+INVESTIGATE.+VERIFY.;VISIBILITY+IS+THE+FIRST+STEP+TO+DEFENCE." alt="AEGIS closing animation"/>

<br/>

**AEGIS — DEFENSIVE SECURITY OPERATIONS**

<sub>Built for practical SOC learning, investigation and defensive-security demonstration.</sub>

<br/><br/>

![GitHub last commit](https://img.shields.io/github/last-commit/Ireogueche/soc-operations-dashboard?style=flat-square&color=00D9FF)
![GitHub repo size](https://img.shields.io/github/repo-size/Ireogueche/soc-operations-dashboard?style=flat-square&color=00BFA6)

</div>
