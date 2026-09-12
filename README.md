# Astra-Scan

**Astra-Scan** is a full-stack web application security assessment platform designed to automate reconnaissance, crawling, vulnerability detection, evidence collection, reporting, and scan management through a unified operator interface.

It combines a **Python/FastAPI security engine**, a **Next.js/React web interface**, and an optional **Windows desktop runtime** into a single security testing workflow.

> **Status: Completed**

![Astra-Scan](Astra-Scan.png)

---

## Overview

Astra-Scan provides a centralized workflow for assessing web applications and their exposed attack surface.

The platform is built around a modular scanning architecture that can:

* Discover application endpoints through crawling
* Analyze HTTP requests and responses
* Perform passive security analysis
* Execute active vulnerability checks
* Analyze forms and parameters
* Detect and correlate security findings
* Fingerprint application technologies
* Perform surface and metadata assessment
* Use CVE and exploit intelligence to enrich findings
* Assign severity and posture scores
* Collect evidence for findings
* Generate structured security reports
* Schedule scans and monitor running operations
* Support authenticated scanning workflows
* Import and manage custom payloads
* Send scan-related email alerts
* Provide a web-based operator dashboard
* Run as a packaged Windows desktop application

The goal is to reduce repetitive manual work during web application security assessments while keeping the scanning pipeline modular and extensible.

---

## Key Features

### Reconnaissance & Discovery

* Same-domain web crawling
* Stateful crawler operation
* Endpoint and surface discovery
* Metadata and exposed-surface probing
* Technology fingerprinting
* IP and host resolution
* Configurable scan controls and runtime limits

### Vulnerability Detection

Astra-Scan includes modular active and passive detection capabilities covering areas such as:

* Injection-oriented checks
* Cross-site scripting indicators
* Open redirect detection
* Security header analysis
* Authentication and authorization weaknesses
* Information disclosure
* Misconfiguration detection
* Exposed files and application surfaces
* Form-based security checks
* Additional application-level security findings

Detection modules are organized through a module registry so the scanning engine can coordinate different assessment capabilities.

### Request & Response Analysis

The request engine provides the foundation for application interaction and analysis.

It supports:

* HTTP request execution
* Response inspection
* HTTP fallback handling
* Parameter and form analysis
* Evidence extraction
* Response-based confidence analysis
* Request/response correlation

### Active & Passive Scanning

Astra-Scan separates security assessment into active and passive analysis.

**Passive analysis** evaluates application behavior and responses without intentionally modifying application state where possible.

**Active analysis** sends security-testing requests and payloads to identify behavior associated with vulnerabilities.

This separation helps organize findings and provides a clearer scanning workflow.

### Authentication & Authenticated Scanning

The platform includes support for authenticated scanning workflows, allowing security assessments to operate against applications where protected functionality requires an authenticated session.

Authentication-related functionality includes:

* User authentication
* Session/token handling
* Protected scan workflows
* Password recovery flow
* Authenticated assessment support

External authentication services can be configured through environment variables where required.

### Finding Intelligence

Findings are processed through several layers of analysis:

* Finding taxonomy
* Finding fingerprinting
* Duplicate/correlation handling
* Evidence collection
* Confidence analysis
* Severity classification
* Posture scoring

This helps transform raw scanner observations into more useful security findings.

### CVE & Exploit Intelligence

Astra-Scan contains intelligence components that can enrich application findings with:

* Technology-related vulnerability information
* CVE information
* Exploit intelligence
* Additional contextual security information

These components are intended to provide additional context around discovered technologies and vulnerabilities rather than treating scanner output as an isolated result.

### ML-Assisted Analysis

The backend contains machine-learning components for classification and analysis.

These components include:

* ML classifier
* ML processing pipeline
* Finding classification support

ML output is used as an additional analysis layer within the security assessment workflow.

### Reporting

Astra-Scan provides structured security reporting capabilities including:

* Finding details
* Severity information
* Evidence
* Finding fingerprints
* Scan metadata
* Report storage
* Report manifests
* Security posture information

Reports can be accessed through the web interface for review and analysis.

### Scan Scheduling & Operations

The platform includes scan-management functionality for:

* Starting scans
* Tracking scan jobs
* Monitoring running operations
* Scan controls and limits
* Scheduled scans
* Runtime state management
* Scan recovery and registry handling
* Email alerts

The operations interface provides visibility into active and completed scan jobs.

---

## Architecture

Astra-Scan is organized into three primary layers:

```text
                    ┌──────────────────────────┐
                    │      Astra-Scan UI       │
                    │ Next.js / React / TS     │
                    └────────────┬─────────────┘
                                 │
                                 │ HTTP API
                                 ▼
                    ┌──────────────────────────┐
                    │     FastAPI Backend      │
                    │  API + Auth + Runtime    │
                    └────────────┬─────────────┘
                                 │
                                 ▼
              ┌────────────────────────────────────┐
              │       Security Scanning Engine     │
              │                                    │
              │ Request Engine                     │
              │ Crawler                            │
              │ Active / Passive Detectors         │
              │ Form Attack Engine                 │
              │ Surface Assessment                 │
              │ Technology Fingerprinting          │
              │ CVE / Exploit Intelligence         │
              │ Finding Correlation                │
              │ Posture Scoring                    │
              │ Reporting                          │
              └────────────────────────────────────┘
                                 │
                                 ▼
                    ┌──────────────────────────┐
                    │   Desktop Runtime        │
                    │ PyWebView / Packaging    │
                    └──────────────────────────┘
```

The backend acts as the control plane and coordinates scanning, runtime state, findings, reporting, authentication, scheduling, and supporting intelligence services.

The frontend provides the operator-facing experience for authentication, scan creation, live operations, reports, scheduling, and profile/settings functionality.

The desktop layer packages the application into a standalone Windows experience.

---

## Technology Stack

### Backend

* Python
* FastAPI
* Uvicorn
* Pydantic
* Pydantic Settings
* HTTPX
* BeautifulSoup
* Playwright
* ReportLab
* Pillow
* PyStray

### Frontend

* Next.js
* React
* TypeScript
* Tailwind CSS
* Recharts
* Framer Motion
* Three.js
* Radix UI
* Lucide React

### Desktop

* Python
* PyWebView
* PyStray
* Pillow
* PyInstaller
* Inno Setup

### Testing

* Python
* Pytest-based test modules

---

## Project Structure

```text
Astra-Scan/
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── models/
│   │   ├── runtime/
│   │   └── services/
│   │
│   ├── .env.example
│   └── requirements.txt
│
├── frontend/
│   ├── app/
│   ├── components/
│   ├── lib/
│   ├── public/
│   ├── package.json
│   └── package-lock.json
│
├── desktop/
│   ├── launcher.py
│   ├── Astra-Scan-onefile.spec
│   └── build-portable.ps1
│
├── installer/
│   ├── Astra-Scan-Setup.iss
│   └── build-installer.ps1
│
├── scripts/
│   └── smoke_scan_controls.py
│
├── tests/
│   └── security and scanner test modules
│
├── Astra-Scan.png
├── forgot_password_email.html
└── README.md
```

---

## Getting Started

### Prerequisites

Install:

* Python 3
* Node.js and npm
* Git

Some browser-driven functionality uses Playwright.

### 1. Clone the repository

```bash
git clone <your-repository-url>
cd Astra-Scan
```

### 2. Configure the backend

Create the environment file from the provided example:

```bash
cd backend
cp .env.example .env
```

On Windows:

```powershell
Copy-Item .env.example .env
```

Update the environment variables required for the features you intend to use.

**Do not commit `.env` or other credential files to the repository.**

### 3. Install backend dependencies

```bash
pip install -r requirements.txt
```

If browser automation is required, install the Playwright browser dependencies according to your environment.

### 4. Install frontend dependencies

```bash
cd ../frontend
npm install
```

### 5. Start the application

Run the backend and frontend according to the configured development workflow.

Backend:

```bash
uvicorn app.main:app --reload
```

Frontend:

```bash
npm run dev
```

The frontend can then be opened through the local Next.js development server.

---

## Windows Desktop Build

Astra-Scan includes a desktop runtime for packaging the application as a Windows application.

### Build the frontend

From `frontend/`:

```bash
npm install
npm run build
```

### Build the portable executable

Use:

```text
desktop/Astra-Scan-onefile.spec
```

The desktop launcher is:

```text
desktop/launcher.py
```

It is responsible for starting the application runtime and opening the interface through the desktop shell.

### Build the installer

The repository also includes an Inno Setup installer configuration:

```text
installer/Astra-Scan-Setup.iss
```

The installer is intended to provide a conventional Windows installation experience with Start Menu and uninstall integration.

---

## Testing

The repository contains a dedicated test suite covering scanner functionality and supporting components.

The test modules cover areas including:

* End-to-end scan runtime
* Authenticated scanning
* Stateful crawling
* Request engine behavior
* Runtime limits
* Scan timeout handling
* Passive security rules
* Payload handling
* Form analysis
* Port probing
* Technology fingerprinting
* CVE intelligence
* Exploit intelligence
* Finding verification
* Finding fingerprinting
* Finding correlation
* Report storage
* Report manifests
* Email alerts
* Schedule handling
* ML classification
* Surface assessment
* Metadata probing

Run the test suite with:

```bash
pytest
```

Test execution may require the backend package to be available in the Python module path and the appropriate project dependencies to be installed.

---

## Security Design Considerations

Astra-Scan is itself a security-testing application, so the repository contains security-oriented components such as:

* Custom security-testing payloads
* Active request generation
* Vulnerability detectors
* Authentication testing workflows
* Response analysis
* Exploit/CVE intelligence
* Security assessment logic

These components are part of the scanner's intended functionality and should be used only against systems for which the operator has explicit authorization.

---

## Responsible Use

Astra-Scan is intended for:

* Authorized penetration testing
* Web application security assessments
* Security research
* Development and QA security testing
* Controlled laboratory environments
* Educational security experimentation

**Do not use Astra-Scan against systems or applications without appropriate authorization.**

The project is designed as a security assessment platform, and its active scanning functionality can generate requests intended to identify security weaknesses.

---

## Project Status

Astra-Scan is a completed project with an integrated:

* Security scanning backend
* Web-based operator interface
* Scan management workflow
* Finding and reporting pipeline
* Authentication support
* Scheduling functionality
* Security intelligence components
* Automated test suite
* Windows desktop packaging path

The project is structured as a modular platform so additional detection modules and analysis capabilities can be incorporated without redesigning the entire scanning workflow.

---

## Why Astra-Scan?

The project demonstrates the combination of **software engineering and application security** rather than treating security as a separate toolset.

From a software-development perspective, Astra-Scan demonstrates experience with:

* Full-stack application development
* REST API design
* TypeScript and React
* Python backend development
* Modular service architecture
* Asynchronous/runtime workflows
* Authentication and session handling
* State management
* File/report generation
* Testing
* Desktop application packaging
* Build and deployment workflows

At the same time, the application incorporates practical security engineering concepts including web crawling, vulnerability detection, request analysis, finding correlation, security posture assessment, and vulnerability intelligence.

---

## Disclaimer

Astra-Scan is provided for authorized security testing and educational purposes.

The developer is not responsible for misuse of the software or for security testing performed without appropriate authorization.
