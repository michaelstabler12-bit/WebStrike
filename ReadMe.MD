WebStrike 1.0

Python-Based Web Application Security Assessment Toolkit

Developed by Michael Stabler

Overview

WebStrike is a Python-based security assessment toolkit designed to help users identify common web application security weaknesses in authorized testing environments.

The project combines reconnaissance, security analysis, risk scoring, and reporting into one interactive application.

Features

- DNS Reconnaissance
- Domain Information Lookup
- HTTP Security Header Analysis
- TLS Certificate Inspection
- Cookie Security Analysis
- Approved TCP Port Inspection
- Web Misconfiguration Checks
- Security Findings Dashboard
- Risk Scoring System
- JSON Report Generation
- PDF Report Generation
- Automated Self-Tests
- Target Authorization Manager

Technology

- Python 3
- Socket
- SSL
- urllib
- JSON
- Threading
- ReportLab (optional PDF reporting)

Installation

1. Download or clone this repository.
2. Open the project in a Python environment.
3. Run the application:

python WebStrike.py

For Android, the application can be run using Pydroid 3.

Usage

1. Launch WebStrike.
2. Register a target you own or have explicit permission to assess.
3. Select the desired security assessment.
4. Review the findings and recommendations.
5. Generate reports when needed.
6. Run automated self-tests using the application menu.

Responsible Use

WebStrike is intended for educational purposes and authorized security assessments only.

Only assess systems you own or have explicit permission to test.

This tool does not provide a guarantee that a website is secure or identify every possible vulnerability.

Project Limitations

- Uses a predefined list of TCP ports.
- Performs non-destructive checks.
- Does not perform password attacks or exploitation.
- Security findings require manual verification.
- PDF reporting requires the optional ReportLab package.
- Risk scoring is a simplified project-specific scoring system, not CVSS.

Developer

Michael Stabler

This project was developed with AI-assisted coding and hands-on testing as part of my continued learning in Python programming and cybersecurity.

License

MIT License
