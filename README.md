# 🛡️ OWASP API Top 10 (2023) Automated Vulnerability Scanner

An automated security scanning tool designed to detect, analyze, and report vulnerabilities based on the **OWASP API Security Top 10 (2023)** standard, enhanced with AI-driven remediation insights and a real-time interactive dashboard.

---

## 🏗️ Project Architecture

```text
owasp-api-scanner/
├── core/               # OpenAPI/Swagger parser & main scanning engine
├── modules/            # OWASP API Top 10 vulnerability detection modules (BOLA, Auth, BFLA, etc.)
├── ai_engine/          # Sensitive data sanitizer & AI remediation generator
├── dashboard/          # Streamlit web UI, SQLite scan history & PDF report generator
├── vulnerable_api/     # Intentionally vulnerable target API for testing & benchmarking
├── tests/              # Automated integration & schema validation tests (Pytest)
├── docs/               # Postman collections, data contracts & QA documentation
└── requirements.txt    # Project dependencies