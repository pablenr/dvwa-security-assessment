# DVWA Security Assessment

A hands-on security assessment of Damn Vulnerable Web Application (DVWA),
covering SQL Injection and Stored Cross-Site Scripting across DVWA's Low,
Medium, and High security tiers. Includes a full PDF report written in a
professional pentest-report format, plus a custom Python tool that
automates payload testing.

This project was developed as part of my self-directed cybersecurity
learning, in preparation for a Master's program in the field.

## What's in this repo

- **[`report/DVWA_Security_Assessment_Report.pdf`](report/DVWA_Security_Assessment_Report.pdf)**
  — the full report: executive summary, risk matrix, four documented
  findings (SQL Injection, insecure password storage, Stored XSS, verbose
  error disclosure) with CVSS scoring, screenshots, root cause analysis,
  and remediation guidance for each.

- **[`scripts/dvwa_sqli_scanner.py`](scripts/dvwa_sqli_scanner.py)** — a
  Python script that automates SQL Injection payload testing against DVWA's
  Low and Medium tiers: handles login, CSRF tokens, per-tier security level
  switching, and classifies each payload's result (full data extraction vs.
  partial information leak vs. blocked).

## Key findings (summary)

| ID | Finding | Severity | Tiers affected |
|----|---------|----------|------------------|
| F-01 | SQL Injection in `id` parameter | Critical | Low, Medium (partial) |
| F-02 | Insecure password storage (unsalted MD5) | High | All |
| F-03 | Stored XSS in guestbook field | High | Low |
| F-04 | Verbose SQL error disclosure | Medium | Medium, High |

Full detail, screenshots, and remediation steps are in the PDF report.

## Running the automation script

```bash
cd scripts
pip install -r requirements.txt
python dvwa_sqli_scanner.py --url http://localhost --user admin --password password
```

See [`scripts/README.md`](scripts/README.md) for full usage details and an
explanation of the detection logic.

## Scope and responsible use

All testing was performed exclusively against a DVWA instance deployed
locally by the author in an isolated Docker container, for educational
purposes. No third-party systems were accessed. DVWA is intentionally
vulnerable software distributed for security training.
