# Windows Brute-Force Detection & Investigation

## Project Overview

This project simulates a SOC investigation of Windows authentication events using Python and Splunk Enterprise.

The investigation focuses on repeated failed logins, incorrect-password activity, multi-account targeting, account lockouts and suspicious successful authentication following prior failures.

The objective was to analyze Windows Security logs, develop SPL detections, correlate authentication events and document investigation findings using a structured SOC workflow.

## Environment

| Component | Details |
|---|---|
| SIEM | Splunk Enterprise |
| Data source | Windows Security Event Logs |
| Dataset | Sample CSV dataset |
| Index | `windows` |
| Analysis | Python / pandas |
| Query language | SPL |
| ATT&CK | MITRE ATT&CK |

## Investigation Summary

| Event | Count |
|---|---:|
| Total events | 74 |
| Failed logons (4625) | 67 |
| Successful logons (4624) | 6 |
| Account lockouts (4740) | 1 |

### Key Findings

- Repeated failed authentication attempts from a single source against multiple accounts.
- Incorrect-password activity identified through Windows SubStatus analysis.
- Multi-account targeting behavior identified.
- Suspicious successful authentication following prior failed login activity.
- Five SPL detection searches successfully executed and validated against the sample dataset.

## Validated SPL Detections

| # | Detection | Status |
|---|---|---|
| 1 | Repeated failed logins by source IP, account and computer | Validated |
| 2 | Incorrect-password attempts | Validated |
| 3 | Multiple accounts targeted from one source IP | Validated |
| 4 | Successful login following prior failed login activity | Validated |
| 5 | Successful login following failures against multiple accounts | Validated |

## Investigation Tools

- Splunk Enterprise
- SPL
- Python 3
- pandas
- Windows Security Event IDs 4624, 4625 and 4740
- MITRE ATT&CK

## Project Structure

```text
windows-brute-force-detection/
├── analysis/
│   ├── analyze_windows_logs.py
│   ├── METHODOLOGY.md
│   └── results/
├── dataset/
│   ├── windows_security.csv
│   └── README.md
├── mitre/
│   └── attack_mapping.md
├── queries/
│   ├── 01_brute_force_by_source_ip.spl
│   ├── 02_wrong_password_attempts.spl
│   ├── 03_multiple_accounts_from_one_ip.spl
│   ├── 04_failed_then_successful_login.spl
│   └── 05_success_after_multi_account_failures.spl
├── reports/
│   ├── incident_report.md
│   ├── incident_investigation.md
│   ├── splunk_validation.md
│   └── validation_results.md
└── screenshots/
```

## Documentation

- [Incident Investigation Report](reports/incident_investigation.md)
- [Splunk Validation Report](reports/splunk_validation.md)
- [Python Validation Results](reports/validation_results.md)
- [MITRE ATT&CK Mapping](mitre/attack_mapping.md)
- [Python Analysis Methodology](analysis/METHODOLOGY.md)
- [SPL Detection Queries](queries/)

## Investigation Limitations

This investigation was performed using sample data in a laboratory environment.

The source IP addresses in the dataset are reserved documentation addresses. Suspicious authentication correlations are investigative indicators and do not independently establish account compromise.

The SPL searches were validated against historical sample data and were not deployed as real-time production alerts.

## Skills Demonstrated

- SIEM data ingestion and indexing
- Windows authentication log analysis
- SPL search and detection development
- Brute-force pattern identification
- Multi-account authentication analysis
- Event correlation
- Python log analysis
- MITRE ATT&CK mapping
- SOC investigation documentation
- Evidence-based incident assessment

## Disclaimer

This project was developed for educational and portfolio purposes using sample security event data. No real systems or users were targeted.
