# SOC Incident Investigation Report

## Case Overview

| Field | Details |
|---|---|
| Case name | Windows Authentication Anomaly Investigation |
| Investigation type | Password-guessing and authentication correlation |
| Environment | Windows Security Logs / Splunk Enterprise |
| Data source | Sample Windows Security Event Log dataset |
| SIEM index | `windows` |
| Total events | 74 |
| Status | Lab investigation completed |

## 1. Executive Summary

An investigation of Windows authentication events identified repeated failed login attempts against multiple accounts, incorrect-password activity, an account lockout, and a suspicious successful login following prior failed authentication attempts.

The findings are consistent with password-guessing activity and warrant further investigation. However, the available sample logs do not establish that an account was compromised.

## 2. Initial Findings

The dataset contained:

| Event ID | Event description | Count |
|---|---|---:|
| 4625 | Failed logon | 67 |
| 4624 | Successful logon | 6 |
| 4740 | Account lockout | 1 |

A source IP, `203.0.113.88`, generated repeated failed login attempts against four accounts, with a total of 60 failures.

The failure records included incorrect-password and invalid-username activity.

## 3. Multi-Account Authentication Activity

The source `203.0.113.88` was identified in the failed authentication records.

The activity included attempts against:

- Administrator
- admin
- administrator1
- scanner

The activity was consistent with password-guessing attempts against multiple accounts.

An account lockout event was also present for the Administrator account. The lockout record did not establish the source IP, so the lockout was not directly attributed to the source above.

## 4. Suspicious Successful Authentication

A successful login correlation was identified involving:

| Field | Value |
|---|---|
| Source IP | `198.51.100.199` |
| Account | `temp_intern` |
| Computer | `NIMBUS-FS01` |
| Logon type | 10 |
| Prior failed logins | 7 |
| Distinct accounts previously targeted | 7 |

The successful login was preceded by repeated failed login activity from the same source IP within the investigation window.

This pattern is suspicious and requires further investigation. The failed attempts involved accounts different from the successful account, and the available records alone do not prove that the successful login was malicious.

## 5. Detection and Analysis

Five SPL searches were executed and validated:

1. Repeated failed logins by source IP, account and computer.
2. Incorrect-password attempts.
3. Multiple accounts targeted from one source IP.
4. Successful login following prior failed login activity.
5. Successful login following failures against multiple accounts.

The Splunk findings were consistent with the previously performed Python analysis.

## 6. MITRE ATT&CK Mapping

| Technique | ID | Relevance |
|---|---|---|
| Brute Force | T1110 | Repeated failed authentication attempts |
| Password Guessing | T1110.001 | Repeated password attempts against accounts |
| Valid Accounts | T1078 | Successful authentication requiring investigation |

These mappings represent potential behaviors suggested by the observed patterns, not confirmed attacker techniques.

## 7. Recommended Analyst Response

In a real SOC environment, the recommended investigation steps would include:

1. Review the successful login and surrounding authentication events.
2. Confirm whether the account owner recognizes the activity.
3. Verify whether the logon type and workstation are expected.
4. Review the account's activity following the successful login.
5. Correlate with endpoint, network and other available security telemetry.
6. If compromise is confirmed, follow the organization's incident response procedures for containment and credential remediation.

## 8. Limitations

- This investigation was performed using sample data.
- The source IPs are reserved documentation addresses.
- The account lockout event did not independently identify the source IP.
- Failed login activity followed by a successful login is suspicious but does not prove compromise.
- Logon type 10 is commonly associated with remote interactive access, but the event alone does not establish malicious remote access.
- No live endpoint investigation or containment action was performed.

## 9. Conclusion

The investigation successfully demonstrated the ingestion, analysis and correlation of Windows Security events using Splunk Enterprise.

Five authentication-focused detections were validated against sample data, and suspicious patterns were identified and documented. The exercise demonstrates practical skills in SIEM querying, authentication analysis, event correlation, investigation documentation and evidence-based assessment.
