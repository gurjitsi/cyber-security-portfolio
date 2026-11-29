# Splunk Detection Validation

## Environment

- **SIEM:** Splunk Enterprise
- **Operating System:** macOS (Apple Silicon / ARM)
- **Index:** `windows`
- **Dataset:** `windows_security.csv`
- **Total indexed events:** 74

## Data Verification

The imported dataset was validated in Splunk using event counts.

| Event ID | Description | Count |
|---|---|---:|
| 4624 | Successful logons | 6 |
| 4625 | Failed logons | 67 |
| 4740 | Account lockouts | 1 |
| **Total** | | **74** |

The event counts matched the results of the Python analysis.

## Detection 1 — Repeated Failed Logins

**Objective:** Identify repeated failed login attempts by source IP, username and host.

**Detection logic:** Group Event ID 4625 events by source IP, target account and computer, identifying groups with five or more failures.

**Result:** Four result rows were identified. The source `203.0.113.88` generated 60 failed login attempts across four accounts.

**Assessment:** Consistent with password-guessing activity.

## Detection 2 — Incorrect Password Attempts

**Objective:** Identify repeated failures associated with incorrect passwords.

**Detection logic:** Filter Event ID 4625 using SubStatus `0xC000006A` and identify repeated failures.

**Result:** One matching result row was identified. The dataset contained 43 incorrect-password failures.

**Assessment:** Repeated incorrect-password attempts were identified.

## Detection 3 — Multiple Accounts Targeted

**Objective:** Detect a source IP targeting multiple user accounts.

**Detection logic:** Group failed login events by IP address and host, counting distinct target accounts.

**Result:** The source `203.0.113.88` was identified targeting four accounts, with 60 failed attempts.

**Assessment:** Consistent with multi-account password-guessing activity.

## Detection 4 — Successful Login After Prior Failures

**Objective:** Identify successful logins preceded by repeated failed login activity from the same IP.

**Detection logic:** Correlate failed and successful login events within a rolling 30-minute window.

**Result:** A suspicious correlation was identified involving source `198.51.100.199` and the account `temp_intern`, following seven previous failures.

**Assessment:** Requires further investigation. The correlation does not establish that the account was compromised.

## Detection 5 — Successful Login After Failures Against Multiple Accounts

**Objective:** Identify successful logins following repeated failures against multiple distinct accounts from the same source IP.

**Detection logic:** Correlate successful logins with at least five previous failed logins against at least three distinct accounts within a rolling 30-minute window.

**Result:** A matching event was identified involving:

- Source IP: `198.51.100.199`
- Successful account: `temp_intern`
- Previous failed logins: 7
- Distinct targeted accounts: 7
- Logon type: 10

**Assessment:** Suspicious correlation requiring further investigation. This is not sufficient evidence to confirm compromise.

## Validation Summary

All five SPL detection searches executed successfully against the imported dataset.

The Splunk event counts and investigative findings were consistent with the previously performed Python analysis.

## Limitations

- This investigation was performed using a sample dataset in a laboratory environment.
- Both source IP addresses are reserved documentation addresses.
- Correlation between failed and successful logins does not independently prove malicious activity or account compromise.
- The searches were validated against historical sample data and were not deployed as real-time production alerts.
