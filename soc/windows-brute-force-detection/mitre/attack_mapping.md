# MITRE ATT&CK Mapping

This project investigates Windows authentication patterns associated with repeated failed logins, multi-account targeting and suspicious successful authentication following prior failures.

The mappings below represent potential behavioral associations identified during the lab investigation. They do not confirm that an attacker used these techniques.

| Technique | ATT&CK ID | Observed behavior | Detection |
|---|---|---|---|
| Brute Force | T1110 | Repeated failed authentication attempts | Detection 1 |
| Password Guessing | T1110.001 | Repeated incorrect-password attempts | Detection 2 |
| Brute Force | T1110 | One source targeting multiple accounts | Detection 3 |
| Valid Accounts | T1078 | Successful authentication following prior failures | Detection 4 |
| Brute Force / Valid Accounts | T1110 / T1078 | Successful authentication following failures against multiple accounts | Detection 5 |

## Detection Coverage

### T1110 — Brute Force

Repeated authentication failures were observed from a single source against multiple accounts.

### T1110.001 — Password Guessing

Incorrect-password failures were identified using Windows Security Event 4625 and SubStatus `0xC000006A`.

### T1078 — Valid Accounts

Successful authentication events following repeated failed attempts were correlated for investigation. The successful login alone does not establish misuse of valid credentials.

## Limitations

- These mappings are behavioral hypotheses based on sample data.
- The lab does not confirm adversary attribution.
- The sample source IPs are reserved documentation addresses.
- ATT&CK mapping is not proof of malicious activity.
