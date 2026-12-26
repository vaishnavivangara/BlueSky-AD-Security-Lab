# INC-001 — Password Guessing and Account Lockout Investigation

## 1. Incident Summary

| Field | Details |
|---|---|
| Incident ID | INC-001 |
| Incident Type | Simulated Password Guessing |
| Analyst | Vaishnavi Vangara |
| Environment | BlueSky Active Directory Security Lab |
| Incident Date | December 24, 2026 |
| Assigned Severity | Medium |
| Status | Closed |
| Affected Account | soc.test |
| Source Workstation | WS01 |
| Source IP Address | 10.0.1.5 |
| Domain Controller | DC01 |
| MITRE ATT&CK | T1110.001 - Password Guessing |

## 2. Executive Summary

A controlled password-guessing simulation was conducted against a dedicated Active Directory test account.

Five consecutive incorrect password attempts originated from workstation WS01. The domain controller recorded Kerberos pre-authentication failures and enforced the configured account lockout policy.

The investigation correlated Windows Security events to identify the affected account, source workstation, authentication failure reason, and account lockout.

Successful authentication was subsequently verified after the account recovered.

## 3. Detection Criteria

The configured domain security policy included:

- Account lockout threshold: 5 failed attempts.
- Account lockout duration: 15 minutes.
- Reset account lockout counter: 15 minutes.

The investigation identified five Kerberos pre-authentication failures against the same account from the same source IP address within the configured observation window.

## 4. Incident Timeline

The following timestamps are based on the domain controller's recorded clock.

| Date and Time | Event ID | Activity |
|---|---|---|
| Dec 24, 19:11:11 | 4771 | First authentication failure |
| Dec 24, 19:15:30 | 4771 | Second authentication failure |
| Dec 24, 19:17:05 | 4771 | Third authentication failure |
| Dec 24, 19:18:18 | 4771 | Fourth authentication failure |
| Dec 24, 19:19:31 | 4771 | Fifth authentication failure |
| Dec 24, 19:19:31 | 4740 | Account locked out |

Total duration of password-guessing activity: 8 minutes and 20 seconds.

## 5. Evidence Analysis

### Event ID 4625 — Failed Logon

Observed on workstation WS01.

| Field | Observed Value |
|---|---|
| Target Account | soc.test |
| Domain | BLUESKY |
| Logon Type | 2 |
| Status | 0xC000006D |
| SubStatus | 0xC000006A |
| Logon Process | seclogo |
| Authentication Package | Negotiate |

The substatus indicated an incorrect password.

### Event ID 4771 — Kerberos Pre-Authentication Failure

Observed on domain controller DC01.

| Field | Observed Value |
|---|---|
| Account Name | soc.test |
| Service Name | krbtgt/BLUESKY |
| Client Address | ::ffff:10.0.1.5 |
| Failure Code | 0x18 |
| Pre-Authentication Type | 2 |

Failure code 0x18 indicates invalid Kerberos pre-authentication information, commonly caused by an incorrect password.

The client address is an IPv4-mapped IPv6 address representing 10.0.1.5.

Five matching events were identified.

### Event ID 4740 — Account Lockout

| Field | Observed Value |
|---|---|
| Locked Account | soc.test |
| Caller Computer | WS01 |
| Reporting System | DC01 |
| Subject | Local System |

The event confirmed that the domain controller enforced the configured account lockout threshold.

### Event ID 4624 — Successful Logon

A successful logon was subsequently recorded on WS01 on December 25, 2026, at 17:58:25 according to the workstation clock.

| Field | Observed Value |
|---|---|
| Account | soc.test |
| Domain | BLUESKY |
| Logon Type | 2 |
| Elevated Token | No |
| Workstation | WS01 |
| Logon Process | seclogo |

The account identity was independently confirmed using the whoami command.

## 6. Investigation Findings

- Five incorrect password attempts targeted one domain account.
- All five Kerberos failures originated from the same source IP.
- The activity occurred within the configured lockout observation window.
- The account lockout policy operated as expected.
- The account subsequently recovered and authenticated successfully.
- No unauthorized account compromise was demonstrated.

The activity represents a controlled password-guessing simulation rather than password spraying, which typically targets multiple accounts.

## 7. Response and Recovery

The configured account lockout policy automatically restricted further authentication attempts after the threshold was reached.

The account was subsequently verified as unlocked.

Recovery verification included:

1. Checking the Active Directory account status.
2. Confirming LockedOut was False.
3. Authenticating with the correct credentials.
4. Verifying the account identity using whoami.
5. Reviewing Event ID 4624.
6. Confirming the final account security baseline.

## 8. Recommended Production Response

For similar activity in a production environment:

- Validate whether the activity is authorized.
- Investigate the source endpoint.
- Review authentication activity for other accounts.
- Determine whether successful suspicious authentication occurred.
- Review endpoint and network telemetry.
- Reset compromised credentials when appropriate.
- Enforce multifactor authentication where supported.
- Escalate confirmed malicious activity according to incident response procedures.

## 9. MITRE ATT&CK Mapping

Technique: T1110.001 - Password Guessing

Tactic: Credential Access

Reference:
https://attack.mitre.org/techniques/T1110/001/

## 10. Investigation Limitations

This incident was intentionally generated in an authorized educational lab.

No real attacker or account compromise was involved.

The investigation used local Windows Security event logs rather than a centralized SIEM.

Workstation and domain controller timestamps were recorded separately. Cross-system timeline correlation requires time zone normalization.

The assigned severity is an illustrative lab classification, not a production risk assessment.

## 11. Final Disposition

Classification: Authorized Security Simulation

Detection: Successful

Account Lockout Enforcement: Successful

Account Recovery: Verified

Incident Status: Closed
