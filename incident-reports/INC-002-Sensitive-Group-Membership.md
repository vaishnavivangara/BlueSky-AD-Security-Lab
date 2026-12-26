# INC-002 — Sensitive Security Group Membership Investigation

## 1. Incident Summary

| Field | Details |
|---|---|
| Incident ID | INC-002 |
| Incident Type | Simulated Sensitive Group Membership Change |
| Analyst | Vaishnavi Vangara |
| Environment | BlueSky Active Directory Security Lab |
| Incident Date | December 26, 2026 (DC01 clock) |
| Assigned Severity | Medium |
| Status | Closed |
| Affected Account | soc.test |
| Target Group | SG-Privileged-Test |
| Domain | BLUESKY |
| Reporting System | DC01 |
| MITRE ATT&CK | T1098.007 - Additional Local or Domain Groups |

## 2. Executive Summary

A controlled security group membership modification was performed within the BlueSky Active Directory environment.

A dedicated test account, soc.test, was added to a simulation security group named SG-Privileged-Test.

Windows Security auditing successfully recorded the membership addition and subsequent removal.

The investigation identified the affected account, target group, execution identity, and duration of the membership change.

Remediation was completed by removing the additional group membership and verifying that the account's original security baseline was restored.

No actual administrative privileges were granted.

## 3. Initial Security Baseline

Before the simulation, the test account belonged only to the Domain Users security group.

| Account | Group | Group Scope |
|---|---|---|
| soc.test | Domain Users | Global |

A dedicated global security group was created for the simulation.

| Property | Value |
|---|---|
| Group Name | SG-Privileged-Test |
| Group Scope | Global |
| Group Category | Security |
| Purpose | Sensitive membership monitoring simulation |

The group was used to simulate a sensitive membership change without assigning real administrative privileges.

## 4. Detection Criteria

The domain controller was configured to audit security group management activities through Advanced Audit Policy Configuration.

The investigation focused on:

- Event ID 4728: Member added to a security-enabled global group.
- Event ID 4729: Member removed from a security-enabled global group.

In a production environment, membership additions to sensitive groups should be reviewed against approved administrative changes.

## 5. Incident Timeline

All timestamps below are based on the domain controller's recorded clock.

| Date and Time | Event ID | Activity |
|---|---|---|
| Before simulation | N/A | Original group membership verified |
| Dec 26, 02:18:59 | 4728 | Test account added to SG-Privileged-Test |
| Dec 26, 02:22:32 | 4729 | Test account removed from SG-Privileged-Test |
| Final verification | N/A | Original membership baseline restored |

Total additional group membership duration: 3 minutes and 33 seconds.

## 6. Evidence Analysis

### 6.1 Event ID 4728 — Group Membership Addition

| Field | Observed Value |
|---|---|
| Event ID | 4728 |
| Timestamp | 02:18:59 AM |
| Subject Account | DC01$ |
| Subject Security ID | S-1-5-18 |
| Subject Domain | BLUESKY |
| Subject Logon ID | 0xB7FAF9 |
| Member | Security Test (soc.test) |
| Member SID Ending | 2602 |
| Target Group | SG-Privileged-Test |
| Group SID Ending | 3101 |

The event confirmed that the test account was added to a global security group.

The subject security identifier S-1-5-18 represents the Windows Local System identity.

The operation was performed using Azure Run Command, which explains the system execution context.

The event identifies the execution identity but does not independently identify the human Azure administrator who initiated the command.

### 6.2 Event ID 4729 — Group Membership Removal

| Field | Observed Value |
|---|---|
| Event ID | 4729 |
| Timestamp | 02:22:32 AM |
| Subject Account | DC01$ |
| Subject Security ID | S-1-5-18 |
| Subject Domain | BLUESKY |
| Subject Logon ID | 0xBB6FC0 |
| Member | Security Test (soc.test) |
| Member SID Ending | 2602 |
| Target Group | SG-Privileged-Test |
| Group SID Ending | 3101 |

The event confirmed that the additional security group membership was removed.

## 7. Event Correlation

The membership addition and removal events were correlated using:

- Member security identifier.
- Group security identifier.
- Target group name.
- Domain.
- Event timestamps.
- Reporting domain controller.

The matching member and group identifiers confirmed that both events involved the same account and security group.

The different subject logon IDs reflect separate execution contexts for the two operations.

## 8. Investigation Findings

- The original test account membership was Domain Users.
- An additional global security group membership was introduced.
- Windows Security auditing recorded the membership addition.
- The additional membership remained in place for 3 minutes and 33 seconds.
- Windows Security auditing recorded the membership removal.
- The original account membership was successfully restored.
- No actual administrative privilege escalation occurred.

## 9. Remediation

The additional group membership was removed using PowerShell.

    Remove-ADGroupMember -Identity "SG-Privileged-Test" -Members "soc.test" -Confirm:$false

The remediation action was confirmed through Event ID 4729.

Final membership verification was performed using:

    Get-ADPrincipalGroupMembership -Identity "soc.test" |
    Select-Object Name,GroupScope,GroupCategory

Final verified result:

| Name | Group Scope | Group Category |
|---|---|---|
| Domain Users | Global | Security |

The account's original membership baseline was restored.

## 10. Recommended Production Response

When an unexpected sensitive group membership change is detected:

1. Identify the affected account and security group.
2. Determine the privileges associated with the group.
3. Identify the execution identity and initiating administrator.
4. Review approved change requests and administrative activity.
5. Investigate related authentication and endpoint events.
6. Remove unauthorized membership when appropriate.
7. Assess whether existing sessions or access tokens retain privileges.
8. Investigate potential account compromise.
9. Escalate confirmed malicious activity.
10. Document remediation and verify the security baseline.

## 11. MITRE ATT&CK Mapping

Technique: T1098.007 - Additional Local or Domain Groups

Parent Technique: Account Manipulation

Relevant Tactics: Persistence and Privilege Escalation

Reference:
https://attack.mitre.org/techniques/T1098/007/

This mapping represents the behavior being simulated rather than a confirmed adversary attack.

## 12. Investigation Limitations

- The activity was intentionally generated in an authorized lab.
- The simulation group did not grant administrative privileges.
- No actual account compromise occurred.
- Investigation relied on local Windows Security event logs.
- Azure Activity Logs were not correlated to establish human administrator attribution.
- Removal of group membership does not necessarily revoke privileges from existing access tokens immediately.
- Severity was assigned for educational purposes.

## 13. Final Disposition

Classification: Authorized Security Simulation

Membership Change Detection: Successful

Event Correlation: Successful

Remediation: Successful

Original Membership Baseline: Restored

Actual Administrative Privilege Escalation: None

Incident Status: Closed
