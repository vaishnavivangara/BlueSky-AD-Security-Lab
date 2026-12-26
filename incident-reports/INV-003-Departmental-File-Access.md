# INV-003 — Departmental File Access and Security Event Correlation

## 1. Investigation Summary

| Field | Details |
|---|---|
| Investigation ID | INV-003 |
| Investigation Type | File Access and Authorization Monitoring |
| Analyst | Vaishnavi Vangara |
| Environment | BlueSky Active Directory Security Lab |
| Investigation Date | December 24, 2026 |
| Classification | Authorized Security Validation |
| Severity | Informational |
| Status | Closed |
| User Account | sarah.wilson |
| Department | Human Resources |
| Source Workstation | WS01 |
| Source IP Address | 10.0.1.5 |
| File Server | DC01 |
| File Share | BlueSky-Data |

## 2. Executive Summary

A controlled departmental file access investigation was conducted to validate role-based access control, least privilege, and Windows file system auditing.

An HR employee account was used to create, read, modify, and delete a file within its authorized departmental folder.

An attempt was also made to access the IT departmental folder to evaluate access restrictions.

Windows Security events were analyzed to correlate the user's authentication session with the subsequent file deletion activity.

The investigation successfully identified the user, source workstation, authentication protocol, affected file, and deletion operation.

## 3. Security Architecture

The departmental file share was hosted on DC01.

Local path:

    C:\BlueSky-Data

Network path:

    \\dc01.bluesky.example.com\BlueSky-Data

The share contained five departmental folders:

- IT
- HR
- Finance
- Sales
- SOC

Access permissions were managed through the AGDLP model.

## 4. User Access Baseline

| Property | Configuration |
|---|---|
| Employee | Sarah Wilson |
| Username | sarah.wilson |
| Department | Human Resources |
| Global Security Group | SG-HR |
| Domain Local Group | DL-HR-Modify |
| Authorized Folder | HR |
| Assigned NTFS Permission | Modify |

The expected authorization model allowed the employee to create, read, modify, and delete files within the HR folder.

The employee was not authorized to access other departmental folders.

## 5. Security Controls

The following security controls were implemented:

- Role-Based Access Control.
- AGDLP security group nesting.
- Department-specific NTFS permissions.
- SMB share permissions.
- Access-Based Enumeration.
- System Access Control Lists.
- Advanced Windows Security auditing.

Access-Based Enumeration hides inaccessible resources, while NTFS permissions enforce authorization.

## 6. Authorized File Access Test

The employee identity was verified on WS01 using:

    whoami

Observed identity:

    bluesky\sarah.wilson

The following test file was created:

    \\dc01.bluesky.example.com\BlueSky-Data\HR\Sarah-Access-Test.txt

The employee successfully:

1. Created the file.
2. Read the file contents.
3. Appended additional content.
4. Verified the modified contents.
5. Deleted the file.

These operations demonstrated the expected departmental Modify permissions.

## 7. Cross-Department Access Test

The HR employee attempted to access the IT folder using:

    Get-ChildItem "\\dc01.bluesky.example.com\BlueSky-Data\IT" -ErrorAction Stop

The operation returned a PathNotFound error.

This behavior was consistent with the configured Access-Based Enumeration and departmental access restrictions.

However, the error alone does not independently prove an NTFS access denial.

The configured permissions and Effective Access checks provided additional evidence of departmental access separation.

## 8. Investigation Timeline

The following timestamps are based on the domain controller's recorded clock.

| Date and Time | Event ID | Activity |
|---|---|---|
| Dec 24, 18:36:05 | 4624 | Successful network logon |
| Dec 24, 18:39:11 | 4663 | DELETE access exercised against the HR file |
| Dec 24, 18:39:11 | 4660 | File deletion recorded |
| Dec 24, 18:39:27 | 5145 | File share access check |
| Dec 24, 18:40:22 | 5145 | Additional file share access check |
| Dec 24, 18:49:25 | 5145 | Additional file share access check |

The file deletion occurred 3 minutes and 6 seconds after the recorded network logon.

## 9. Evidence Analysis

### 9.1 Event ID 4624 — Successful Logon

| Field | Observed Value |
|---|---|
| Account Name | sarah.wilson |
| Domain | BLUESKY.EXAMPLE.COM |
| Logon Type | 3 |
| Logon ID | 0x12F03D2 |
| Source IP Address | 10.0.1.5 |
| Source Port | 53552 |
| Authentication Package | Kerberos |
| Logon Process | Kerberos |

Logon Type 3 represents a network logon.

The event established the authenticated network session associated with the employee's access to the file server.

### 9.2 Event ID 4663 — Object Access

| Field | Observed Value |
|---|---|
| Account Name | sarah.wilson |
| Account Domain | BLUESKY |
| Logon ID | 0x12F03D2 |
| Object Name | C:\BlueSky-Data\HR\Sarah-Access-Test.txt |
| Handle ID | 0x15bc |
| Process ID | 0x4 |
| Accesses | DELETE |
| Access Mask | 0x10000 |

The event identified the affected file and confirmed that DELETE access was exercised.

### 9.3 Event ID 4660 — Object Deletion

| Field | Observed Value |
|---|---|
| Account Name | sarah.wilson |
| Account Domain | BLUESKY |
| Logon ID | 0x12F03D2 |
| Handle ID | 0x15bc |
| Process ID | 0x4 |
| Timestamp | 18:39:11 |

Event ID 4660 confirmed that an object was deleted.

The event did not directly include the deleted object's filename.

The filename was identified by correlating Event ID 4660 with Event ID 4663.

### 9.4 Event ID 5145 — Detailed File Share Access

| Field | Observed Value |
|---|---|
| Account Name | sarah.wilson |
| Logon ID | 0x12F03D2 |
| Source IP Address | 10.0.1.5 |
| Source Port | 53552 |
| Share Name | BlueSky-Data |
| Relative Target | Share root |

The recorded events provided additional evidence of file share access checks associated with the employee's network session.

These events did not independently establish an explicit failed access attempt against the IT folder.

## 10. Security Event Correlation

The investigation correlated three primary events:

- Event ID 4624 established the authenticated network session.
- Event ID 4663 identified the affected file and DELETE access.
- Event ID 4660 confirmed the object deletion.

The matching Logon ID connected the authentication and file activity.

The matching Handle ID, Process ID, account identity, and timestamp connected the object access and deletion events.

| Correlation Field | Value |
|---|---|
| Account | sarah.wilson |
| Logon ID | 0x12F03D2 |
| Handle ID | 0x15bc |
| Process ID | 0x4 |
| Source IP | 10.0.1.5 |
| Affected File | Sarah-Access-Test.txt |

This correlation established who performed the operation, which file was affected, and the originating network session.

## 11. Investigation Findings

- The employee authenticated through Kerberos.
- The source workstation was identified as WS01.
- Authorized HR file operations were successful.
- File deletion activity was captured by Windows Security auditing.
- The deleted filename was identified through event correlation.
- Cross-department access restrictions were consistent with the configured authorization model.
- An explicit failed IT-folder access audit event was not captured.
- No malicious activity or unauthorized data access was demonstrated.

## 12. Recommended Production Monitoring

Organizations should monitor sensitive file operations for:

- Unusual file deletion activity.
- Unexpected access to confidential departmental resources.
- Repeated unauthorized access attempts.
- Changes to file permissions.
- Unusual activity outside normal working hours.
- Large-scale file modifications or deletions.
- File access from unfamiliar endpoints.

Individual file deletion events should be evaluated in context before being classified as malicious.

## 13. Investigation Limitations

- The activity was an authorized educational security test.
- No actual data theft or destructive attack occurred.
- An explicit failed access event for the IT folder was not captured.
- File auditing was configured locally rather than integrated with a centralized SIEM.
- The domain controller also hosted the file share for lab simplicity.
- The investigation validated selected security controls rather than performing a comprehensive authorization assessment.

## 14. Final Disposition

Classification: Authorized File Access Validation

Departmental Access Control: Validated for tested scenarios

File Activity Monitoring: Successful

File Deletion Detection: Successful

Security Event Correlation: Successful

Malicious Activity: None Identified

Investigation Status: Closed
