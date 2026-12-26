# BlueSky Active Directory — Implementation and Security Configuration

**Author:** Vaishnavi Vangara  
**Environment:** Microsoft Azure  
**Project Type:** Enterprise Identity Security and SOC Investigation Lab

## 1. Project Objective

Design, deploy, secure, and investigate a simulated enterprise Active Directory environment using Microsoft Azure and Windows Server.

The project demonstrates practical skills in identity and access management, security hardening, Windows event analysis, and incident response.

## 2. Azure Infrastructure

| Component | Configuration |
|---|---|
| Subscription | Azure for Students |
| Region | North Central US |
| Resource Group | RG-BlueSky-AD-Lab |
| Virtual Network | VNet-BlueSky |
| Network Address Space | 10.0.0.0/16 |
| Subnet | AD-Subnet |
| Subnet Address Range | 10.0.1.0/24 |
| Domain Controller | DC01 |
| Domain Controller IP | 10.0.1.4 |
| Workstation | WS01 |
| Workstation IP | 10.0.1.5 |
| Remote Access | Azure Bastion Developer |

The virtual network was configured to use DC01 as its DNS server to support Active Directory domain discovery and authentication.

## 3. Active Directory Deployment

- Installed Windows Server 2025 Datacenter.
- Installed Active Directory Domain Services and DNS.
- Promoted DC01 to a domain controller.
- Created the domain bluesky.example.com.
- Verified DNS records and domain controller advertising.
- Verified SYSVOL and NETLOGON shares.
- Confirmed FSMO role ownership.
- Joined WS01 to the Active Directory domain.

## 4. Enterprise Organizational Structure

A fictional organization, BlueSky Technologies, was created with ten employee accounts across five departments.

| Department | Employees |
|---|---:|
| Information Technology | 2 |
| Human Resources | 2 |
| Finance | 2 |
| Sales | 2 |
| Security Operations | 2 |

Organizational units were created to logically separate employees, workstations, and security groups.

## 5. Identity and Access Management

Implemented role-based access control using the AGDLP model.

AGDLP stands for:

- Accounts
- Global Groups
- Domain Local Groups
- Permissions

Employee accounts were assigned to departmental global security groups. These groups were nested inside domain local permission groups, which received access permissions to departmental folders.

| Global Security Group | Domain Local Permission Group |
|---|---|
| SG-IT | DL-IT-Modify |
| SG-HR | DL-HR-Modify |
| SG-Finance | DL-Finance-Modify |
| SG-Sales | DL-Sales-Modify |
| SG-SOC | DL-SOC-Modify |

This approach simplifies permission management and supports the principle of least privilege.

## 6. Departmental File Security

Created a centralized SMB file share named BlueSky-Data.

Local path:

    C:\BlueSky-Data

Network path:

    \\dc01.bluesky.example.com\BlueSky-Data

Security controls included:

- Department-specific NTFS permissions.
- Removal of unnecessary inherited access permissions.
- Modify permissions assigned through security groups.
- Access-Based Enumeration.
- File and folder auditing.
- Authorized and unauthorized access testing.

Access-Based Enumeration hides inaccessible resources, while NTFS permissions enforce access restrictions.

## 7. Group Policy Security Hardening

Configured domain password and account lockout policies.

| Policy | Configured Value |
|---|---|
| Minimum Password Length | 15 characters |
| Password Complexity | Enabled |
| Password History | 24 passwords |
| Minimum Password Age | 1 day |
| Maximum Password Age | No periodic expiration |
| Account Lockout Threshold | 5 failed attempts |
| Account Lockout Duration | 15 minutes |
| Reset Lockout Counter | 15 minutes |
| Reversible Encryption | Disabled |

These settings were selected for the educational lab environment. Production policies should be determined through organizational risk assessment and compliance requirements.

## 8. Advanced Security Auditing

Created a dedicated security auditing Group Policy:

    GPO-BlueSky-DC-Security-Audit

Configured auditing for activities including:

- Authentication and credential validation.
- Kerberos authentication.
- Successful and failed logons.
- Account management.
- Security group membership changes.
- Process creation and termination.
- Directory service access and changes.
- Security policy changes.
- File system and file share access.

Enabled command-line information in process creation events.

Configured file system SACLs to capture selected successful modifications and failed access attempts.

## 9. Security Log Management

| Configuration | Value |
|---|---|
| Log Name | Security |
| Logging Enabled | True |
| Original Maximum Size | 128 MB |
| Configured Maximum Size | 512 MB |
| Retention Mode | Circular |
| Records at Verification | 36,786 |

The maximum security log capacity was increased fourfold to improve local evidence retention.

Circular logging overwrites the oldest records when the configured capacity is reached.

## 10. Security Investigation Exercises

### 10.1 Departmental File Access Investigation

Validated employee access to departmental resources.

Investigated file operations and correlated file deletion events with the associated user logon session.

Relevant events:

- 4624: Successful logon.
- 4663: Object access.
- 4660: Object deletion.
- 5145: Detailed file share access check.

### 10.2 Password-Guessing Simulation

Performed five controlled incorrect password attempts against a dedicated test account.

Verified:

- Kerberos pre-authentication failures.
- Source workstation and IP address.
- Account lockout policy enforcement.
- Automatic account recovery.
- Successful authentication after recovery.

Relevant events:

- 4625: Failed logon.
- 4771: Kerberos pre-authentication failure.
- 4740: Account lockout.
- 4624: Successful logon.

### 10.3 Sensitive Group Membership Simulation

Created a dedicated simulation security group named SG-Privileged-Test.

Added and removed the test account to validate security group membership monitoring.

Relevant events:

- 4728: Member added to a global security group.
- 4729: Member removed from a global security group.

Verified that the original group membership baseline was restored.

No actual administrative privileges were granted.

## 11. Final Verification

| Security Control | Result |
|---|---|
| Active Directory Domain | Verified |
| Essential Domain Controller Services | Running |
| DNS Configuration | Verified |
| Password Policy | Verified |
| Account Lockout Policy | Verified |
| Test Account Recovery | Verified |
| Original Group Membership | Restored |
| Security Logging | Enabled |
| Security Log Capacity | 512 MB |
| Departmental File Share | Verified |
| Access-Based Enumeration | Enabled |

## 12. Project Limitations

- Single domain controller without high availability.
- File services hosted on the domain controller for lab simplicity.
- Local Windows event analysis rather than centralized SIEM integration.
- Controlled simulations rather than real malicious activity.
- Sensitive group membership monitoring without actual administrative privilege escalation.
- An explicit failed IT-folder access audit event was not captured, although access restrictions were tested.
- Final verification covered selected security controls rather than a comprehensive production security assessment.

## 13. Future Improvements

- Microsoft Sentinel or Splunk integration.
- Windows Event Forwarding.
- Automated security detection rules.
- Dedicated file server.
- Additional domain controller for redundancy.
- Privileged access management.
- Expanded endpoint monitoring.

## 14. Conclusion

This project demonstrates the implementation and security monitoring of a simulated enterprise Active Directory environment.

The lab combines cloud infrastructure, identity management, access control, security hardening, event correlation, incident investigation, and remediation verification.
