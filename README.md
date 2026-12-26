
# BlueSky Active Directory Security Lab

## Project Overview

Designed, deployed, and secured a simulated enterprise Active Directory environment on Microsoft Azure to develop practical skills in identity and access management, Windows security monitoring, security hardening, and SOC incident investigation.

The project demonstrates how security analysts can investigate authentication failures, account lockouts, file activity, and security group membership changes using Windows Security Event Logs and PowerShell.

## Project Objectives

- Build a functional Active Directory environment.
- Implement departmental identity and access management.
- Configure Group Policy and security auditing.
- Enforce password and account lockout policies.
- Implement role-based file access permissions.
- Generate controlled security events.
- Investigate and correlate Windows Security Event Logs.
- Document findings and remediation actions.

## Network Architecture

```mermaid
flowchart TD
    MAC["Administrator - MacBook"]
    BASTION["Azure Bastion Developer"]

    MAC --> BASTION

    subgraph AZURE["Microsoft Azure - North Central US"]
        subgraph VNET["VNet-BlueSky: 10.0.0.0/16"]
            subgraph SUBNET["AD-Subnet: 10.0.1.0/24"]
                DC["DC01 - 10.0.1.4"]
                WS["WS01 - 10.0.1.5"]
                WS <-->|DNS, Kerberos, LDAP, SMB| DC
                DC --> AD["Active Directory"]
                DC --> GPO["Group Policy"]
                DC --> FILES["Departmental File Shares"]
                DC --> LOGS["Windows Security Logs"]
                WS --> WLOGS["Workstation Security Logs"]
            end
        end
    end

    BASTION --> DC
    BASTION --> WS
```

## Lab Environment

| Component | Configuration |
|---|---|
| Cloud Platform | Microsoft Azure |
| Region | North Central US |
| Domain | bluesky.example.com |
| Domain Controller | DC01 |
| Domain Controller OS | Windows Server 2025 Datacenter |
| Domain Controller IP | 10.0.1.4 |
| Workstation | WS01 |
| Workstation IP | 10.0.1.5 |
| Virtual Network | 10.0.0.0/16 |
| Subnet | 10.0.1.0/24 |
| Remote Access | Azure Bastion Developer |
| Scripting | PowerShell |
| Monitoring | Windows Security Event Logs |

## Technologies Used

- Microsoft Azure
- Active Directory Domain Services (AD DS)
- Domain Name System (DNS)
- Group Policy Management
- Kerberos and NTLM
- Server Message Block (SMB)
- NTFS Permissions
- PowerShell
- Windows Event Viewer
- Visual Studio Code
- Git and GitHub

## Active Directory Implementation

Implemented a simulated organizational structure containing:

- Information Technology
- Human Resources
- Finance
- Sales
- Security Operations
- Workstations
- Security Groups

Created fictional employee accounts and departmental security groups to implement role-based access control.

![Active Directory Organizational Units](evidence/01-active-directory-organizational-units.webp)

## Security Hardening

Implemented and validated the following security controls:

- Minimum password length of 15 characters
- Password complexity requirements
- Account lockout threshold of five failed attempts
- Account lockout duration of 15 minutes
- Departmental security groups
- NTFS access permissions
- Access-Based Enumeration
- Workstation security auditing through Group Policy
- Process creation and command-line auditing
- File access auditing
- Security group membership auditing
- Security log capacity of 512 MB

![Password and Account Lockout Policy](evidence/04-domain-password-lockout-policy.webp)

## Security Investigations

### Investigation 01: Failed Authentication and Account Lockout

Simulated repeated unsuccessful authentication attempts against a dedicated test account.

**Investigation activities:**

- Identified failed logon events.
- Analyzed authentication failure codes.
- Examined Kerberos pre-authentication failures.
- Identified the source workstation.
- Confirmed account lockout.
- Verified successful authentication after recovery.

**Relevant Event IDs:** 4625, 4771, 4740, 4624.

![Account Lockout Evidence](evidence/14-event-4740-account-lockout.webp)

### Investigation 02: Departmental File Access and Deletion

Tested departmental access permissions and investigated controlled file activity.

**Investigation activities:**

- Verified authorized HR file creation and modification.
- Tested visibility of restricted departmental resources.
- Investigated file access and deletion events.
- Correlated user accounts, logon IDs, and object handle IDs.

The restricted IT path returned a PathNotFound error. An explicit access-denied audit event was not captured for that operation.

**Relevant Event IDs:** 4624, 4663, 4660, 5145.

![File Access Investigation](evidence/11-event-4663-file-delete-access.webp)

![File Deletion Evidence](evidence/12-event-4660-file-deletion.webp)

### Investigation 03: Security Group Membership Changes

Simulated a potentially suspicious group membership modification using a dedicated test security group.

**Investigation activities:**

- Identified the account added to the test group.
- Investigated the group membership change.
- Recorded the security event.
- Removed the test account from the group.
- Verified the final membership configuration.

The simulation used a dedicated test group rather than granting actual Domain Admin privileges.

**Relevant Event IDs:** 4728, 4729.

![Security Group Member Added](evidence/16-event-4728-group-member-added.webp)

![Security Group Member Removed](evidence/17-event-4729-group-member-removed.webp)

## Windows Security Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4660 | Object deleted |
| 4663 | Object access |
| 4688 | New process created |
| 4728 | Member added to a security-enabled global group |
| 4729 | Member removed from a security-enabled global group |
| 4740 | User account locked out |
| 4771 | Kerberos pre-authentication failed |
| 5145 | Detailed network share access check |

## PowerShell Investigation Scripts

PowerShell was used to query security events, extract relevant information, investigate authentication activity, analyze security group changes, and investigate file access activity.

Scripts are available in the [scripts directory](scripts/).

## Repository Structure

```text
BlueSky-AD-Security-Lab/
├── architecture/
├── documentation/
├── evidence/
├── incident-reports/
├── scripts/
└── README.md
```

## Project Documentation

- [Network Architecture](architecture/network-architecture.md)
- [Implementation Documentation](documentation/)
- [Security Incident Reports](incident-reports/)
- [PowerShell Scripts](scripts/)
- [Screenshot Evidence](evidence/README.md)

## Skills Demonstrated

- Active Directory administration
- Identity and access management
- Cloud infrastructure deployment
- Windows security hardening
- Role-based access control
- Security log analysis
- Authentication investigation
- Event correlation
- Incident investigation and documentation
- PowerShell scripting
- Security control validation

## Key Takeaways

- Authentication failures do not automatically indicate malicious activity.
- Multiple security events must be correlated to understand an incident.
- Group membership changes require investigation and authorization checks.
- File access permissions and auditing serve different security purposes.
- Account lockout policies help limit repeated password guessing.
- Effective SOC investigations depend on reliable security logs and accurate interpretation of evidence.

## Scope and Limitations

This project was conducted in a controlled educational environment using fictional employee accounts and authorized security simulations.

The project focuses on native Windows security monitoring and PowerShell-based investigation rather than centralized SIEM monitoring.

All security activity was performed exclusively within the authorized lab environment.

## Author

Vaishnavi Vangara

Graduate Student | Information Systems | Aspiring SOC Analyst

Cybersecurity Portfolio Project — 2026
