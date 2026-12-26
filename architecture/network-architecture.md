# BlueSky Active Directory — Network Architecture

```mermaid
flowchart TD
    MAC["Administrator - MacBook"]
    BASTION["Azure Bastion Developer"]

    MAC --> BASTION

    subgraph AZURE["Microsoft Azure - North Central US"]
        subgraph RG["RG-BlueSky-AD-Lab"]
            subgraph VNET["VNet-BlueSky - 10.0.0.0/16"]
                subgraph SUBNET["AD-Subnet - 10.0.1.0/24"]
                    DC["DC01 - 10.0.1.4<br/>Windows Server 2025"]
                    WS["WS01 - 10.0.1.5<br/>Domain-Joined Workstation"]

                    WS <-->|DNS, Kerberos, LDAP, SMB| DC

                    DC --> AD["Active Directory Domain Services"]
                    DC --> DNS["DNS Server"]
                    DC --> GPO["Group Policy"]
                    DC --> SMB["Departmental File Share"]
                    DC --> LOG["Windows Security Logs"]
                end
            end
        end
    end

    BASTION --> DC
    BASTION --> WS

    AD --> DOMAIN["bluesky.example.com"]
    DOMAIN --> USERS["10 Corporate Employees"]
    DOMAIN --> GROUPS["Security Groups and RBAC"]

    SMB --> IT["IT"]
    SMB --> HR["Human Resources"]
    SMB --> FIN["Finance"]
    SMB --> SALES["Sales"]
    SMB --> SOC["Security Operations"]

    LOG --> INVESTIGATION["SOC Investigation"]
    INVESTIGATION --> AUTH["Authentication Analysis"]
    INVESTIGATION --> FILE["File Access Analysis"]
    INVESTIGATION --> PRIV["Group Membership Monitoring"]
```

## Architecture Overview

| Component | Configuration |
|---|---|
| Cloud Platform | Microsoft Azure |
| Region | North Central US |
| Resource Group | RG-BlueSky-AD-Lab |
| Virtual Network | VNet-BlueSky |
| Address Space | 10.0.0.0/16 |
| Subnet | AD-Subnet |
| Subnet Range | 10.0.1.0/24 |
| Domain Controller | DC01 |
| Domain Controller IP | 10.0.1.4 |
| Workstation | WS01 |
| Workstation IP | 10.0.1.5 |
| Active Directory Domain | bluesky.example.com |
| Remote Administration | Azure Bastion Developer |
| Security Monitoring | Windows Security Event Logs |

## Design Considerations

- Centralized identity and authentication using Active Directory.
- Departmental access control using AGDLP and NTFS permissions.
- Group Policy-based security hardening.
- Advanced security auditing and event correlation.
- Controlled security simulations and incident remediation.
- Cost-conscious cloud infrastructure.

## Lab Limitations

This environment is designed for educational and portfolio purposes.
The domain controller also hosts the departmental file share for
lab simplicity. A production environment would typically separate
these responsibilities and provide redundancy and centralized
security monitoring.
