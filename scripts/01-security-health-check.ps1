# ============================================================
# Project: BlueSky Active Directory Security Lab
# Author: Vaishnavi Vangara
# Script: Active Directory Security Health Check
# Purpose: Verify selected domain security configurations
# Execution: Domain Controller - Administrator PowerShell
# ============================================================

param(
    [string]$Server = "dc01.bluesky.example.com",
    [string]$TestAccount = "soc.test"
)

$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " BLUESKY AD SECURITY HEALTH CHECK" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# 1. Domain information

Write-Host "`n[1] DOMAIN INFORMATION" -ForegroundColor Yellow

Get-ADDomain -Server $Server |
Select-Object DNSRoot, NetBIOSName, PDCEmulator |
Format-List

# 2. Essential domain controller services

Write-Host "`n[2] ESSENTIAL SERVICES" -ForegroundColor Yellow

Get-Service -Name ADWS, NTDS, DNS, Netlogon, KDC |
Select-Object Name, DisplayName, Status |
Format-Table -AutoSize

# 3. Domain password and account lockout policies

Write-Host "`n[3] DOMAIN SECURITY POLICY" -ForegroundColor Yellow

Get-ADDefaultDomainPasswordPolicy -Server $Server |
Select-Object MinPasswordLength,
              ComplexityEnabled,
              PasswordHistoryCount,
              MinPasswordAge,
              MaxPasswordAge,
              LockoutThreshold,
              LockoutDuration,
              LockoutObservationWindow,
              ReversibleEncryptionEnabled |
Format-List

# 4. Test account status

Write-Host "`n[4] TEST ACCOUNT STATUS" -ForegroundColor Yellow

Get-ADUser -Identity $TestAccount `
    -Server $Server `
    -Properties LockedOut, BadLogonCount, LastBadPasswordAttempt |
Select-Object Name,
              SamAccountName,
              Enabled,
              LockedOut,
              BadLogonCount,
              LastBadPasswordAttempt |
Format-List

# 5. Account security group membership

Write-Host "`n[5] GROUP MEMBERSHIP" -ForegroundColor Yellow

Get-ADPrincipalGroupMembership `
    -Identity $TestAccount `
    -Server $Server |
Select-Object Name, GroupScope, GroupCategory |
Format-Table -AutoSize

# 6. Windows Security event log configuration

Write-Host "`n[6] SECURITY LOG CONFIGURATION" -ForegroundColor Yellow

Get-WinEvent -ListLog Security |
Select-Object LogName,
              IsEnabled,
              RecordCount,
              LogMode,
              @{
                  Name = "MaximumSizeMB"
                  Expression = {
                      $_.MaximumSizeInBytes / 1MB
                  }
              } |
Format-List

# 7. Departmental file share configuration

Write-Host "`n[7] FILE SHARE CONFIGURATION" -ForegroundColor Yellow

Get-SmbShare -Name "BlueSky-Data" |
Select-Object Name, Path, FolderEnumerationMode |
Format-List

# 8. SMB share permissions

Write-Host "`n[8] FILE SHARE PERMISSIONS" -ForegroundColor Yellow

Get-SmbShareAccess -Name "BlueSky-Data" |
Select-Object AccountName, AccessControlType, AccessRight |
Format-Table -AutoSize

Write-Host "`nHealth check completed." -ForegroundColor Green
Write-Host "Review results against the approved security baseline."
