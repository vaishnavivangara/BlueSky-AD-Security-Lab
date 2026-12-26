# ============================================================
# Project: BlueSky Active Directory Security Lab
# Author: Vaishnavi Vangara
# Script: Security Group Membership Monitoring
# Purpose: Investigate sensitive security group changes
# Execution: Domain Controller - Administrator PowerShell
# ============================================================

param(
    [string]$Server = "dc01.bluesky.example.com",
    [string]$TargetUser = "soc.test",
    [datetime]$StartTime = (Get-Date).AddHours(-24),
    [datetime]$EndTime = (Get-Date),
    [string[]]$SensitiveGroups = @(
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Administrators",
        "Account Operators",
        "Backup Operators",
        "Server Operators",
        "Group Policy Creator Owners",
        "SG-Privileged-Test"
    )
)

$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " BLUESKY GROUP MEMBERSHIP MONITORING" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "Computer: $env:COMPUTERNAME"
Write-Host "Target Account: $TargetUser"
Write-Host "Start Time: $StartTime"
Write-Host "End Time: $EndTime"

# 1. Retrieve target account information

Write-Host "`n[1] TARGET ACCOUNT INFORMATION" -ForegroundColor Yellow

$User = Get-ADUser -Identity $TargetUser -Server $Server

$User |
Select-Object Name,
              SamAccountName,
              Enabled,
              SID,
              DistinguishedName |
Format-List

$TargetSID = $User.SID.Value

# 2. Review current group memberships

Write-Host "`n[2] CURRENT GROUP MEMBERSHIP" -ForegroundColor Yellow

$Memberships = @(
    Get-ADPrincipalGroupMembership `
        -Identity $TargetUser `
        -Server $Server
)

$Memberships |
Select-Object Name, GroupScope, GroupCategory |
Format-Table -AutoSize

# 3. Check current sensitive group memberships

Write-Host "`n[3] SENSITIVE GROUP MEMBERSHIP CHECK" -ForegroundColor Yellow

$CurrentSensitiveGroups = @(
    $Memberships |
    Where-Object {
        $_.Name -in $SensitiveGroups
    }
)

if ($CurrentSensitiveGroups.Count -gt 0) {

    Write-Warning "Sensitive group membership identified."

    $CurrentSensitiveGroups |
    Select-Object Name, GroupScope, GroupCategory |
    Format-Table -AutoSize

} else {

    Write-Host "No listed sensitive group memberships found."
}

# 4. Define security group management event IDs

$EventIDs = @(4728, 4729, 4732, 4733, 4756, 4757)

# 5. Retrieve group membership events

Write-Host "`n[4] RETRIEVING GROUP MANAGEMENT EVENTS" -ForegroundColor Yellow

$Events = @(
    Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        Id        = $EventIDs
        StartTime = $StartTime
        EndTime   = $EndTime
    } -ErrorAction SilentlyContinue
)

if ($Events.Count -eq 0) {
    Write-Warning "No events retrieved. Verify log access and the selected time range."
    return
}

# 6. Extract structured event information

$Results = @(
    foreach ($Event in $Events) {

        $XML = [xml]$Event.ToXml()
        $Data = @{}

        foreach ($Field in $XML.Event.EventData.Data) {
            $Data[[string]$Field.Name] = [string]$Field.'#text'
        }

        if ($Data["MemberSid"] -ne $TargetSID) {
            continue
        }

        $Activity = switch ($Event.Id) {
            4728 { "Added to Global Group" }
            4729 { "Removed from Global Group" }
            4732 { "Added to Local Group" }
            4733 { "Removed from Local Group" }
            4756 { "Added to Universal Group" }
            4757 { "Removed from Universal Group" }
        }

        $Action = if ($Event.Id -in @(4728, 4732, 4756)) {
            "Addition"
        } else {
            "Removal"
        }

        [PSCustomObject]@{
            TimeCreated    = $Event.TimeCreated
            EventID        = $Event.Id
            RecordID       = $Event.RecordId
            Computer       = $Event.MachineName
            Activity       = $Activity
            Action         = $Action
            MemberName     = $Data["MemberName"]
            MemberSID      = $Data["MemberSid"]
            GroupName      = $Data["TargetUserName"]
            GroupSID       = $Data["TargetSid"]
            GroupDomain    = $Data["TargetDomainName"]
            SubjectAccount = $Data["SubjectUserName"]
            SubjectSID     = $Data["SubjectUserSid"]
            SubjectDomain  = $Data["SubjectDomainName"]
            SubjectLogonID = $Data["SubjectLogonId"]
            SensitiveGroup = (
                $Data["TargetUserName"] -in $SensitiveGroups
            )
        }
    }
)

if ($Results.Count -eq 0) {
    Write-Host "No matching membership changes found for $TargetUser."
    return
}

# 7. Display chronological investigation timeline

Write-Host "`n[5] GROUP MEMBERSHIP CHANGE TIMELINE" -ForegroundColor Yellow

$Results |
Sort-Object TimeCreated |
Format-Table TimeCreated,
             EventID,
             Action,
             GroupName,
             SubjectAccount -AutoSize

# 8. Investigate sensitive group additions

Write-Host "`n[6] SENSITIVE GROUP ADDITIONS" -ForegroundColor Yellow

$SensitiveAdditions = @(
    $Results |
    Where-Object {
        $_.SensitiveGroup -eq $true -and
        $_.Action -eq "Addition"
    }
)

if ($SensitiveAdditions.Count -gt 0) {

    Write-Warning "Sensitive group additions detected. Authorization review required."

    $SensitiveAdditions |
    Format-List TimeCreated,
                EventID,
                GroupName,
                MemberName,
                MemberSID,
                SubjectAccount,
                SubjectSID,
                SubjectLogonID,
                Computer,
                RecordID

} else {

    Write-Host "No listed sensitive group additions detected."
}

# 9. Correlate membership additions and removals

Write-Host "`n[7] MEMBERSHIP CHANGE CORRELATION" -ForegroundColor Yellow

foreach ($Addition in $SensitiveAdditions) {

    $Removal = $Results |
    Where-Object {
        $_.Action -eq "Removal" -and
        $_.MemberSID -eq $Addition.MemberSID -and
        $_.GroupSID -eq $Addition.GroupSID -and
        $_.TimeCreated -ge $Addition.TimeCreated
    } |
    Sort-Object TimeCreated |
    Select-Object -First 1

    if ($Removal) {

        $Duration = $Removal.TimeCreated - $Addition.TimeCreated

        [PSCustomObject]@{
            Account            = $TargetUser
            Group              = $Addition.GroupName
            AdditionTime       = $Addition.TimeCreated
            RemovalTime        = $Removal.TimeCreated
            MembershipDuration = $Duration.ToString()
            Status             = "Removal event observed"
        } | Format-List

    } else {

        Write-Warning "No subsequent removal event found for $($Addition.GroupName)."
    }
}

# 10. Display investigation summary

Write-Host "`n[8] INVESTIGATION SUMMARY" -ForegroundColor Yellow

[PSCustomObject]@{
    TargetAccount           = $TargetUser
    TotalMembershipChanges  = $Results.Count
    SensitiveGroupAdditions = $SensitiveAdditions.Count
    CurrentSensitiveGroups  = $CurrentSensitiveGroups.Count
} | Format-List

Write-Host "`nInvestigation completed." -ForegroundColor Green

Write-Host "Validate authorization and effective privileges before classifying an incident."
