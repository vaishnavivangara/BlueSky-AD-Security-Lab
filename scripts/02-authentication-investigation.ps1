# ============================================================
# Project: BlueSky Active Directory Security Lab
# Author: Vaishnavi Vangara
# Script: Authentication Investigation
# Purpose: Investigate suspicious authentication activity
# Execution: Windows PowerShell with Security log access
# ============================================================

param(
    [string]$TargetUser = "soc.test",
    [datetime]$StartTime = (Get-Date).AddHours(-24),
    [datetime]$EndTime = (Get-Date),
    [int]$FailureThreshold = 5,
    [int]$WindowMinutes = 15
)

$ErrorActionPreference = "Stop"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " BLUESKY AUTHENTICATION INVESTIGATION" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "Computer: $env:COMPUTERNAME"
Write-Host "Target Account: $TargetUser"
Write-Host "Start Time: $StartTime"
Write-Host "End Time: $EndTime"

# 1. Define relevant Windows Security event IDs

$EventIDs = @(4624, 4625, 4771, 4740)

# 2. Retrieve authentication events

Write-Host "`n[1] RETRIEVING SECURITY EVENTS" -ForegroundColor Yellow

$Events = @(
    Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        Id        = $EventIDs
        StartTime = $StartTime
        EndTime   = $EndTime
    } -ErrorAction SilentlyContinue
)

if ($Events.Count -eq 0) {
    Write-Warning "No matching events retrieved. Verify log access and the selected time range."
    return
}

# 3. Extract structured event information

$Results = @(
    foreach ($Event in $Events) {

        $XML = [xml]$Event.ToXml()
        $Data = @{}

        foreach ($Field in $XML.Event.EventData.Data) {
            $Data[[string]$Field.Name] = [string]$Field.'#text'
        }

        if ($Data["TargetUserName"] -ne $TargetUser) {
            continue
        }

        $Description = switch ($Event.Id) {
            4624 { "Successful Logon" }
            4625 { "Failed Logon" }
            4771 { "Kerberos Pre-Authentication Failure" }
            4740 { "Account Lockout" }
        }

        $SourceIP = $Data["IpAddress"]

        if ($SourceIP -like "::ffff:*") {
            $SourceIP = $SourceIP -replace "^::ffff:", ""
        }

        $SourceComputer = $Data["WorkstationName"]

        if ($Event.Id -eq 4740) {
            $SourceComputer = $Data["TargetDomainName"]
        }

        [PSCustomObject]@{
            TimeCreated    = $Event.TimeCreated
            EventID        = $Event.Id
            RecordID       = $Event.RecordId
            Computer       = $Event.MachineName
            Account        = $Data["TargetUserName"]
            Activity       = $Description
            SourceIP       = $SourceIP
            Workstation    = $SourceComputer
            Status         = $Data["Status"]
            SubStatus      = $Data["SubStatus"]
            LogonType      = $Data["LogonType"]
            Authentication = $Data["AuthenticationPackageName"]
        }
    }
)

if ($Results.Count -eq 0) {
    Write-Host "No events found for $TargetUser."
    return
}

# 4. Display chronological investigation timeline

Write-Host "`n[2] AUTHENTICATION TIMELINE" -ForegroundColor Yellow

$Results |
Sort-Object TimeCreated |
Format-Table TimeCreated,
             EventID,
             Account,
             Activity,
             SourceIP -AutoSize

# 5. Display event counts

Write-Host "`n[3] EVENT SUMMARY" -ForegroundColor Yellow

$Results |
Group-Object EventID, Activity |
Select-Object Name, Count |
Format-Table -AutoSize

# 6. Investigate Kerberos authentication failures

Write-Host "`n[4] KERBEROS AUTHENTICATION FAILURES" -ForegroundColor Yellow

$KerberosFailures = @(
    $Results |
    Where-Object {
        $_.EventID -eq 4771 -and
        $_.Status -eq "0x18"
    }
)

$KerberosFailures |
Sort-Object TimeCreated |
Format-Table TimeCreated,
             Account,
             SourceIP,
             Status -AutoSize

# 7. Detect repeated failures within a time window

Write-Host "`n[5] REPEATED AUTHENTICATION FAILURE CHECK" -ForegroundColor Yellow

$SourceGroups = $KerberosFailures |
Where-Object {
    $_.SourceIP -and $_.SourceIP -ne "-"
} |
Group-Object SourceIP

$AlertFound = $false

foreach ($Group in $SourceGroups) {

    $SortedEvents = @(
        $Group.Group |
        Sort-Object TimeCreated
    )

    $Left = 0

    for ($Right = 0; $Right -lt $SortedEvents.Count; $Right++) {

        while (
            ($SortedEvents[$Right].TimeCreated -
             $SortedEvents[$Left].TimeCreated).TotalMinutes `
             -gt $WindowMinutes
        ) {
            $Left++
        }

        $FailureCount = $Right - $Left + 1

        if ($FailureCount -ge $FailureThreshold) {

            $AlertFound = $true

            Write-Warning "Potential password-guessing activity detected."

            [PSCustomObject]@{
                Account       = $TargetUser
                SourceIP      = $Group.Name
                FailureCount  = $FailureCount
                WindowMinutes = $WindowMinutes
                FirstFailure  = $SortedEvents[$Left].TimeCreated
                LastFailure   = $SortedEvents[$Right].TimeCreated
            } | Format-List

            break
        }
    }
}

if (-not $AlertFound) {
    Write-Host "No qualifying repeated-failure pattern detected."
}

# 8. Investigate account lockouts

Write-Host "`n[6] ACCOUNT LOCKOUT EVENTS" -ForegroundColor Yellow

$Results |
Where-Object { $_.EventID -eq 4740 } |
Select-Object TimeCreated,
              Account,
              Workstation,
              Computer,
              RecordID |
Format-Table -AutoSize

# 9. Investigate successful authentication

Write-Host "`n[7] SUCCESSFUL AUTHENTICATION EVENTS" -ForegroundColor Yellow

$Results |
Where-Object { $_.EventID -eq 4624 } |
Select-Object TimeCreated,
              Account,
              SourceIP,
              LogonType,
              Authentication |
Format-Table -AutoSize

Write-Host "`nInvestigation completed." -ForegroundColor Green

Write-Host "Review the evidence before classifying activity as malicious."
