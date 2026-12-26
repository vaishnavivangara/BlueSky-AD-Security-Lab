# ============================================================
# Project: BlueSky Active Directory Security Lab
# Author: Vaishnavi Vangara
# Script: File Access Investigation
# Purpose: Investigate file activity and correlate deletion events
# Execution: File Server - Administrator PowerShell
# ============================================================

param(
    [string]$TargetUser = "sarah.wilson",
    [string]$TargetFolder = "C:\BlueSky-Data",
    [datetime]$StartTime = (Get-Date).AddHours(-24),
    [datetime]$EndTime = (Get-Date),
    [int]$CorrelationWindowSeconds = 60
)

$ErrorActionPreference = "Stop"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " BLUESKY FILE ACCESS INVESTIGATION" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "Computer: $env:COMPUTERNAME"
Write-Host "Target Account: $TargetUser"
Write-Host "Target Folder: $TargetFolder"
Write-Host "Start Time: $StartTime"
Write-Host "End Time: $EndTime"

# 1. Define relevant Windows Security event IDs

$EventIDs = @(4624, 4656, 4663, 4660, 4670, 5140, 5145)

# 2. Retrieve security events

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
    Write-Warning "No events retrieved. Verify log access and the selected time range."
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

        if ($Event.Id -eq 4624) {

            $Account = $Data["TargetUserName"]
            $AccountSID = $Data["TargetUserSid"]
            $LogonID = $Data["TargetLogonId"]

        } else {

            $Account = $Data["SubjectUserName"]
            $AccountSID = $Data["SubjectUserSid"]
            $LogonID = $Data["SubjectLogonId"]
        }

        if ($Account -ne $TargetUser) {
            continue
        }

        $Activity = switch ($Event.Id) {
            4624 { "Successful Logon" }
            4656 { "Object Handle Requested" }
            4663 { "Object Access" }
            4660 { "Object Deleted" }
            4670 { "Object Permissions Changed" }
            5140 { "Network Share Accessed" }
            5145 { "Detailed Share Access Check" }
        }

        $SourceIP = $Data["IpAddress"]

        if ($SourceIP -like "::ffff:*") {
            $SourceIP = $SourceIP -replace "^::ffff:", ""
        }

        [PSCustomObject]@{
            TimeCreated    = $Event.TimeCreated
            EventID        = $Event.Id
            RecordID       = $Event.RecordId
            Computer       = $Event.MachineName
            Account        = $Account
            AccountSID     = $AccountSID
            Activity       = $Activity
            LogonID        = $LogonID
            ObjectName     = $Data["ObjectName"]
            HandleID       = $Data["HandleId"]
            ProcessID      = $Data["ProcessId"]
            ProcessName    = $Data["ProcessName"]
            AccessMask     = $Data["AccessMask"]
            SourceIP       = $SourceIP
            SourcePort     = $Data["IpPort"]
            LogonType      = $Data["LogonType"]
            Authentication = $Data["AuthenticationPackageName"]
            ShareName      = $Data["ShareName"]
            RelativeTarget = $Data["RelativeTargetName"]
            AuditResult    = (
                $Event.KeywordsDisplayNames -join ", "
            )
        }
    }
)

if ($Results.Count -eq 0) {
    Write-Host "No matching events found for $TargetUser."
    return
}

# 4. Review authentication sessions

Write-Host "`n[2] AUTHENTICATION SESSIONS" -ForegroundColor Yellow

$LogonEvents = @(
    $Results |
    Where-Object {
        $_.EventID -eq 4624
    }
)

$LogonEvents |
Sort-Object TimeCreated |
Format-Table TimeCreated,
             Account,
             LogonID,
             SourceIP,
             LogonType,
             Authentication -AutoSize

# 5. Identify activity within the target folder

Write-Host "`n[3] TARGET FOLDER ACTIVITY" -ForegroundColor Yellow

$FolderPrefix = $TargetFolder.TrimEnd('\') + '\'

$FileEvents = @(
    $Results |
    Where-Object {
        $_.EventID -in @(4656, 4663, 4670) -and
        (
            $_.ObjectName -eq $TargetFolder -or
            $_.ObjectName -like "$FolderPrefix*"
        )
    }
)

$FileEvents |
Sort-Object TimeCreated |
Format-Table TimeCreated,
             EventID,
             ObjectName,
             AccessMask,
             AuditResult -AutoSize

# 6. Identify DELETE access events

Write-Host "`n[4] DELETE ACCESS EVENTS" -ForegroundColor Yellow

$DeleteAccessEvents = @(
    $FileEvents |
    Where-Object {

        if (
            $_.EventID -ne 4663 -or
            -not $_.AccessMask
        ) {
            $false
        } else {

            $Mask = [Convert]::ToUInt64(
                ($_.AccessMask -replace "^0x", ""),
                16
            )

            ($Mask -band 0x10000) -ne 0
        }
    }
)

$DeleteAccessEvents |
Format-Table TimeCreated,
             Account,
             ObjectName,
             HandleID,
             LogonID -AutoSize

# 7. Retrieve object deletion events

$DeletionEvents = @(
    $Results |
    Where-Object {
        $_.EventID -eq 4660
    }
)

# 8. Correlate object access and deletion events

Write-Host "`n[5] FILE DELETION CORRELATION" -ForegroundColor Yellow

$CorrelatedDeletions = @(
    foreach ($Deletion in $DeletionEvents) {

        if (
            -not $Deletion.HandleID -or
            -not $Deletion.ProcessID -or
            -not $Deletion.LogonID -or
            -not $Deletion.AccountSID
        ) {
            continue
        }

        $MatchingAccess = $DeleteAccessEvents |
        Where-Object {
            $_.Computer -eq $Deletion.Computer -and
            $_.AccountSID -eq $Deletion.AccountSID -and
            $_.LogonID -eq $Deletion.LogonID -and
            $_.HandleID -eq $Deletion.HandleID -and
            $_.ProcessID -eq $Deletion.ProcessID -and
            $_.RecordID -le $Deletion.RecordID -and
            $_.TimeCreated -le $Deletion.TimeCreated -and
            (
                $Deletion.TimeCreated -
                $_.TimeCreated
            ).TotalSeconds -le $CorrelationWindowSeconds
        } |
        Sort-Object RecordID -Descending |
        Select-Object -First 1

        if (-not $MatchingAccess) {
            continue
        }

        # Find the associated authentication session

        $MatchingLogon = $LogonEvents |
        Where-Object {
            $_.Computer -eq $Deletion.Computer -and
            $_.AccountSID -eq $Deletion.AccountSID -and
            $_.LogonID -eq $Deletion.LogonID -and
            $_.TimeCreated -le $Deletion.TimeCreated
        } |
        Sort-Object TimeCreated -Descending |
        Select-Object -First 1

        [PSCustomObject]@{
            DeletionTime       = $Deletion.TimeCreated
            Account            = $Deletion.Account
            DeletedFile        = $MatchingAccess.ObjectName
            Computer           = $Deletion.Computer
            LogonID            = $Deletion.LogonID
            HandleID           = $Deletion.HandleID
            ProcessID          = $Deletion.ProcessID
            SourceIP           = $MatchingLogon.SourceIP
            Authentication     = $MatchingLogon.Authentication
            AccessEventID      = 4663
            DeletionEventID    = 4660
            AccessRecordID     = $MatchingAccess.RecordID
            DeletionRecordID   = $Deletion.RecordID
            LogonEventMatched  = [bool]$MatchingLogon
        }
    }
)

if ($CorrelatedDeletions.Count -gt 0) {

    $CorrelatedDeletions | Format-List

} else {

    Write-Host "No qualifying file deletion correlations found."
}

# 9. Investigate network file share activity

Write-Host "`n[6] NETWORK FILE SHARE ACTIVITY" -ForegroundColor Yellow

$ShareEvents = @(
    $Results |
    Where-Object {
        $_.EventID -in @(5140, 5145)
    }
)

$ShareEvents |
Sort-Object TimeCreated |
Format-Table TimeCreated,
             EventID,
             ShareName,
             RelativeTarget,
             SourceIP,
             AuditResult -AutoSize

# 10. Investigate recorded audit failures

Write-Host "`n[7] RECORDED AUDIT FAILURES" -ForegroundColor Yellow

$FailureEvents = @(
    @($FileEvents) + @($ShareEvents) |
    Where-Object {
        $_.AuditResult -match "Audit Failure"
    }
)

if ($FailureEvents.Count -gt 0) {

    $FailureEvents |
    Format-Table TimeCreated,
                 EventID,
                 ObjectName,
                 RelativeTarget,
                 AuditResult -AutoSize

} else {

    Write-Host "No matching audit failure events found."
    Write-Host "Absence of recorded failures does not prove absence of unauthorized attempts."
}

# 11. Display investigation summary

Write-Host "`n[8] INVESTIGATION SUMMARY" -ForegroundColor Yellow

[PSCustomObject]@{
    TargetAccount        = $TargetUser
    AuthenticationEvents = $LogonEvents.Count
    FolderActivityEvents = $FileEvents.Count
    DeleteAccessEvents   = $DeleteAccessEvents.Count
    CorrelatedDeletions  = $CorrelatedDeletions.Count
    ShareAccessEvents    = $ShareEvents.Count
    RecordedFailures     = $FailureEvents.Count
} | Format-List

Write-Host "`nInvestigation completed." -ForegroundColor Green

Write-Host "Evaluate file activity against business context and approved access permissions."
