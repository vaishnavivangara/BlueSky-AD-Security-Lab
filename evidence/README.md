# BlueSky AD Security Lab — screenshot evidence

Original screenshots from a controlled, fictional Active Directory training environment. These are selected evidence, not a full configuration walkthrough. No image has been recreated or altered. The filenames were changed for clarity.

| Screenshot | What it demonstrates |
|---|---|
| [01-active-directory-organizational-units.webp](01-active-directory-organizational-units.webp) | Active Directory Users and Computers shows the BlueSky department and Workstations OUs. |
| [02-department-security-groups.webp](02-department-security-groups.webp) | PowerShell lists five Global Security groups for Finance, HR, IT, Sales and SOC. |
| [03-workstation-domain-secure-channel.webp](03-workstation-domain-secure-channel.webp) | WS01 returns True for Test-ComputerSecureChannel against bluesky.example.com. |
| [04-domain-password-lockout-policy.webp](04-domain-password-lockout-policy.webp) | Domain password policy: 15-character minimum, complexity, five-attempt lockout and 15-minute duration. |
| [05-workstation-audit-gpo-applied.webp](05-workstation-audit-gpo-applied.webp) | Group Policy results show GPO-BlueSky-Workstation-Security-Audit applied from DC01. |
| [06-it-folder-ntfs-permissions.webp](06-it-folder-ntfs-permissions.webp) | IT folder ACL lists DL-IT-Modify and full control for SYSTEM and Administrators. |
| [07-event-4688-process-creation.webp](07-event-4688-process-creation.webp) | Process creation audit includes the benign BlueSky-Audit-Test command line and parent PowerShell process. |
| [08-hr-authorized-file-access.webp](08-hr-authorized-file-access.webp) | sarah.wilson creates, reads and modifies a test file in the HR share. |
| [09-hr-user-it-path-not-found.webp](09-hr-user-it-path-not-found.webp) | IT share path is not visible to Sarah in the test context; the observed error is PathNotFound, not an explicit Access Denied event. |
| [10-event-4624-sarah-network-logon.webp](10-event-4624-sarah-network-logon.webp) | Successful network logon (type 3) for sarah.wilson; logon ID 0x12F03D2. |
| [11-event-4663-file-delete-access.webp](11-event-4663-file-delete-access.webp) | File access audit identifies Sarah, the HR test file, DELETE access and handle 0x15bc. |
| [12-event-4660-file-deletion.webp](12-event-4660-file-deletion.webp) | Deletion event matches the preceding event by handle 0x15bc, logon ID 0x12F03D2 and process ID 0x4. |
| [13-event-4625-failed-logon.webp](13-event-4625-failed-logon.webp) | WS01 failed interactive logon for soc.test; substatus 0xC000006A. |
| [14-event-4740-account-lockout.webp](14-event-4740-account-lockout.webp) | DC01 records the lockout of soc.test and caller computer WS01. |
| [15-event-4624-recovery-logon.webp](15-event-4624-recovery-logon.webp) | Successful interactive logon for soc.test on WS01 after recovery. |
| [16-event-4728-group-member-added.webp](16-event-4728-group-member-added.webp) | Security Test is added to the security-enabled global test group SG-Privileged-Test. |
| [17-event-4729-group-member-removed.webp](17-event-4729-group-member-removed.webp) | Security Test is removed from SG-Privileged-Test. |
| [18-final-security-configuration.webp](18-final-security-configuration.webp) | Final verification shows Domain Users membership, enabled 512 MB circular Security log, and access-based enumeration on BlueSky-Data. |

## Additional log data (text supplied during the lab, not a screenshot)

The following Kerberos pre-authentication failures were copied from the original PowerShell output in chat. They are not recreated images.

| DC01 event time (as displayed) | Event ID | Account | Client address | Failure code |
|---|---:|---|---|---|
| 12/24/2026 7:11:11 PM | 4771 | soc.test | ::ffff:10.0.1.5 | 0x18 |
| 12/24/2026 7:15:30 PM | 4771 | soc.test | ::ffff:10.0.1.5 | 0x18 |
| 12/24/2026 7:17:05 PM | 4771 | soc.test | ::ffff:10.0.1.5 | 0x18 |
| 12/24/2026 7:18:18 PM | 4771 | soc.test | ::ffff:10.0.1.5 | 0x18 |
| 12/24/2026 7:19:31 PM | 4771 | soc.test | ::ffff:10.0.1.5 | 0x18 |

## Interpretation notes

- WS01 and DC01 displayed different clock times. Preserve each host’s recorded timestamp; normalize to a common time zone before building a cross-host timeline.
- File access and deletion were deliberate lab actions, not evidence of a real compromise.
- The group membership change was performed on a test group, not the real Domain Admins group; the group name alone does not establish privilege escalation.
- The IT path returned PathNotFound in Sarah’s session. No explicit failure audit was captured for that operation; do not claim a confirmed audit failure.
- The screenshots retain lab-only usernames, SIDs, object identifiers, private IPs, and event correlation IDs. No passwords, personal account data, or Azure subscription credentials were found in the selected images. Review again before publishing publicly.
- The original full screenshot archive is private and must not be committed to a public repository.
