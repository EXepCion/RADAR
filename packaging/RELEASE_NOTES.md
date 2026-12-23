RADAR - Risky Activity Data Analyzer and Reporter, for Microsoft Entra ID.

**New in 1.0.16** (RADAR keeps to Microsoft's pace, and an alert says the same whenever a scan looks at it)

*Detection*

- **An attack is judged the same however the scans fall.** A break-in after a brute force, a spray or a round of
  MFA prompts, a second attack the same day or a late sign-in counts whichever scan reads it. An alert of a day is
  made from the whole day, not from what the last scan read, and an admin's day names every change once.
- **An alert keeps what it said.** RADAR keeps background sign-ins for 3 hours. Alerts about MFA changes, password
  sprays and known attacker addresses could lose accounts, change their score or be told twice once those were gone.
  They now use a record of activity that is kept 30 days.
- **An MFA method registered from a proven attacker address is High by itself.** It could stay Medium. Where the
  audit log does not name the address, the person's own laptop no longer hides a stranger's session.
- **A slow password spray is one alert per campaign.** It keeps all its accounts, names every attempt of its day and
  says who got in. Wrong passwords in background sign-ins count too and are kept 30 days (about 1.7 MB per 1,000).
- **A known attacker address counts for the whole day of who acted from it,** from its proof on - and not against
  the person who completes their own sign-in after MFA stopped it.
- **Nothing is lost while RADAR is not scanning.** A wrong password, a correct password that MFA stopped, a reported
  MFA prompt or an admin role activation still waiting when the PC went to sleep is judged by the next scan. Slow
  sprays and role activations are told up to an hour later than before, once it is clear what they are.
- **What Microsoft lists late is read.** Audit entries and account changes are read 90 minutes back, sign-ins by hand
  two hours. A sign-in Entra lists first as an incomplete record is judged when it is complete. Background sign-ins
  are still read 20 minutes back: one listed later than that is missed.
- **An admin role held through a group counts** for its members, and the group is named. An account is "excluded from
  MFA" through a role only where the policy really excludes it.
- **"Member added to a group that can hold admin roles" says which roles the group holds,** and is rated by the roles
  it held at that moment. Three more requests, no further permission.
- **Role alerts say who gave which role to whom,** for example "Admin role assigned by admin: Owner on Contoso
  Production (Azure subscription) for anna@contoso.com".
- **New check: PIM role settings changed.** It was reported as a role assignment. Changed notifications and first
  set-ups are Low, changed rules Medium, higher for highly privileged roles.
- **An application's alert names every permission granted that week** and who granted it; a later grant no longer
  quiets it.

*Alerts and reminders*

- **A merged alert stays merged** until its own check rates it worse. An alert is not merged into one you are not
  shown.
- **A worsening is told, a few points are not.** A dismissed High alert comes back when its score rises by at least 10.
- **One role assignment brings a dismissed alert back once,** not once for each of the entries Microsoft logs for it.
- **Reactivate settles the alert at once,** and an alert you put back is a reminder again, also where *Don't remind
  again* covered it.
- **"Don't remind again" goes by the level the check gave the alert,** and the menu names that level.
- **Low alerts close after their days without a change,** also while scans keep finding them.
- **What an alert came back for is said first.** Check names have no notes in brackets, and most counts read as counts
  ("1 change", "2 changes").

*Reliability*

- **Requests to the sign-in and audit logs keep to Microsoft's limit:** at most 4 within 10 seconds (it was up to 15),
  so scans take longer. "Too many requests" holds back all of them, and what you open goes first. All RADARs of a
  tenant share the limit, so it can still happen (setting `general.log_requests_per_10_seconds`).
- **A setting RADAR cannot use no longer ends a scan.** It counts as its default, and the log names it. A list written
  as a single text (`"ignore_users": "svc-*@contoso.com"`) counts as the default too: write it as a list.
- **`signin_wave.min_accounts` set to 0 no longer hangs the scan.**
- **No check runs until a first scan has read its whole baseline.** It could raise a false "Wave of unusual sign-ins".
- **A save that fails leaves nothing half-done,** and the live map's events are kept when its file is in use.
- **An alert with a very long field opens at once,** and an open alert window is drawn again only when it changed.

*At the update*

- **What was hidden stays hidden, with one exception.** A slow password spray of the last days can be found again with
  more accounts; an alert that now follows on from it can come back once, also if you had dismissed it.
- **Open alerts keep the rating the scans gave them.** With background sign-ins kept 30 days
  (`non_interactive_retention_hours` 720) they are judged again after an update, and only confirmed or made worse.
- **Both checks read further back.** The old defaults move to the new ones once (`overlap_minutes` of the audit check
  30 to 90, `interactive_overlap_minutes` 60 to 120). A value of your own is kept.
- **Members of groups that hold a role count from the next reading of the accounts,** about twice a day.
- **Going back to 1.0.15 is not supported.** It would announce again what this version already told you.

How each rule works is in [docs/DETECTION.md](https://github.com/EXepCion/RADAR/blob/main/docs/DETECTION.md).

Earlier versions: [CHANGELOG.md](https://github.com/EXepCion/RADAR/blob/main/CHANGELOG.md).

**Files**

- `RADAR-<version>-setup.exe` - installer for the current user (no administrator rights needed).
- `RADAR-<version>-portable.zip` - the same program folder without an installer.
- `SHA256SUMS.txt` - checksums of the two files above. Compare with `Get-FileHash <file> -Algorithm SHA256`.

The files are **not code-signed**: Windows SmartScreen warns about an unknown publisher ("More info" > "Run
anyway"). They were built by GitHub Actions from the source of this tag; the build log is public, and GitHub
attests which build made them: `gh attestation verify <file> --repo EXepCion/RADAR`. You can also build RADAR
yourself - see the README.

Feedback is welcome: tell us what worked and what did not in an
[issue](https://github.com/EXepCion/RADAR/issues) (take out names and tenant details first).

RADAR is shared as it is: no warranty, no support, use at your own risk. Not
affiliated with or endorsed by Microsoft.
