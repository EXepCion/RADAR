RADAR - Risky Activity Data Analyzer and Reporter, for Microsoft Entra ID.

**New in 1.0.15** (an alert says what it follows on from - and only when RADAR can name the tie)

*What belongs together*

- **Incidents are gone.** An incident was any two alerts about one account within a week; nothing had to
  connect them. The Incidents page, its badge and the incident rows are removed. The RADAR window opens on
  *Search*.
- **"Follows on from".** An alert now says which earlier alert it follows on from, and why: the same session,
  the same address that was new to the account, a device or an application's credential that was added then,
  the same known attacker address, or a suspected account acting on another one.
- **Without a shared trace, only narrowly.** "Nothing shared; it followed within N h" is said only after
  that account's password was known, or between two alerts of at least Medium when the later one is a way to
  stay or more rights - and only within a day. A spray that got into one account is no "password known" for
  the accounts it only tried. What its rule rated below 10 follows on from nothing.
- **The later step must go further.** Two odd sign-ins are no story; a sign-in and then a new MFA method is.
  Two rules judging the very same sign-in are one event, not two steps.
- **Written once.** What follows on from what is recorded when it is found and does not change afterwards.
- **The alert tells the story.** Its details start with the steps, oldest first: what ties each to the one
  before, how each left (you dismissed it, closed by RADAR, still open, logged only), and what was done about
  the account since - or that nothing was.
- **It is rated higher for it**: at least the earlier step's own rating plus 10 (plus 5 without a shared
  trace). An alert you dismissed comes back when an earlier step turns up that makes it worse - also when
  that step's log arrives late. Your dismissing the earlier step never clears the later one.
- **What is the account's own ties nothing**: its own place, its own devices, an office many share. An
  address that was new at the first step does not become the person's by being held for a day.
- **No separate "attack chain" alerts any more.** Those still open are closed once with a note; the older
  ones stay in the history.
- **From this version on.** What an alert saw is recorded when it is made, so alerts from before 1.0.15 are
  tied only by what they happened to keep. What RADAR cannot tie at all is listed in the detection document.

*Reminders*

- **One reminder is one decision.** An alert stands for its earlier steps and its earlier alerts of the same
  kind that are still open. Dismiss, Snooze and *Don't remind again* take them along; *Don't remind again*
  switches off only that alert's own kind. The tray counts reminders.
- **"Repeated".** When the same kind of alert comes again for an account, it says so: how often since when,
  what became of the earlier ones, and whether the device, address, country or application is the same.
- **An application is its id, not its name.** "Repeated", "same application as before" and *Don't remind
  again* tell two applications of one name apart: an app made to look like one of yours is neither the same
  application nor switched off with it. One switched off by its name in an earlier version
  is held to that application when the directory has exactly one of that name; when it has several, an alert
  that names an application's id comes up once and can be switched off by its id. *Open in Entra* opens the application the
  alert is about; when only a name is known and several carry it, it says so.
- **A response that did not end it is told once.** When an account signs in again after its sessions were
  revoked or its password reset, an open alert is marked new and a dismissed one comes back. Low alerts close
  by themselves only when nothing showed them higher.
- **"Dismiss all" dismisses what the list shows**, not an alert a scan stores at that moment.

*Detection*

- **RADAR notes what every alert saw**: the session, the address, the device, an application's credential,
  a known attacker address, the administrator who acted on somebody else - and whether that was the
  account's own at the time. What became known only later does not make an earlier step look like the person's.
- **An MFA change is judged by the address the audit log names**, not by the sign-in nearest in time. A
  laptop refreshing at home a minute before no longer makes a change from elsewhere look made at home.
  *Change made from* says when it is only the nearest sign-in.
- **A Microsoft service is known by who owns it, not by its name.** Changes made by "Intune", "MS-PIM" and
  the like are left out only when the application belongs to Microsoft's own tenant. An application of your
  tenant that merely carries such a name is judged like any other - also your own directory-sync application -
  and a user account never counts as one.
- **A known attacker address counts from its proof on**: against every later sign-in from it - in the same scan
  too, whichever scan judges it - and never against the sign-ins that proved it. A backlog judged in portions is
  rated like one judged at once.
- **The points add up.** A tie, a correlation or a response gives way where the score would pass 0 or 100, and
  one earlier alert raises a later one once, not twice.
- **"Colleagues on this network" is counted as of the sign-in**, not as of whichever sign-in a scan looked at
  first: an attacker's first sign-in from a network is no longer excused by the accounts tried from it later.
- **A consent setting RADAR could not read is not called "disabled".** The consent is judged by what was
  granted, and the alert says the setting could not be read.
- **A web address in a log value is copied, not opened.** A user agent, an app's or a device's name can
  hold any address; only the links RADAR builds itself open with a click.

*Reliability*

- **No check can hold a scan up any more.** Each check has 60 seconds for what a scan gives it
  (`rule_timeout_seconds`). One that is not done is stopped and the scan goes on with the next check. Its
  sign-ins are tried once more by the next scan; after that the scan is complete without it. The same holds
  for what is done with the findings afterwards (remembering attacker addresses, noting what ties alerts),
  and when checks run out of time in turn.
- **You are told which check, and why.** The reminder names the check, its limit, how many sign-ins it had and
  where it was. It goes when the check gets through again. A new problem is said also when you dismissed the
  reminder about an earlier one.
- **A scan that fails is said, whatever the reason.** After two scans in a row that Microsoft Graph refused
  (too many requests, a server error) or whose findings could not be stored, a reminder says so and the tray no longer reads as if all were well. Findings that could not be stored are stored whole by the next scan
  and pop up then.
- **A backlog is judged in portions.** After days off, at most 50,000 sign-ins are judged per scan
  (`judge_per_scan`), the oldest first, one scan after the other without a pause - instead of all at once,
  which took gigabytes of memory.
- **A scan that runs long is said.** After 30 minutes (`general.scan_warn_minutes`) a reminder says since when
  the scan runs and what it is doing right now. The tray says since when RADAR is scanning.
- **Reading from Microsoft is faster and has its time.** A scan reads the sign-ins in three time slices at
  once (`download_streams`): measured, 320 to 420 sign-ins a second instead of 120 to 180. All reading in a scan
  has four minutes (`download_seconds_per_scan`); what is not read by then is read by the scans after it -
  sign-ins made by hand as far back as RADAR keeps them.
- **You are told when RADAR does not keep up.** Sign-ins still unread six hours after that was first noted
  (`behind_warn_hours`): one reminder says which, from when to when. It goes when everything is read. Sign-ins
  that lie too far back to be read any more are said once.
- **The checks are sized for ten times the tenant.** Measured on a made-up tenant of 3,000 accounts and 465,000
  sign-ins a day: checks that read an account's history once per sign-in now read it once per account. New
  country after a weekend off went from 178 s to 3 s, all checks together from 263 s to 46 s, memory from 3.4
  to 2.1 GB. What is found is the same. Reading from Microsoft cannot be tried at that size; from the measured
  speed a normal scan of such a tenant reads for about two minutes of its ten.
- **Days of sign-ins are judged in seconds, not hours.** In 1.0.14 the session-theft and AiTM checks asked the
  history once for every new sign-in; after a weekend off the scan sat for hours and nothing new came up.
- **The sign-in history is upgraded once** at the first scan (a second or two; about half a minute for 3,000
  accounts), so that what RADAR knows about shared machines is read in a fraction of the time.
- **The log says how long the checks took** - the total and the three slowest - for every scan where it was a
  second or more.
- **RADAR cannot stand still over a closed window.** Pictures of a closed window could be cleared away by a
  scan while it held the alert store, and RADAR then waited on itself for good, without a word. They are now
  always cleared by the window's own thread. The tray answers at once with many reminders.
- **The accounts are read even when one part may not be.** Without the right to read Conditional Access, RADAR
  still knows roles, disabled accounts and break-glass accounts. What could not be read - a break-glass
  group, the Conditional Access policies or a group they exclude - is read again on its own at the next scan. It is
  said when it fails a second time in a row, and at once when the group does not exist.
- **A settings file RADAR cannot read is left as it is.** A reminder names the error and the place; RADAR does
  not scan on default settings until the file is corrected or you choose to start with the defaults (the file
  is kept). A change you make in the file is never written over by a setting RADAR saves at that moment. The tenant
  your data belongs to is kept with the data: starting with the defaults does not open it to another tenant.
- **Housekeeping keeps what an open alert stands on**: its earlier steps, the alert it was correlated with,
  the responses to it. The re-check after an update no longer takes back what a scan found meanwhile.
- **Going back to 1.0.14 is not supported**: it does not know what 1.0.15 notes about ties and unread
  periods, closes follow-on alerts as Low and forgets periods still to be read.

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
