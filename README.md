# RADAR

**Risky Activity Data Analyzer and Reporter, for Microsoft Entra ID.**

RADAR is a Windows tray app for the people who look after a Microsoft Entra ID (Azure AD) tenant. It reads the
tenant's sign-in and audit logs with your own account, looks for attack patterns, and tells you about them in a
reminder window you can dismiss, snooze or open - like a calendar reminder, but for "somebody got past the password
of this account from a hosting network in another country".

It runs on your PC only: it reads your tenant through Microsoft Graph, changes nothing in it and keeps what it
reads on your PC. There is no telemetry. The two other requests it makes by itself - the registered name of a
network it does not know, and the check for a new version - carry no account or tenant data and can be switched
off; see [What RADAR sends, and to whom](#what-radar-sends-and-to-whom).

> **Use at your own risk.** RADAR is shared as it is. There is no warranty, no
> support and no promise that it finds everything or that what it reports is right. RADAR is not affiliated with
> or endorsed by Microsoft.

**Your feedback is welcome.** If RADAR raised a false alarm, missed something, behaved oddly in your tenant, or
you have an idea for a check, please [open an issue](https://github.com/EXepCion/RADAR/issues) - see
[Feedback](#feedback).

## What it does

- **Watches sign-ins** (every 10 minutes): password spray, brute force, password guessing from rotating addresses,
  slow password sprays spread thin across the tenant, MFA fatigue, MFA prompts a user reported as not theirs, waves of unusual sign-ins across several accounts, a
  correct password stopped by MFA, session token theft and AiTM phishing, impossible travel, sign-ins
  from new countries (by hand and in the background), legacy protocols, device-code sign-ins, risky sign-ins flagged
  by Entra, accounts excluded from MFA, break-glass and disabled accounts, apps signing in with their own secrets.
  The sign-ins of a corporate device enrolment (Apple's automated enrolment, Windows Autopilot) are recognised by
  the device they produce and not judged as the user's own.
  Nothing that was read is lost: a scan that is stopped or fails is picked up by the next one, which judges what
  the stopped one had already stored.
- **Watches directory changes** (every 15 minutes): admin role assignments, PIM role settings, app secrets and owners, consent grants,
  Conditional Access and federation changes, cross-tenant trust, members added to groups that are excluded from
  Conditional Access or can hold admin roles, trusted networks (named locations), the sign-in methods policy,
  new domains and application reply addresses, outside organisations given admin access, many accounts, groups or
  applications deleted at once, BitLocker and local-admin password reads.
- **Scores every finding** from 0 to 100 and explains the score: the network (hosting, VPN, the person's usual
  one), the device (managed, known, never seen), the kind of MFA, the account (admin, excluded from MFA, disabled).
  What turned up moments ago does not vouch for what follows it: a device registered a minute ago is not a known
  device.
  Low scores are only logged; from *Low* on a reminder pops up.
- **Connects findings**: an alert that follows on from an earlier one - the same sign-in session, the same new
  address, the device or app secret added before, a known attacker's address, or a step within a day of one that
  showed the password is known - says so, is rated higher, and its details tell the story from the first step.
  Only such proof ties two alerts, never the same account and a close time alone. An address that one finding
  proves to be an attacker's counts against every later sign-in from it, for any account.
  What was done about an account - sessions revoked, password reset, account disabled, a registered device
  removed again - is linked to the alerts it answers and lowers their risk; if successful sign-ins continue
  afterwards, the risk goes up instead.
- **Shows the state on demand**: *Ongoing attacks* (who is being attacked right now, from where), an *MFA exposure
  report* (every account that can sign in without MFA), an *Alert history* (also dismissed alerts, with a way to
  bring one back) and a *Live map* of who is signed in from where, with attacks drawn as arrows.

The full list of rules, their thresholds and how the score is built is in [docs/DETECTION.md](docs/DETECTION.md).

## Requirements

- Windows 10 or 11.
- An account in the tenant with a role that may read the logs: **Global Reader**, Security Reader or Reports
  Reader. RADAR only reads.
- A tenant licence that includes the sign-in log API (Microsoft Entra ID P1 or P2).
- Microsoft Edge for the live map (it opens in an Edge app window). Everything else works without it.

## Install

**From a release:** download `RADAR-<version>-setup.exe` from the
[Releases page](https://github.com/EXepCion/RADAR/releases) and run it. It installs for the current user only
(`%LOCALAPPDATA%\Programs\RADAR`), needs no administrator rights, adds a Start menu entry and - if you leave the
box ticked - starts RADAR when you sign in to Windows. Remove it like any other program (Windows Settings > Apps);
your settings and stored data in `%LOCALAPPDATA%\RADAR` are kept until you delete that folder.
`RADAR-<version>-portable.zip` is the same program folder without an installer.

The installer and the program are **not code-signed**, so Windows SmartScreen will warn about an unknown
publisher ("More info" > "Run anyway"). Each release lists the SHA-256 checksums of its files
(`SHA256SUMS.txt`), and the files are built by GitHub Actions from the public source of that release - the build
log is public. GitHub also attests which build made a file: `gh attestation verify <file> --repo EXepCion/RADAR`.
If you would rather not trust a downloaded program, build or run it yourself:

**Build the program yourself** (Python 3.10 or newer with tkinter; for the installer also
[Inno Setup 6](https://jrsoftware.org/isinfo.php)):

```powershell
git clone https://github.com/EXepCion/RADAR.git
cd RADAR
py -m venv .venv
.\.venv\Scripts\pip install -e .[dev] pyinstaller
powershell -ExecutionPolicy Bypass -File .\packaging\build.ps1     # -> dist\RADAR, the zip, the installer, checksums
```

**Or run it from source without building anything:**

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

This creates a Python environment under `%LOCALAPPDATA%\Programs\RADAR`, installs RADAR into it, registers it to
start when you log on and starts it. Remove that kind of installation with
`%LOCALAPPDATA%\Programs\RADAR\uninstall.ps1` (add `-RemoveData` to delete your data too).

## Signing in

RADAR signs in silently with the account you are signed in to Windows with (through the Windows account broker),
or with another account you choose under *Settings > Account and connection*.

To ask Microsoft Graph for data a program also needs an application identity. RADAR has none of its own - it is
not a service, and nobody runs a shared registration for it. So **on its first start RADAR opens its window on the set-up page**
(later: *Settings > Account and connection*) where you choose how it signs in. Until that has worked, the other
sections of the window are switched off. It then signs in
and tries, step by step, everything it needs to read - the sign-in log, the audit log, the accounts, the
Conditional Access policies - and tells you in plain words what is missing (a role, a licence, admin consent) and
what to do about it. *Check again* repeats the check, for example after a role was assigned. When everything
works, the window says so and RADAR keeps running in the notification area. Until then nothing is read, and
set-up problems are shown in that window, not as alerts. The two ways to sign in:

1. **An app registration of your organisation (recommended).** In the Entra admin center, under *App
   registrations*, register an application for your organisation only. Under *Authentication* add the platform
   "Mobile and desktop applications" with the redirect URI
   `ms-appx-web://Microsoft.AAD.BrokerPlugin/<application id>`. Under *API permissions* add the delegated
   Microsoft Graph permissions `AuditLog.Read.All`, `Directory.Read.All` and `Policy.Read.All` and grant admin
   consent. Enter the application (client) ID and your directory (tenant) ID in RADAR. RADAR then shows up in your
   sign-in logs under the name you gave the registration, and you can allow or block it like any other application.
2. **Quick start: the Azure CLI identity.** RADAR uses the public client ID of Microsoft's Azure CLI, which may
   already read these logs in most tenants. This needs no set-up, but RADAR then appears in your sign-in logs as
   "Microsoft Azure CLI", it does not work where Azure CLI is blocked, and Microsoft may change what that identity
   can do at any time. Some data (for example PIM eligibilities and Entra's detailed risk detections) cannot be
   read this way. At your own risk.

The delegated permissions only let RADAR read what your own account is allowed to read; the account still needs
one of the roles named under Requirements.

If RADAR loses its access later (a role removed, the sign-in expired), that does come as a reminder - with a
button that opens the connection check.

## First steps

RADAR lives in the notification area. A click on the shield opens the RADAR window; a right-click gives the short
menu: *Open RADAR*, *Show reminders*, *Live map*, *Scan now*, *Pause monitoring*, *Settings*, *Exit*. Everything
else is in the RADAR window (*Open RADAR*), under *Settings*:

1. **Settings > Offices** - the public IP addresses your sites sign in from. Sign-ins from there count as "in
   the office": the rules trust them and the map shows the office. The page proposes addresses many people sign
   in from.
2. **Settings > Virtual desktops** - Citrix, Azure Virtual Desktop and shared servers. A sign-in from one says
   where the machine is, not where the person is; travel rules and the map ignore it. The page proposes
   candidates.
3. **Settings > Detection** - switch whole functions or single rules on and off.
   One rule depends on a setting in Entra: *MFA prompt reported by the user* only works when *Report suspicious
   activity* is switched on there (Entra ID > Authentication methods > Settings). The connection check tells you,
   and the rule's line says when it is inactive.
4. **Settings > Advanced > Edit settings file** - everything else (thresholds, allowed countries, break-glass
   accounts, accounts pinned to fixed addresses, retention times). Changes apply when the file is saved. A file RADAR cannot read (a slip in the JSON) is left
   as it is: a reminder names the error, and RADAR does not scan on default settings until the file is corrected
   or you choose *Start with the default settings* (the file is then kept beside the new one). The tenant
   your stored data belongs to is kept with the data, so that does not open it to another tenant.

The icon is green when all is quiet, red with open reminders, yellow when sign-in is needed or the last scan
failed, blue while scanning, grey while paused.

## The windows

The **RADAR window** has a navigation on the left - *Search*, *Ongoing attacks*, *Alert history*, *Reports*,
*Live map* - and *Settings* at the bottom; it opens on *Search*. Its lower left corner shows what RADAR is doing and
who it is signed in as. The reminders, the details of an alert and the live map are windows of their own.

- **Reminders** - comes up when a new alert arrives, flashes until you touch it, plays a sound on the default
  playback device unless that device is muted. One row is one decision: an alert stands for the open alerts it
  follows on from and for the earlier open alerts of the same rule about the same account. Under its title, up to
  two lines say what it follows on from (*follows on from "Sign-in through a phishing proxy…", 07.12. 09:14 UTC-5*)
  and whether the same came before (*repeated: 3rd time since 02.12. · earlier ones dismissed, last 05.12. · same
  device as before*). The tray menu counts these rows. *Open item* shows the details: on top, for an alert that is
  part of a story, its steps oldest first - also when you open the first step - with what ties each to the one
  before and what was done about the accounts since; then what happened, the risk assessment factor by factor, the
  evidence rows, the recommended action and links into the Entra admin center. *Dismiss* and *Snooze* hide a
  reminder, together with what its row stands for (what you dismissed before stays as it was); it returns by itself
  if it gets worse - also when it turns out to follow on from an earlier step. A Low alert you have opened closes by
  itself once it has not changed for 7 days (`general.auto_close_low_days`, 0: never); a scan that finds it again as
  it was is no change. *Don't remind again* switches the
  reminders of that kind off for the account or application the alert is about, for 30 days, 90 days or a year:
  what matches is still judged and kept in the alert history, anything its check rates higher than the alert it was made from still
  comes (a response on record that made the card show lower or higher does not count), and *Settings > Reminders* lists what is switched off, with *Remind me again*. What the row stands for is
  dismissed with it; the rules of those alerts stay on.
- **Search** - one field that finds accounts, devices, IP addresses, networks, countries, applications, sign-ins and
  alerts in what RADAR has stored. A hit opens its page: for an account who it is, what is open right now (each
  open alert with what it follows on from), its habits, what stands out, where its devices were in the last days
  (*Movement*) and one timeline of sign-ins, changes and alerts.
- **Alert history** - every alert RADAR still keeps (90 days), with filters and a search box. *Reactivate* brings a
  dismissed alert back, at once with what it follows on from and what it is correlated with. One you bring back
  while *Don't remind again* covers it stays in your reminders: that entry no longer covers this alert - one you
  make after it does.
- **Ongoing attacks** - password guessing, known passwords, stolen sessions and the attacking addresses, computed
  from the local history each time, independent of what you dismissed.
- **Reports** - the MFA exposure report: all accounts that can sign in without MFA, with clean-up hints.
- **Live map** - offices and towns with the number of people signed in, password attacks as arrows, a feed of
  sign-ins, attacks and account events (password resets, MFA methods, reported MFA prompts, devices, accounts,
  admin roles). Click a
  place or a person for details. The map is a separate program that only runs while its window is open; its map
  files ship with RADAR, nothing is loaded from the internet.

## What RADAR stores on your PC

All of it is in `%LOCALAPPDATA%\RADAR`, in your own user profile:

| What | For how long |
|---|---|
| Sign-ins made by hand (who, when, from where, which device and app, result) | 30 days |
| Background sign-ins | 3 hours; after that only which device was active from which address, and when. Those that failed with a wrong password: 30 days, as the sign-ins made by hand |
| Account list of the tenant (state, roles - also those held through a group, with the group's name -, MFA registration, licences) | refreshed about twice a day |
| Alerts with their evidence | dismissed or muted ones: 90 days after they were last seen, but not while an open alert stands on them (its earlier steps, the responses to it) or another alert is merged into them; open ones until you deal with them |
| Account events for the live map | 7 days |
| What the audit check remembers to tell a day's changes as one alert: who gave which role to whom, for which roles PIM settings were changed, the addresses an account acted from that day (the 10 it acted from last; of 2,000 accounts' days at most), which additions to role-assignable groups it has told (with the member's name); for an admin's day (week) under the other watched rules how many changes, which activities, roles and accounts; each application's week of permissions granted, with who granted them; who made each deletion a mass deletion counts, and from where | 8 days back from the newest it has read; a day's or week's changes and grants until 8 days after the day or week ended |
| The role-assignable groups and the roles each holds, and whether earlier readings found a role on each | refreshed every 6 hours at most, and at once when the audit log shows a change to them |
| Your settings, a log file, and the sign-in token (encrypted with Windows DPAPI for your account) | until you remove them |

This is personal data about the people in your tenant. Whether and how you may process it is for you and your
organisation to settle. Uninstalling with `-RemoveData` deletes it all.

Only the sign-in token is encrypted. The databases, the settings and the log file are plain files in your Windows
profile (`%LOCALAPPDATA%\RADAR`), protected by your Windows account like the rest of your profile; the log file
names the account RADAR signs in with and its tenant. Use RADAR on a PC whose disk is encrypted: RADAR asks Windows
whether the drive its data is on is protected by BitLocker or device encryption, shows the answer under *Settings >
Account and connection > Disk encryption*, and reminds you when it is not (also when protection stays suspended for
a day). It only tells - nothing stops working - and the reminder can be switched off there, for a disk that is
encrypted by something Windows does not report (another product, the host of a virtual PC).

The live map opens in an Edge window with a browser profile of its own (`mapview-profile`). That profile is thrown
away before a map window opens and after it closed.

**One installation, one tenant.** The stored data belongs to the tenant of the first sign-in. If you later sign
in to another tenant, RADAR reads nothing and asks: sign in with an account of the original tenant, or *start
fresh* - the stored data is moved to `%LOCALAPPDATA%\RADAR\archive` (not deleted) and new baselines are built.

### What RADAR sends, and to whom

There is no telemetry. RADAR talks to:

| Whom | What | Switch off |
|---|---|---|
| Microsoft (sign-in service and Microsoft Graph) | the sign-in and the queries that read your tenant's logs and directory. The sign-in token is sent to `graph.microsoft.com` only. | - |
| RIPEstat (`stat.ripe.net`) | the number of a network (AS number) that sign-ins came from and RADAR does not know yet, to get the network's registered name. No address, no account, nothing else. | `lookup_asn_names: false` in the settings file |
| GitHub (`api.github.com`) | once a day: "what is the latest release of RADAR?" (see below) | *Settings > Appearance and start* |
| GitHub (`github.com`, `githubusercontent.com`) | only when **you** choose *Update now*: the download of that release's installer and its list of checksums (see below) | do not choose it |
| AbuseIPDB, ipinfo.io, Microsoft's admin portals | only when **you** click such a link in an alert: your browser opens the page, with the IP address or network number in the address. | do not click |

## New versions

Once a day RADAR asks GitHub for the latest release of RADAR (one request to `api.github.com`; nothing about you
or your tenant is in it). When a newer version exists, a notification says so - a click on it asks whether to
update now - and the tray menu shows "New version ... available" until you have updated. Switch the
check off under *Settings > Appearance and start*; *Look now* on the same page checks at once.

RADAR never updates by itself: nothing is downloaded or installed until you choose *Update now* (in that
question, or on the same settings page). Then RADAR

1. downloads the installer of that release from GitHub - from the address of the release, nowhere else,
2. checks it: its size and its SHA-256 must be the ones GitHub publishes for the release, and the release's
   `SHA256SUMS.txt` must say the same. If anything differs, the file is deleted and nothing is installed,
3. closes, lets the installer replace the program, and starts again. Your settings and data are kept, and
   *Start with Windows* stays as you set it. An open live map loses its connection: close and reopen it.

If the installation does not complete, the version you had starts again and says so; what the installer did is
in `update-setup.log` in the log folder. If the installer cannot even be started, RADAR starts again and says
that. Choosing Exit while the download runs stops it: nothing is installed.

The release files are not code-signed. The check proves that the file is the one published for that release on
GitHub and arrived unchanged - not more than that. If you want to check a release yourself first, download it by
hand, check it as described under [Install](#install) (`gh attestation verify` also confirms which build made
the file) and run the installer; it replaces the program just the same. The portable copy does not update itself: its notification opens the release page.

## Writing your own check (plugin)

Put a `.py` file into `%LOCALAPPDATA%\RADAR\plugins` and choose *Settings > Plugins > Reload plugins*. The file
then appears on that page as new, with *Allow it to load*; RADAR does not run a file from that folder
before you have said yes to it there. Once allowed, every `radar.plugin_api.Plugin` subclass in it is picked up:

```python
from radar.plugin_api import Finding, Plugin, Rule, Severity

class MyCheck(Plugin):
    id = "my_check"                 # key in the settings file
    name = "My check"               # text in the tray menu
    default_enabled = False
    default_interval_minutes = 30
    default_settings = {"threshold": 5}
    rules = [Rule("a", "Sub check A")]   # optional switches of their own

    def run(self, ctx):
        data = ctx.graph.get("/v1.0/...")          # signed-in Graph client (get_all follows paging)
        ctx.state.set("cursor", "...")              # state kept between runs
        return [Finding(key="my|stable-id", title="...", severity=Severity.MEDIUM, summary="...")]
```

`Finding.key` decides what is "the same alert": the same key updates the existing reminder instead of raising a
new one. A complete example is in `templates/example_plugin.py`. A plugin that fails to load or raises an error
is shown in the menu and does not stop the others. That is all the separation there is: a plugin is not sandboxed.
It runs inside RADAR with your rights and RADAR's sign-in, so only allow plugins you wrote or have read.
In the packaged program a plugin can use the Python standard library modules and the packages that ship with RADAR
(`requests`, `msal`, `Pillow`); for anything else run RADAR from source.

## When the PC was off

RADAR only reads while it runs. After a night or a weekend the first scan reads the sign-ins made by hand of the
whole time and the background sign-ins of the last 6 hours, so that it is quick; the scans after it read the
background and application sign-ins of the time before, newest first, up to 7 days back (`non_interactive_backlog_days`,
`backlog_pages_per_run`). What is found then is reported then - hours after it happened. A PC that stays on, or a
small always-on machine, is the way to hear of it at the time. While there is no connection to Microsoft, RADAR
says so and tries again. All reading in a scan has four minutes (`download_seconds_per_scan`): sign-ins made by
hand that are not read by then are read by the scans after it, as far back as RADAR keeps them.

A backlog is judged in portions of 50,000 sign-ins (`judge_per_scan`), one scan after the other without a pause.
No check may hold a scan up: each has 60 seconds (`rule_timeout_seconds`); one that is not done is stopped, tried
once more by the next scan, and after that the scan goes on without it and a reminder says which check, and why.
A scan that has been running for 30 minutes (`general.scan_warn_minutes`) is reported with what it is doing.
Reading from Microsoft goes in three time slices at once (`download_streams`) and has four minutes per scan
(`download_seconds_per_scan`); what is not read by then is read by the scans after it, and when RADAR is still
behind after six hours (`behind_warn_hours`) a reminder says what is not read yet.
Requests to Microsoft's sign-in and audit logs keep to one pace for all of RADAR: at most 4 within any 10 seconds
(`general.log_requests_per_10_seconds`; Microsoft allows 5; 0 = no pace). Other requests are not slowed. When you
open a sign-in or audit entry, or run the set-up check, its requests go before any scan's: they get the next free turn.
The first scan after updating from a version before 1.0.15 upgrades the sign-in history once (a second or two; about half a minute for
3,000 accounts).

## Diagnostics

The log is `%LOCALAPPDATA%\RADAR\logs\radar.log` (the live map writes `mapview.log` next to it).
`RADAR.exe --demo` shows the reminder window with made-up alerts and touches nothing.

With a source installation there are a few more switches, which print to the console:

```powershell
$py = "$env:LOCALAPPDATA\Programs\RADAR\venv\Scripts\python.exe"
& $py -m radar --check-auth    # can RADAR get a token without asking?
& $py -m radar --scan-once     # run the enabled functions once in a temporary folder and print what they find
& $py -m radar --rescore       # re-assess open reminders after changing settings - only when background sign-ins have been kept as long as the rest (non_interactive_retention_hours 720, for 30 days); by default it does not, and says why. It may lower an alert; the run after an update never does
```

While the settings file cannot be read, each of the three says so and does nothing.

## Development

```powershell
py -m venv .venv
.\.venv\Scripts\pip install -e .[dev]
.\.venv\Scripts\python -m pytest
```

The tests use made-up accounts, addresses and organisations.

## Feedback

RADAR gets better with reports from many different tenants. Please
[open an issue](https://github.com/EXepCion/RADAR/issues) when

- an alert was a false alarm, or something real was not reported,
- set-up or sign-in did not work in your tenant,
- a window or the map behaved oddly,
- you have an idea for a check or an improvement.

Say which version you use (*Settings*, lower left) and what you saw. **Take out names, addresses and tenant IDs before you
post** - an issue is public; the log file and screenshots usually contain them. There is no promise of an answer
or a fix, but every report is read.

## Licence

RADAR is released under the [MIT licence](LICENSE). It includes or depends on software and data by others under
their own licences; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Microsoft, Microsoft Entra, Azure and Windows are trademarks of the Microsoft group of companies.
