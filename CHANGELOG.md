# What changed in RADAR

The newest version first. The release notes of a version on GitHub hold its own part only.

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
- **The checks are sized for a large tenant.** Measured on a made-up tenant of 3,000 accounts and 465,000
  sign-ins a day: checks that read an account's history once per sign-in now read it once per account. New
  country after a weekend off went from 178 s to 3 s, all checks together from 263 s to 46 s, memory from 3.4
  to 2.1 GB. What is found is the same. Reading from Microsoft cannot be tried at that size; from the measured
  speed a normal scan of such a tenant reads for about two minutes of its ten.
- **Days of sign-ins are judged in seconds, not hours.** In 1.0.14 the session-theft and AiTM checks asked the
  history once for every new sign-in; after days off a scan could take hours.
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

**New in 1.0.14** (update with one click - and only on your click)

*New versions*

- **Update now.** When a newer version exists, RADAR can install it for you: the notification, the tray line
  and *Settings > Appearance and start* offer it. RADAR downloads the installer of that release from GitHub,
  checks it, closes, installs and starts again. Settings and data are kept; *Start with Windows* stays as set.
- **Nothing happens by itself.** The daily check still only asks GitHub for the latest release. A download
  starts when you choose *Update now*, never before.
- **The download is checked before it runs.** Its size and SHA-256 must be the ones GitHub publishes for the
  release, and the release's `SHA256SUMS.txt` must agree. Anything else: the file is deleted, nothing is
  installed. The files are still not code-signed - the check proves the file is the published one, not more.
- **An update that fails says so.** The version you had starts again and tells you; the installer's steps are
  in `update-setup.log` in the log folder. If the installer cannot even be started, RADAR starts again and
  says that. Choosing Exit while the download runs stops it: nothing is installed.
- The portable copy does not update itself: there the notification opens the release page, as before.
- The first update done this way will be the one from 1.0.14 to the version after it.

*Detection*

- **New check: slow password spray across the tenant.** One or two guesses per account from changing addresses,
  one alert per campaign and day. It is High only when an account was got into from where the campaign tried
  others, or with an attack tool. A person putting their own typo right at a hotel is named, not called taken
  over; MFA counts as the person only when it cannot be a method the guesser set up himself.
- **Phishing proxies are judged where they hide.** A fresh MFA from a cloud provider, or from a server rented at
  the person's own provider, VPN or hosting company, is no longer passed over or only logged.
- **What an attacker can copy vouches for nothing.** The account's browser string, provider and VPN habit count
  in full only on an office network, on a device of the account or from an address it used before. Sign-ins
  that were skipped for a known browser or the home provider are judged now.
- **Session theft has fewer excuses.** Same platform, a short gap, a possible journey and back-and-forth use
  lower the risk only when the other side is the account's own. Two sides without a device id are not one device.
- **MFA prompts approved from a stranger's address are the attack succeeding**: +15 instead of -15. A reported
  prompt whose session then signs in from elsewhere adds 20.
- **Entra's "remediated" does not clear a stolen token.** With an AiTM or token detection the discount needs an
  own device or office. A risk rating Entra adds within the hour after a sign-in was read is seen now.
- **A break-glass sign-in is always High**, and an account without MFA gets no discount for its usual network.
- **A password spray that broke into an account is not busy traffic**: the broken account's own refreshes no
  longer make the address look shared.
- **MFA changes and admin roles are judged by where they were made**: the worst place of all changes counts, and
  for a role the address in the audit log, not the laptop at home meanwhile.
- **Whether an account is disabled is worked out, not taken from a copy up to 12 hours old**: from the copy, the
  audit log since, and Entra's answer before RADAR says "Disabled account signed in".
- **Fewer false alarms.** An office device with an old password is no break-in. A password the account changed
  itself is no "password reset", and what was done before an alert began is no response to it.

*Directory changes*

- **PIM for Groups is watched**: a role-assignable group given through PIM alerts like a direct add. PIM
  role and group assignment-schedule permissions alert like other tier-0 grants.
- **Conditional Access edits say what they switched off**: disabled or report-only, new exclusions and weaker
  grant controls score higher. Groups nested in an exclusion group are watched like the outer group.
- **A dismissed audit alert comes back for the next decision**: the same admin's second role, secret or policy
  change that day reopens it; entries read again do not.
- **Key reads and deletions add up over the day or week**, each entry once.
- **A look-alike application is judged as new**: consent memory goes by the application, not its name. Every
  audit alert about an app's own change says where the app signed in from.

*Reliability*

- **After days with the PC off, the backlog is judged as it happened.** Every attack in it is found, not only
  the latest or busiest: an account attacked on Tuesday and again on Friday gets both, never added up. Counts
  and ages are taken at the time of the event, not at the time of the scan.
- **Audit entries a page limit left unread are read later**, no longer lost when the bookmark moves on.
- **Device registrations keep what the scan knew** (which device, the organisation's own, only a Windows Hello
  key) when alerts are judged again after an update, and an alert names every device registered that day.

*Fixes*

- **An alert shows the details of its current verdict only**: a line of an earlier verdict that no longer holds
  is not left standing next to a newer one.
- **An alert that is a reminder again no longer says it was merged, reassessed or closed**, and is part of its
  incident again.
- **A password reset or a disabled account answers a slow spray that got in**, once every account concerned has
  it; until then the alert lists who is done and who is still open.
- **Long lists of accounts end at a whole name** and say how many more there are.

How each rule works is in [docs/DETECTION.md](https://github.com/EXepCion/RADAR/blob/main/docs/DETECTION.md).

**New in 1.0.13** (look anything up, and a machine's place is not the person's)

*Search*

- **A Search page.** One field that finds accounts, devices, IP addresses, networks, countries, applications,
  sign-ins and alerts in what RADAR has stored. Before anything is typed it lists what was opened last; filters
  narrow the hits to one kind. Nothing is asked of Microsoft for it, and the page says how old its data is.
- **A page for each account** - and for each device, address, network, country and application: who or what it
  is, what is open right now (its incident and alerts), its habits, what stands out, and one timeline of
  sign-ins, changes and alerts. A sign-in unfolds where it stands; names, addresses and devices in a row lead to
  their own pages, and a back button leads the way back.
- **Movement.** For an account, where its devices were: a lane for each device, a bar for each stay at one place,
  the last 24 hours in view and the days before by dragging the chart, the wheel or the arrow keys. A device's
  name opens its page.
- Sign-ins that were stopped at the MFA prompt and never completed are shown as what they are.

*Detection*

- **A machine's place is not the person's place.** RADAR knew this for the virtual desktops listed in the
  settings. Now it also recognises, from the records alone, a machine that lives in a cloud data centre, a machine
  reached by remote desktop, and the machine that asked for a device code. The rules that place a person pass
  their sign-ins over, no account "knows" a country because of them, and they do not make a cloud network an
  account's usual one.
- **A device-code sign-in is judged once, as what it is.** Its record names the device that approved the code
  but carries the address of the machine that asked for it. The tokens that machine was given are no longer a
  "stolen session" on top of it. And when the approving device was in use somewhere else at that moment, its
  good name counts for nothing: a phished code comes out High from the device-code rule - also for an account
  without any role. Where that rule does not judge (an account on its allowed list, or the rule switched off)
  the other rules look at the sign-in as before.
- **Session-theft alerts are per day.** One long-lived session no longer gathers weeks of evidence in one alert
  that turns High long after it "occurred".
- **An alert's details belong to its score.** A later, lower finding no longer overwrote the details of the
  higher one the alert shows.

*Reliability*

- **Sign-ins a page limit left unread are read by the next scan** instead of being skipped for good.
- **A dismissal is never undone** by a scan that stores a finding for the same alert at that moment.
- **A check that keeps failing no longer holds every scan back.** After three failures in a row the scan
  completes without it, and a reminder names the check until it works again.
- **The live map only reads.** It can no longer replace the settings with defaults when the settings file is
  invalid for a moment (being edited), it shows the true age of its data, and its browser profile is thrown away
  before a map window opens and after it closed. A settings file that lost its plugin section no longer switches
  scanning off.
- "No connection, trying again" is shown when the network is gone during a scan, instead of "last scan failed".
- Unfolding a sign-in never waits for a running scan; a page that cannot be drawn says so instead of loading
  forever; a refresh that fails always ends its "busy" state.

*Screens*

- **Is the disk encrypted?** RADAR asks Windows whether the drive its data is on is protected (BitLocker or device
  encryption), shows the answer under *Settings > Account and connection*, and reminds you when it is not. It
  only tells; the reminder can be switched off.
- Text that is cut short with "..." shows all of it when the pointer rests on it, everywhere.
- Lists scroll with the wheel wherever the pointer is; pages and rows appear and answer to the pointer with short
  animations (off with *Settings > Appearance > Animations*). Country codes are shown with the country's name.

*Under the hood*

- After each scan the log says how many requests it made to Microsoft Graph, how many were throttled and how long
  it waited.

How each rule works is in [docs/DETECTION.md](https://github.com/EXepCion/RADAR/blob/main/docs/DETECTION.md).

**New in 1.0.12** (nothing that was read is lost, and an administrator at work is not an attack)

*Reliability*

- **A scan that is stopped loses nothing.** Until now a scan stored the sign-ins it read and moved its bookmark
  before the rules had run. When RADAR was closed, the PC shut down or the scan failed in between - also in the
  middle of reading -, those sign-ins were never judged. Now a bookmark moves only when what was read up to it is
  in the alert store: stored sign-ins stay marked as unjudged until then and are not cleared meanwhile, and the
  next scan judges them. The same holds for the hours RADAR was not running, the applications' own sign-ins and
  the audit watch.
- It never gives up on them: a rule that fails keeps the scan open, and after two scans in a row that did not
  finish - or a rule that failed - a reminder says so until it works again.

*Detection*

- **An administrator's own work is no suspicion against the administrator.** An account counts as under
  suspicion - which ties it to the accounts it acts on - only when somebody else may be in it: its password is
  known, or a sign-in of at least Medium that may not be the user. A role it assigned or a policy it changed is no
  such evidence. And an account that was acted on is part of the story from that moment on, not with what it did
  the week before.
- **People an administrator did something for are not one incident.** A role change for five people names them;
  it joins an earlier alert about one of them only when that is still open, at least Medium, or a chain.
- **Role alerts say what was given.** The role and what it is on (`Owner on <subscription> (Azure subscription)`),
  each assignment once although the log lists it several times, and that somebody gave a role to their own
  account. A role on an Azure resource that can hand out access (Owner, User Access Administrator) weighs more.
- **A company device being set up is no way to stay in.** A sign-in to the device registration service waits up
  to 30 minutes for the audit log and the directory: a device that is managed and came through the organisation's
  own programme (registered for Windows Autopilot, Apple's automated enrolment) is logged with that programme
  named and is no step of a chain. Without that proof the registration is judged as before.

*Under the hood*

- The tests can no longer reach the data of a RADAR installed on the same PC, whatever a test undoes.

How each rule works is in [docs/DETECTION.md](https://github.com/EXepCion/RADAR/blob/main/docs/DETECTION.md).

**New in 1.0.11** (what happens seconds apart, and what belongs together)

*Detection*

- **Familiar needs age, and something to vouch for it.** A device, network, client or Authenticator counts as the
  account's own only once it has been in use for 12 hours - a device registered a moment ago is not a *known
  device*, and the network it was registered from is not a *usual* one. A device must also have been seen where
  the account otherwise is (an office, a network the account knew before, one an older device of the account
  uses); one that is only ever used from a datacenter stays a stranger, its token lowers nothing. After 14 days it
  counts all the same (settings `scoring.familiar_after_hours`, `scoring.unvouched_after_days`).
- **Corporate device enrolments are recognised** (new rule, record only). Apple's automated enrolment signs in
  from the enrolment service's address in a cloud, Windows Autopilot from wherever the computer is unpacked. Such a
  sign-in is held for up to 30 minutes; when the account then registers a device that the directory knows as
  managed and as the organisation's own (Apple: an automated-enrolment type; Windows: registered for Autopilot),
  it becomes one record and is not judged - and nothing it brought is learned as the user's habit. Without that
  proof it is judged like any other sign-in.
- **Device registrations say which device.** The alert names the registered device and links to it in Entra,
  taken from the audit log - also when the audit entry arrives later. A Windows Hello key set up on a device that
  exists is no longer called a device registration. A registration made from a known attacker address says so.
  Removing the device again answers the alert about its registration.
- **Attack chains.** A sign-in rated High followed by a way to stay (a device, an MFA method, a consent) is a
  chain; so is a suspicious sign-in followed by a grab for power when both are at least Medium. Applications have
  chains too: a secret, owner or consent planted on one, then the application signing in from a country it never
  used. Of several earlier findings that could come before a step, the strongest is taken, not the oldest.
- **Who a finding is about.** Changes in the directory name the accounts something was done to (who got the role,
  whose MFA was reset) and the applications that acted or were changed; "new IP shared by several accounts" names
  its accounts. A change made from a known attacker address says so and weighs more.
- **Travel.** Background activity abroad on the person's own device is only logged when that device is nowhere
  else at the same time; the same device in two countries at once stays an alert and says where else it was. A
  device logged as travelled is watched for 48 hours and raised when it turns up at home too soon.
- Repeated MFA prompts mark the address they came from as an attacker's (when it is foreign to the account).
  Revoked sessions, a password reset and a disabled account also answer unfamiliar sign-ins and new shared
  addresses.

*Fixes*

- Entra lists some sign-ins under one id twice: the sign-in by hand and a background record of the same request.
  The second replaced the first, which was then cleared with the background records after three hours - the
  sign-in was gone from the history and its address was never remembered. Both are kept now.
- A change whose reason the log leaves blank is shown by its name, not as "(blank)".
- Moving the pointer from one link straight onto the next underlines the new one.

*Screens*

- The alerts of an incident are listed by what still needs a look: open first (what sums the incident up, then
  its alerts in the order they happened), then snoozed, dismissed and logged only. On an incident's own page the
  first row is selected.
- A device is shown once, by its name; its link looks it up by its id.

How each rule works is in [docs/DETECTION.md](https://github.com/EXepCion/RADAR/blob/main/docs/DETECTION.md).

**New in 1.0.10** (who else can administer the tenant, and what gets deleted)

*Detection*

- New rule *Outside organisations given admin access*: a partner given delegated administration, or an outside
  organisation made a service provider that can be given admin roles here - more when a highly privileged role is
  among them. Microsoft Support during a support case stays a record with the case.
- New rule *Many accounts, groups or applications deleted at once*: one actor deleting many of them in a day
  (accounts from 5, groups from 10, applications from 5; the counts are a setting). More when they were deleted for
  good; an application and its enterprise application count once; known automation is logged only.
- A change of what every user may do without an admin (the authorization policy: inviting guests, registering
  applications) is recorded as a rare change of the tenant. Switching on user consent is still said once, by the
  consent watch.

*Under the hood*

- Tests: a window test no longer gets skipped when Windows fails to start a window on the first try, and one
  layout test waits for the window to take its size.
- Unused code removed.

How each rule works is in [docs/DETECTION.md](https://github.com/EXepCion/RADAR/blob/main/docs/DETECTION.md).

**New in 1.0.9** (closing gaps: what was not watched, and what was not read)

*Detection*

- Changes that switch other protections off are watched: named locations (more when one is marked trusted), the
  sign-in methods policy, authentication strengths and security defaults, and members or owners added to groups
  that can hold admin roles.
- Rare changes of the tenant itself are recorded, one reminder per person and week: a domain added or verified,
  a private network connector registered, a new reply address or public client flows on an existing application.
- New rule *Sign-in from unfamiliar surroundings*: a sign-in by hand from a network, address, device and kind of
  client the account never used, in a country it is known in.
- Admin role activations (PIM) are judged by where the account signed in from at that moment: only from unfamiliar
  surroundings they are an alert, otherwise a quiet record that counts as a step of an attack chain.
- MFA requests that were denied or not answered are judged by where they came from instead of always being High:
  from the person's own computer and network they are logged, from a network and device the account never used
  they are High.
- *Correct password, MFA not completed* also takes the log entry's own steps as proof of the password, whatever
  the result is called (for example "a device is required").
- An application that is not Microsoft's own and signs in for several accounts from one cloud network is taken
  for what it is - its own server - and no longer raises *Background activity from a new country*.
- Networks that only guess passwords are remembered, not just single addresses: what gets past a password from
  such a network is rated higher.

*Handling*

- *Don't remind again* in an alert switches the reminders of that kind off for the account or application it is
  about, for 30 days, 90 days or a year. What matches is still judged and kept in the alert history, anything
  worse still comes, and *Settings > Reminders* lists what is switched off.
- *Ongoing attacks*: the figure on the navigation and the figures on the page are one count - what is going on
  right now. The page opens at once with the last result and then brings it up to date.

*Keeping up*

- After the PC was off, the background sign-ins of that time are read in the scans that follow, up to 7 days
  back. Before, everything older than 6 hours was skipped.
- A lost connection to Microsoft is said as such and waited out, not reported as a failed scan.
- The sign-in history gives back the disk space of what it deleted, once a week.
- Saving the settings no longer fails when Windows holds the file for a moment.
- A build that is not the published release says so beside its version number.

How each rule works is in [docs/DETECTION.md](https://github.com/EXepCion/RADAR/blob/main/docs/DETECTION.md).

**New in 1.0.8** (cleaner screens, one layout for incidents and attacks)

- *Ongoing attacks* is laid out like *Incidents*: one row of buttons with counts (password known, stolen
  sessions, password guessing, attacking IPs), a list with a status pill and the key facts under each name, and
  all facts of the selected row on the right. It opens on the most dangerous kind that has entries. The four
  figure tiles, the tabs and the wide scrolling tables are gone.
- *Incidents* always opens on what is open. With nothing open it says so, with a link to the closed incidents
  and a note when single alerts are still open. Closed incidents look closed: a grey pill and the closing date.
- An incident's summary no longer repeats itself: title and state are in the title bar or the list, an
  arrowhead shows which row the panel on the right belongs to, and the facts are an aligned list. In an
  incident's window the strongest finding is shown, and what was only logged is marked as context instead of
  carrying the name of a stage.
- Audit log entries compare instead of listing: a change is shown setting by setting in the columns *Setting*,
  *Before* and *After*, with what was taken out and what was put in highlighted. Only what differs is shown
  (the rest on demand), lists are compared entry by entry, and the entry starts with what was changed.
- Every time shown names its time zone ("14:32 UTC-5"), in all windows and on the live map. Alerts stored
  before get theirs once.
- The reminders' header and an alert's header say less: the full title, when it happened and what happened.
  Severity, score and the rule are where they already were (the row, the risk assessment, *Copy details*).
- After a start or an update the lower left corner knows at once who is signed in: RADAR signs in quietly when
  it starts instead of waiting for the first scan.
- Less text on every page, and several layout fixes (virtual desktops: the *Add* button no longer covers the
  text beside it; values in the facts lists start at one place).

**New in 1.0.7** (one window)

- Incidents, ongoing attacks, alert history, reports and all settings are now in one RADAR window with a
  navigation on the left. The reminders, the details of an alert and the live map stay windows of their own.
- Settings have pages: detection, offices, virtual desktops, reminders and sound, appearance and start, account
  and connection, plugins, advanced. What was a submenu of the tray menu is a switch or a button there.
- The tray menu is short: open RADAR, show reminders, live map, scan now, pause, settings, exit. A click on the
  tray icon opens the RADAR window.
- The navigation shows how many incidents are open and how many accounts are under attack; its lower left
  corner says what RADAR is doing, when it last scanned and when it scans next.
- Tables are easier to read: a line under every row, the severity as a coloured pill, only the state in
  colour, and times as "Today 13:48". Suggested offices and virtual desktops have an Add button in their row.
- Sharp on every monitor: with screens of different scaling (say 150 % and 100 %) RADAR's windows were blurry
  on one of them. A window is now drawn for the screen it opens on.
- On the first start the window opens on the set-up page; the other sections are switched off until RADAR can
  read what it needs.

Fewer reminders about the same thing, and fewer about nothing:

- One password campaign against several accounts is one alert that names them all. A disabled account among
  them is a line in it; an account where something happened (the password worked, a break-in, the person is
  locked out) keeps an alert of its own.
- A risky sign-in that is also the first from a new country is one alert, not two.
- Attack chains: what an administrator does about an account (disabling it, revoking its sessions) no longer
  ties the two accounts into one "attack across accounts"; an account counts as suspected only when its password
  is known or an alert of at least Medium is open. Steps you dismissed with the whole chain in view weigh less,
  and a chain whose steps are all settled or no longer add up leaves the reminders. A chain lists each step once.
- App consents are raised by other suspicious activity only when that came first, and not at all when the
  consent merely lets an app sign people in.
- Background activity from a new country on the person's own, long-used device and a network they use anyway is
  only logged. More networks that hide where someone is are recognised by name.
- A password-only (ROPC) sign-in of an admin account without MFA stays High inside the office too.
- An app credential that keeps failing is one alert for as long as it fails the same way: dismissed once, it
  stays dismissed, and it says that it is an operational problem.
- The weekly MFA exposure report is no longer a reminder: it is in *Reports*, with a mark in the navigation when
  its figures have changed.
- Dismissing a chain offers to dismiss its open steps as well (and the other way round).
- Low alerts you have seen and that did not change for 7 days close by themselves into the alert history
  (*Settings > Reminders and sound*; can be switched off).
- After the update the open reminders are judged once with the new rules, from the data kept on the PC.

The *Incidents* page is laid out for someone on watch:

- On the left the incidents, most urgent first: severity with the highest risk score, who it is about, how far it
  got and how much of it is still open, when it last moved.
- On the right the chosen incident: a track of the five stages of an attack with the time each was reached, the
  accounts and attacker addresses, since when, and what was already done; then its strongest finding with the
  reasons that weigh most, and what to do; then its alerts in order.
- An incident has a window of its own (double-click it, or *Open details* with no alert selected): the same
  summary as on the page, the whole advice, and for each of its alerts the reasons for its rating. Its open
  reminders are dismissed or snoozed together from there; an alert's evidence and links are one double-click on.
- The page says how many open alerts are not part of an incident: those are in the reminders.
- The reminders show an incident as one row ("Incident: who - how many alerts - how far it got") instead of its
  chain alert and every step: it is opened, snoozed and dismissed as one. The window's title counts things to
  handle, not alerts.
- A details window no longer opens behind the RADAR window or an incident's window while the reminders show.
- What makes an incident is stricter: what an administrator did counts only after an alert about their own
  account, an application only through its own sign-ins, and a failing integration not at all. How far an
  incident got is told by what is still open.

Risk assessments say what they count:

- A rating that is held at a minimum says so and why (a device code sign-in is at least Low because, with a
  phished code, the sign-in is always completed on the victim's own device and network).
- Device code and ROPC sign-ins name the flow once instead of counting it in two or three lines.
- Registering a device is no longer rated up because that device has no identity yet.
- For a risky sign-in the detection Entra's rating is made of is named, not counted again; and the country of
  a cloud, VPN or hosting address is named, not counted.

**New in 1.0.6** (connecting the dots across accounts)

- Known attacker addresses: what any check proves about an address (a stolen session, a phishing proxy, a
  password that worked, a reported MFA prompt ...) is remembered for 7 days and counts in every check, for every
  account. Other accounts tried from such an address raise an alert of their own.
- Wave of unusual sign-ins: several accounts with an odd sign-in at the same time from one new network or one
  never-seen client - each alone too little to report.
- Attack chains now also run across accounts (same attacker address, or a suspected account acting on another),
  look back 30 days, follow slow attacks between strong steps, and can be completed in hindsight by a finding that
  was only logged. A reported MFA prompt is a chain step.
- New window *Incidents*: alerts that belong together as one incident with a timeline; its open reminders can be
  dismissed together.
- An alert's details say which incident it belongs to and lead there. Open windows now follow every change: the
  details of an alert, the incidents and the alert history update themselves after each scan.
- Windows open at once also while a scan is running (before, a details window could take many seconds).
- Alert details use their space better: the story, the details and the risk assessment stand side by side when
  there is room. The right-click menu is drawn in the app's own look.

**New in 1.0.5**

- The address behind a reported MFA prompt is remembered for 7 days: every sign-in from it, to any account, is rated
  higher, and other accounts tried from it - or anybody signing in from it - raise an alert of their own. A
  report that turns out to be the user's own prompt marks nothing.

**New in 1.0.4**

- New check: a user reports an MFA prompt as not theirs (Microsoft Authenticator, or the reporting code on the
  phone). RADAR raises an alert and judges it by the sign-in that caused the prompt: the account's own device and
  network ends low, an unfamiliar one high. A password attack on the same account is rated higher. The report
  also appears in the live map's feed.
- This needs the Entra setting *Report suspicious activity*. The connection check shows whether it is on and how
  to switch it on; while it is off the check is inactive and the menu says so.

**New in 1.0.3** (hardening after a review of the code)

- One installation, one tenant: after a sign-in to a different tenant RADAR reads nothing until you sign in to the
  original one again or start fresh (the stored data is archived, not deleted).
- The sign-in token is only ever sent to `graph.microsoft.com`.
- A file in the plugins folder is not run before you allowed it in the *Plugins* menu.
- Dismissed and muted alerts are removed after the retention time (90 days), as documented.
- The README lists every service RADAR talks to; licence texts of the bundled components ship with the program;
  pystray ships as plain, replaceable files.
- Guest invitations: more consumer mail providers from around the world are recognised as private mailboxes.
- The release build runs with read-only rights, uses pinned actions and is attested by GitHub.
