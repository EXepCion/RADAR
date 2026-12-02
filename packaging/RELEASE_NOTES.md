RADAR - Risky Activity Data Analyzer and Reporter, for Microsoft Entra ID.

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
