# What RADAR detects

The detection logic lives in two built-in plugins. Thresholds named here are defaults; most can be changed in the
settings file (RADAR window: Settings > Advanced > Settings file > Edit).

### Sign-in threat detection (`signin_threats`, enabled, every 10 min)
Pulls interactive **and** non-interactive user sign-ins (beta `auditLogs/signIns`), de-duplicates
them into a local history and runs these rules:

| Rule | Default logic | Ranking |
|---|---|---|
| Risky sign-ins | **successful** sign-ins Entra ID Protection rates ≥ medium / confirmed compromised, per user and day (blocked risky attempts count as attack evidence instead; `include_failed`). When the same sign-in is also the first from a new country, that is said and counted here (+10) and no second alert is raised. A rating Entra adds after the sign-in was read (a higher risk, another detection) is taken when the sign-in is read again and the sign-in is judged again - still one alert per user and day. Sign-ins by hand are read again for two hours (`interactive_overlap_minutes`, 120), background ones for 20 minutes (`overlap_minutes`), incomplete records for up to 6 hours; a rating that comes later than that is not seen. A risk marked *remediated* (the MFA was completed) takes 15 off - not where Entra saw a stolen or relayed token (adversary in the middle, anomalous token, token issuer anomaly) on no device of the account's own and no office network: a phishing proxy completes the MFA itself | scored, never below Low |
| Password attack from rotating IPs | per account in 72 h: ≥ 8 failed passwords from ≥ 6 IPs on networks the user never used (residential-proxy botnets: ~1 attempt per IP). Escalates to High if an attempt gets past the password or a device-less sign-in succeeds from an unfamiliar network; one campaign that guesses at several accounts and got nowhere is **one alert** per week naming them all; a disabled account among them is a line in it (alone it is only logged); an account where something happened keeps an alert of its own | 40–50, escalates |
| Slow password spray across the tenant | one or two wrong passwords per account, each address used about once - per account below the rule above, per address below the password spray. Counted are wrong passwords - by hand and in the background - from an address foreign to the account (no office network; no device, network or address it used up to a window before the wrong password, and no device of its own on that network within a window of it) that the person did not put right from the same address within 30 minutes (a typo on the road) - such a wrong password counts once those 30 minutes are over, so the alert comes up to half an hour after it - or with the first scan after that, however late it comes -, and a success read by a later scan still counts; what the person did meanwhile (put it right, a device of their own on that network, MFA that proves them) is read from the record of activity kept 30 days, so a day judged again later says the same; a phone with an old password fails from the person's own network or device and is not counted. A campaign is `min_accounts` (10) such accounts within `window_hours` (24), or `network_min_accounts` (5) from one network nobody in the tenant signs in from - a mobile carrier or home provider colleagues use is never that. **One alert per campaign and day** naming every account (a campaign begins at the first attempt by which 24 h hold 10 accounts, among the attempts no campaign took before; what follows on the day it became one is all its own, whichever attempt its 24 h began with (after a pause of a whole window it ends on its own day too); past midnight it goes on up to 24 h after its first attempt while its attempts keep coming at the pace that makes one: 10 accounts in 24 h, one every 2.4 h - and it is one alert, of the day it became one; a campaign once found stays what it was as more is read, so what the alert says does not change when a later scan looks at it again, read on time or late. A pause longer than that pace over midnight ends it: what comes after is the next day's campaign by itself, and below the count it is named nowhere. A wrong password in a background sign-in counts as one by hand: RADAR keeps those 30 days, as the sign-ins by hand; one Entra lists in both feeds under one id is one attempt; a network's campaign that one across the tenant takes attempts from is part of that one, whole - its alert is merged into the tenant's, which names its accounts and says its break-in; at another time it is an alert of its own, also a later one of that network the same day). High only when an account got past the password (signed in, or stopped only after it) from where the campaign tried another account - that address, or a network of it nobody here uses - or with an attack tool. Another account's wrong password counts for that only where that account is no person there itself: none of its own sign-ins from that address (for the network: from that network), from `window_hours` before the campaign until as far as it reaches, completed MFA that proves the person. Two colleagues who each mistyped at one hotel or conference are each other's typos, not the attacker's; an account that was only tried from there and never signed in from there still ties the address to the campaign. A sign-in whose MFA proves the person, from where the account's own wrong password came from as well, is the person putting the typo right, whoever else mistyped there. Where only the account's own wrong password came from (a new home line, a hotel), a sign-in is the person whose typo that was, or a guess that worked: the account is named under "Signed in where their own wrong password came from". With MFA that proves the person it counts nothing - who only guessed the password cannot complete MFA (Entra's "MFA required" just before the completed sign-in is the same person); without MFA (the password alone, or the right password stopped after it) it counts as a sign-in to check, and so does MFA that may be the guesser's own ("with a new MFA method": whoever has the password can register a method of his own). MFA proves the person when it was approved on an Authenticator the account already used `window_hours` before the campaign's first attempt; otherwise it does not when an MFA method was registered or changed, MFA was reset or a Temporary Access Pass issued for the account from `window_hours` before that attempt until an hour after the sign-in (the factor names the change and its date), nor when the copy of the accounts says the account had no MFA method. With nothing on record either way (no copy of the accounts, no such change in the audit log) it proves the person, as before. Settings: `slow_spray` (0 switches a count off) | 45, +1 per account over the count (up to 15), +5 one attempt per address, +10 flagged by Entra, +10 attack tools; Medium at most - +30 when an account got in; +15 for a sign-in without MFA, or with a new MFA method, where only its own wrong password came from - while nobody got in (no cap: with more of the campaign it is High); with a break-in it is named and adds nothing |
| Password spray | one IP, failed password for ≥ 5 accounts in 60 min (skipped if the IP is mostly successful traffic - counted by the accounts the spray did not target and by what signed in from there before it began: an account it broke into, and that account's token refreshes, make no address busy; a sign-in by hand counts each time, a background session once, not each token refresh; on an office network every success counts). One alert per address and day: two sprays on one day are one alert that names each with its own count | 80 (90 if an account then succeeded) |
| Brute force | ≥ 10 failed passwords for one account in 60 min; escalates if a success from the same IP follows - not when that success is on the office network or from the person's own known device (a phone or a mapped drive with an old password keeps failing there while the laptop signs in). Failures from the office still count: a device that locks the person out, or someone inside guessing. One alert per account and day (the success after it another): two attacks on one day are one alert that names each with its own count | 55 → 85 |
| MFA fatigue | ≥ 3 MFA requests denied or not answered (500121) in 60 min, judged by **where they came from**: from the account's own computer and network it is the person not getting through (logged); from a network and device the account never used it is somebody who has the password (High). A request denied in the Authenticator +15. The sign-in completed from the same address afterwards: -15 when that is the account's own place (an office network, a device of its own, an address it used from before the prompts), +15 from anywhere else - whoever sent the prompts got in. (The network alone makes no place the account's own: an address with the person's own provider can be rented.) One alert per account and day: two rounds of prompts on one day are one alert that names each with its own count. A reported fraud stays 90 | base 60, scored |
| MFA prompt reported by the user | The user reported an MFA prompt as not theirs (Authenticator: *No, it's not me* > report; phone: the reporting code). Entra writes the audit entry `Suspicious activity reported`; a prompt is only sent after the right password, so a true report means the password is known. The sign-in that caused the prompt is a separate row in the sign-in log (failed MFA step, same account, seconds before the report) that Entra delivers **up to 1-2 hours later**. Sign-ins by hand are read again two hours back (`interactive_overlap_minutes`), so that row is read however often RADAR scans. Until it arrives: Medium. With it, the alert is judged by where that sign-in came from: the account's own managed device and usual network → Low ("probably their own sign-in", reported by mistake); an unfamiliar network or device → High. The same device signing the account in around the report takes 25 off only when it is a device of the account's own; the prompt's session signing in successfully from an address that is not the account's own adds 20 (a later prompt was approved). No such row after `wait_minutes` (120) → High, also when the next scan comes days later. A password reset or disabling the account answers it. **Needs the tenant setting *Report suspicious activity*** (Entra ID > Authentication methods > Settings; "Microsoft managed" means off): while it is off the rule is inactive and the menu says so; when the setting cannot be read with the sign-in used (it needs `Policy.Read.All`) the rule stays active. The connection check shows the state. When the reported prompt did not come from the user's own surroundings, its address is remembered as an attacker's (see *Known attacker addresses* below). Settings: `mfa_report` (`activities`: the audit entry names, `match_seconds_before/after`, `wait_minutes`). | 50 → 25-100 |
| Wave of unusual sign-ins | Within `window_hours` (6), at least `min_accounts` (4) accounts each have a sign-in that got past the password from outside their own surroundings (no office; no device, network or address the account used before) - and all share where it came from: one network nobody in the tenant used before or a hosting/VPN network, or one client (user agent) nobody used before. Each alone stays below every rule; together they are a phishing wave or one attacker working through stolen passwords. A team abroad on their own known laptops is not counted. Settings: `signin_wave`. | 45 +10 new network, +15 hosting/VPN, +5 per further account, +15 completed sign-ins |
| Known attacker address reused | An address another finding proved to be an attacker's (see below) is used on other accounts, or somebody signs in from it afterwards. Sign-ins from a device the account already used are left out. Successful background sign-ins are read from the record of activity kept 30 days (a session going on in the background is one sign-in), so the alert names the same accounts whenever it is made again. Background sign-ins that ended before the attacker was first there do not count, nor does an account whose own the address was (used more than 12 h before the attacker came, or a device of its own at work there). The alert keeps its key, with the day the attacker was first there, as long as the address stays proven: an account that turns up there later is added to it, and one you dismissed comes back only when it is rated worse. Proved again after the proof expired, the address gets a new alert. What a server redeems with an account's token is named only while it is kept (3 h); a background sign-in that failed for another reason than a wrong password is kept 3 hours only, and an account named for that alone drops out. | 45, +20 password right, +35 successful sign-in |
| Correct password, MFA not completed | password accepted, then MFA/CA stopped the sign-in and the user never finished it, from a network/country unusual for the user (judged once `settle_minutes` (15) are over, by the next scan however late it comes; a completion from the same address up to 30 minutes after the attempt clears it - one that comes after a scan raised the alert leaves the alert standing, RADAR never takes an alert back, and no later scan counts that attempt again. One alert per account and day, naming every such attempt of the day that was not completed, whichever scan read it). That the password was right is taken from the result (the results that only come after the password) **or from the entry's own steps**: a "Password" step that succeeded, whatever the result is called (a device was required, an app was not allowed ...) | scored |
| Sign-in from unfamiliar surroundings | a sign-in by hand, authenticated then and there (not carried by an earlier session), from an address and device the account never used - in a country it is known in (a new country is the next rule's alert). The account's own address is one it used more than 12 hours before (an IPv4 address by its /24, IPv6 by its /64) or one a device of its own signs in from within 2 hours; a network (provider) it uses or its kind of client (OS + browser) passes nothing over - a residential proxy can be had with the person's own provider, and a phishing proxy passes the person's browser string on. The known client takes 5 off, and so does the provider (its habitual network, -5 instead of -15: nothing ties the address to the account), and an approval on the person's usual Authenticator takes nothing off - a new address from the home provider on the private laptop is Low, as a phishing proxy rented with that provider is: nothing tells the two apart. What a phishing proxy on a household address in the victim's own country looks like; also a person on a new private device somewhere new, so it is rated by the usual evidence. Accounts with less than `min_history_days` (7) of history are left out. Settings: `unfamiliar_signin` | base 30, scored |
| Admin role activations (PIM) | an eligible admin role is switched on (`Add member to role completed (PIM activation)`). Each activation is judged by itself. When the audit entry names the address, that address is judged: by the account's sign-ins from it in the `minutes_before` (90) before, or - when none is on record after `wait_minutes` (60), however late the next scan comes - by the address itself; until then nothing is recorded; what else the account did meanwhile (its laptop refreshing at home) says nothing about it. For a client on IPv6 Entra names one of Microsoft's IPv4 addresses: with no sign-in from it and the account on IPv6 at the time, its IPv6 sign-ins are judged; without an address, all its sign-ins of the time. Only from outside the account's surroundings (no office, no managed or known device, no address of its own - its network alone does not count) it is an alert; otherwise it is recorded quietly (15): no alert on its own - it comes up only when it follows on from an earlier step of at least Medium (see *What follows on from what*). Settings: `role_activation` | base 45, scored |
| Session token theft | the same session used from another country **and** another device (AiTM / cookie theft) - two sides without a device id count as two devices (a cookie stolen from an unmanaged computer is replayed on another); the side nothing ties to the account is judged. The same platform on both sides (-25, and -20 when the requests interleave within 10 min) and a journey that is possible (-30) are one device on two network paths only when something ties the judged side to the account: a device of its own or a company device, a device-bound token, an address it used more than 12 hours before (IPv4 by its /24, IPv6 by its /64), or a device of its own signing in from that address's /24 within 2 hours. Without that the platform is not counted (it is read from the browser string a stolen cookie is replayed with), use far apart counts as simultaneous (+15), and the journey takes 15 off when the side has a device id or a network the account uses, nothing otherwise. Sign-ins of Microsoft back-end services acting for the user (Microsoft-owned app + server credential + no user agent, e.g. "Olympus", the Office policy service) never count as the second device: they log whichever network path the device used (eSIM breakout, roaming, VPN) and often lack a device id. One alert per session and day: a session can live for weeks, and each day it is used from two places is a finding of that day | scored |
| AiTM phishing / session replay | (1) a **fresh** MFA (not "previously satisfied") completed through a hosting/datacenter network without device identity - phishing proxies must do the MFA themselves. The user's habitual network is passed over only at an address something ties to the account (one it used more than 12 hours before, IPv4 by its /24, IPv6 by its /64, or one a device of its own signs in from within 2 hours): a server can be rented with the provider the person's own VPN runs at, so a new address there is judged like any other, the network and the VPN habit taking 5 off each instead of 15 and 10 (a VPN user's fresh MFA on a new exit of that provider, without device identity, usually comes out Medium as well: nothing tells it from a rented server). In a big cloud (Amazon, Google, Oracle ...) only in a browser, not on Microsoft's own network (AS8075), on no machine of the account's there, on a network the account does not use and fewer than 3 colleagues sign in from (people work in clouds too); (2) the session of a fresh MFA sign-in used from another network within 3 h in the same country (also when neither side has a device id; pairs in two countries are session theft's). Both usual networks of the user (Wi-Fi/mobile switch: -30) only when the side that used the session afterwards is the account's own (a device of its own, an address it used before, an office) - a replay through a proxy rented with the person's own provider has both networks familiar too; alternating use (-15) only when the side that used the session on the other network is the account's own as well, and the return to the MFA's network is the account's own or carries a device id - in a replay the proxy or the person keeps using the session as well, and when a thief uses a cookie an infostealer took from the person's browser, the person works on at home: that return says nothing about who used the session elsewhere. Otherwise both are named with 0 | base 35 / 40, scored |
| MFA changes + new device | MFA method registered/deleted, MFA reset or TAP by an admin, password reset (directory audit, `Authentication Methods` + SSPR). Judged by **where** the user made the change: the address the audit entry names. His sign-in from that address (in the hour before up to 5 minutes after the change) is judged, not his nearest one - a laptop at home refreshing its tokens says nothing about a change made elsewhere. With no sign-in from there (for a client on IPv6 Entra names one of Microsoft's own addresses) a sign-in to a security-info page counts, by hand or in the background (these are remembered 30 days); without one, the worst sign-in within 15 minutes of the change that is strange to the account, else the nearest (the person's usual kind of phone on mobile data is not strange). The alert says so: *Change made from 203.0.113.7 (by the audit log); nearest sign-in: ...*; with no sign-in at all only the address is named. Of several changes within 24 h each is judged and the worst place counts, named with its change. Also judged: **what signed in afterwards** from a device/network not used before (baseline ends 12 h before the change). Background sign-ins are read from the record of activity kept 30 days, not from the sign-ins themselves (kept 3 hours), so the alert says the same when a later scan judges it again; a background session on a new device that was going on already says *since ..., before the change*. A new way to complete MFA (a method registered or changed, Windows Hello) made from an address another finding proved an attacker's (access with the right password, begun before the change - see *Known attacker addresses*) is **at least 75, High**, whatever else is known - also when an admin's account gives the method, the MFA reset or the Temporary Access Pass from such an address; not from a device of the account's own, nor at an address that is the account's own as well, nor where the person did the MFA of a session that was then used on another network (a phone going from mobile data to Wi-Fi looks the same) unless that is a hosting network. Admin resets/TAPs weigh more (social-engineered help desk). Guests skipped; new accounts (< 7 days old when the change was made - also when it is read days later) -20 | 10–30 by change, scored |
| Impossible travel | consecutive successful interactive sign-ins ≥ 500 km apart at ≥ 900 km/h | scored |
| New country | success from a country not in the user's baseline (or not in `allowed_countries`) | scored |
| Background activity from a new country | background sign-ins (none by hand) from a country the account was not seen in (in the 30 days before the first of them - also when they are read days later). When the person also signs in by hand from there about then (up to an hour after the first of them), that is the *New country* alert and no second one is raised - the alert is raised as soon as a scan reads the background sign-ins, and when a later scan reads that sign-in by hand, the *New country* alert takes its place (this one is merged into it; one you dismissed stays dismissed) - but only where that rule reports the sign-in: with too few sign-ins by hand known of the account for it, or with it switched off, the alert is raised here. A sign-in by hand there on an office network means the person is there: no alert (read by a later scan than the background sign-ins, it does not take away the alert raised for them). A sign-in by hand there days later (read with it after days with the PC off) does not take its alert away. With `new_country.include_non_interactive` the *New country* rule judges background sign-ins itself, and the alert is its. On a device the person has long used AND a network they use anyway it is only logged (their phone or laptop, wherever the address is counted to). So it is when that device is nowhere else at the same time: it travelled with its owner. The same device in two countries at once - at home at or after its first sign-in abroad, or so shortly before that no journey covers the distance (`impossible_travel.max_speed_kmh`) - stays an alert and says where else it was: a device is in one place, its sign-in token need not be (or it is a VPN, or a carrier's address counted to another country). A device that was logged as travelled is watched for `watch_hours` (48) from its first activity abroad: when it signs in at home again within that time and sooner than any journey allows, the finding is raised after all - also when the scan reads it days later (RADAR was off), and also when its last hours abroad are read in the same scan; a sign-in by hand abroad hands it to the *New country* alert as above only up to an hour after the sign-in at home; networks that hide where someone is (VPN, hosting) count as for any sign-in. An application that is not Microsoft's own and signs in for at least `app_server_min_accounts` (3) accounts from one cloud / hosting network (counted from 30 days before the sign-in) is that application's own server (a connector, an assistant, a sync service), not a device abroad: logged only | scored, otherwise never below Low |
| New IP shared by several accounts | a never-seen IP used by ≥ 2 accounts within 24 h (AiTM phishing proxy) | scored |
| Attack tools / scripted sign-ins | interactive sign-ins from HTTP libraries/attack tools (`Go-http-client`, `python-requests`, `axios`, …); failed ones from one address count for that address and day (`min_failures`, 3), whichever scan read them | scored |
| Legacy authentication | successful IMAP/POP/SMTP AUTH/EAS/… sign-in | scored, never below Low |
| Pinned accounts | an account in `pinned_accounts.accounts` signs in successfully from any other IP | 85 |
| Device code / ROPC sign-ins | completed device-code or ROPC (password-only) authentication. Base 55 for device code and 65 for ROPC (the flow is counted once). For ROPC of an admin account that needs no MFA the office network takes off only 10 instead of 30 (the password sits in a script), so it stays High there too. A device-code sign-in is one event, judged here once: its record names the device that **approved** the code but carries the address of the machine that **asked** for it, and so do the tokens that machine was given (the same application at the same address, after the sign-in). Neither is session theft, session replay or a place where the person was (see *A machine's place* below); the same tokens used at any other address are judged like any other sign-in. When the approving device was in use on another network or in another country than that address within 30 minutes before or after the sign-in, the code was asked for somewhere else: that device's identity, management and sign-in token and the MFA done on it are not counted for the machine that asked, +15 instead - so a phished code (approved by the victim at home, asked for from the attacker's network) comes out High, also for an account without any role. For an account on `device_code.allowed_users`, or with this rule switched off, nothing is passed over: the other rules judge these sign-ins like any other | scored, never below Low |
| Admin tools & device registration | first use of Azure CLI / PowerShell / Graph tools, or a device registration. What a sign-in to the registration service was is told by the audit log (the entry of the same account within minutes): a registration names the device it produced (a link to the device in Entra) - a Windows Hello key set up on a device that exists is no device registration and is left to the MFA-change rule. The sign-in waits up to 30 minutes (`device_enrolment.wait_minutes`) for the audit entry and for the directory's word on the device: one that is managed and came through the organisation's own programme (registered for Windows Autopilot, Apple's automated enrolment) is a company device being set up - logged with that programme named; the device counts as the organisation's own, and nothing follows on from its registration through it (see *What follows on from what*). Without that proof it is judged as before. One alert per account and day: it names every device that day's registrations are known to have registered (its own first) - a later registration whose device nobody knows does not make it forget the device, its id and its programme an earlier scan named. What a scan settled about each such sign-in (the device, a Windows Hello key, or that the audit log said nothing - and the new device seen signing in right after it, a background sign-in kept only for hours) is kept for 30 days: where the run of the rules after an update judges again (see *What is read late is judged too*), it asks no audit log and judges with that; a registration whose outcome it does not know (read by a version before this was kept) it leaves as the scan left it, and one still waiting for its audit entry it does not judge at all, as a scan does not | scored |
| Corporate device enrolments (a record, no alert) | While a company device is enrolled, the account signs in to the enrolment service before the device has an identity: with Apple's automated enrolment from the service's own address in a cloud (another country, no device, password only), with Windows Autopilot from wherever the new computer is unpacked. That it is an enrolment cannot be read from the sign-in - the address may lie in ranges anybody can rent - but from the result: within 30 minutes the account registers a device that the directory knows as **managed** and as coming from an enrolment only the organisation's own devices can go through (Apple: `enrollmentType` contains `DEP`, the serial number is assigned to the organisation; Windows Autopilot: the device carries a `[ZTDID]` physical id, its hardware was registered for the organisation). Such a sign-in to the enrolment service is held back until that shows; then it and the account's other sign-ins from that address in those minutes become one record and are not judged as the user's own (no new country, no risky sign-in, no impossible travel measured against them, no "new IP shared by several accounts", no attacker address remembered, nothing recorded of them that could tie them to another alert) and what they brought is not learned as the user's habit: the service's country, network and address stay as new for the account as they were. Without the proof they are judged like any other sign-in, at most 30 minutes later; the address itself excuses nothing. Settings: `device_enrolment` (`corporate_types`, `wait_minutes`). | record |
| App sign-ins (service principals) | apps signing in with their own secret/certificate (there can be thousands a day), judged against a per-app baseline (countries, /24 network ranges, credential key ids; 3 days learning; raw rows not stored): new country -> Medium, first use of a credential -> Low, new range in a known country -> logged, >= 50 credential failures a week -> Low "credential failing" (Medium if from networks outside the app's baseline = someone trying its secrets). A credential that keeps failing the same way is one alert for as long as it does: dismissed once it stays dismissed, and returns when it fails differently or starts again after a week without | 10-70 |

Every scored rule also uses: **MFA registration** (account sync reads the registration report; an enabled member
without any MFA method gets +20 - whoever has the password can register their own MFA), **which Authenticator
approved** a successful MFA (usual device -10, a device the user never used +20) and **token binding** (a
device-bound session cannot be replayed: -25 in session theft / replay). MFA denials show the number-match result.

### Account context & MFA exposure
About twice a day the tool reads (read-only) all users, their state, password age and last sign-in, active
admin role assignments - also a role given to a group, which every member of the group holds as if it were given
to them (the account context names the group: "Security Administrator (through the group Tier-0 Admins)") -, roles
activated via PIM in the last 30 days (PIM eligibilities themselves need an extra permission; a role an account is
eligible for through a group counts once it is activated), and every **enforced Conditional Access MFA policy for all users with its exclusions**
(for example a group of service accounts). A policy that excludes a directory role excludes who holds that role for
the whole tenant, and only a built-in role (Microsoft: a role assignment scoped to an administrative unit or to one
object, and a custom role, are not supported); Microsoft does not say whether the exclusion applies to a role held
through a group, RADAR counts it as applying. The account context changes *which expectations apply*, never a
blanket discount:

| Account | Treatment |
|---|---|
| Excluded from MFA (password-only) | +15 on every finding, no "habitual VPN"/travel excuses - and no discount for a network the account uses (habitual or usual): the password alone signs it in, and whoever has it can take an address on the same cloud, VPN or home provider; the line says so with 0 points. And the **strict rule** below |
| Admin (active or PIM-activated role, its own or through a group) | +10, highly privileged roles (Global/Privileged Role/Security/CA Admin, sync accounts …) +20 |
| Disabled | a successful sign-in while the account was disabled is **High**; attempts are annotated. The copy of the accounts can be up to `account_sync_hours` (12) old, so whether an account was disabled at the moment of a sign-in is worked out in one way: from the state the copy was read in, through the "Account enabled" / "Account disabled" the audit watch logged since, oldest first, to what Entra said when it was asked again. So an account disabled after the copy was read counts too, and one enabled again and then disabled again. Within 10 minutes of such a change the account counts as enabled (the two logs do not agree to the minute: a sign-in just before "enabled" came after it, one just after "disabled" is a race). Before RADAR says "disabled" it asks Entra about that account (only accounts that would be accused and not answered for since, at most 20 a scan, one request each; after one request Entra does not answer, none more in that scan). Entra says enabled and no "Account enabled" is on file yet (the audit log comes minutes to an hour late; or the audit watch is off): nobody knows since when, so nothing is said - those sign-ins wait, and once the event is there the next scan says what signed in while the account was still disabled. Entra cannot be asked (throttled, no network): the copy and the audit watch's events decide. What is learned (also a new name) is kept until the next full read |
| Break-glass (`breakglass_groups` and/or `breakglass_accounts` patterns) | +20 on every finding, whether the group or a name pattern says it (also for an account the copy of the accounts does not know yet). A group that cannot be read is read again at the next scan - only the group, not all accounts. The reminder about what scans go on without names it from the second scan in a row on, and at once when the group does not exist (a wrong id or a deleted group). Any successful sign-in is **High** - also from the office, on a managed device, with strong MFA: a line says it is rated at least High (background sessions included, one reminder per week); failed attempts raise an alert too |

**MFA-excluded accounts (strict)** learn each account's 30-day pattern (IPs, networks, apps, protocols,
countries). A successful sign-in outside it is an alert, rated by how far it strays: base 35, +15 for the
exclusion, then a new network +20 (a new address in a network it already uses +5), a new country +20, a dormant
account waking up +20, a new protocol or browser use +15, a new application +10. A new network or country is High
(a new network several colleagues use: Medium); a new address in its own network, a new protocol or a new
application on its own is Medium. A correct password stopped by Conditional Access from an unfamiliar network is High; 3 failed
passwords from unfamiliar networks within 24 h already raise an alert. The **weekly MFA-exposure report** (kept
for *RADAR > Reports*, never a reminder; a mark on Reports tells when its figures changed) lists
every excluded account with last sign-in, password age, what it really uses and clean-up flags (unused,
old password, looks like a person, disabled, admin role). Directory audit watch raises **High when someone is
added to an MFA exclusion group** (also via access-package approvals).

### Risk score (0–100)
The reasons listed with an alert add up to its score. When a later scan finds the same alert again with a lower
score, the alert keeps the explanation of its highest score - title, summary, reasons and fields - and only adds
what the later finding saw to its evidence. A later finding as high or higher is the explanation from then on, with
its own fields only: a line of the earlier one it no longer carries goes (a spray that got in no longer says it was the
person's own wrong password). What RADAR wrote into the alert itself stays - the response on record, what it is
correlated with, a note, why it came back, was merged or closed - and so do the known attacker addresses its evidence
was seen with. Why it left the reminders (merged into another alert, a Low alert or an attack-chain alert of an
earlier version closed by RADAR) stays only while it is out of them: an alert that is a reminder again - it got worse
or crossed the threshold, a new tie raised it, a response did not end it, it was put back - no longer says so. (One
merged into another does not come back for crossing the threshold, see below. And nothing is merged into an alert
nobody is shown - below the notification level, switched off, a context record, or one merged into such: a merge
is followed to its end, and what it would take the place of stays, or comes back.) Why an alert came back for an entry (*Came back for*) is said while it is why the alert is
there: one that comes back rated worse, through a new tie or an unended response, or that the user puts back, no
longer says it. An
alert gets worse when its rule rates it at a higher level - or, once its rule rated it High, at a score at least 10
higher (an attack raised at 70 that then got past the password): a dismissed one comes back, a snooze ends, an open
one is marked new. Its own rating counts, not what a tie, a response or a correlation made of it - and where a tie
had raised it, it does not come back while it shows exactly what it showed (one a tie took to 100 whose rule
reaches 100 by itself); below High only a
higher level counts (for a merged alert see the next sentence), and a score creeping up scan by scan while a
campaign grows brings nothing back. An alert merged into another stays out while that alert is one the user is
shown: found again no worse - also at or above the notification threshold - it is updated quietly and keeps its
note. It comes back, announced, when its own rule rates it at a higher level or - at any level - at a score at
least 10 higher (an account in a merged password attack that then gets past the password) - also in the scan that
would merge an open alert into one already on screen -, and when the alert it is in stops being shown: switched
off (by an entry made after the update to 1.0.16: what was hidden before stays), or judged anew below the
notification level. One that came back rated worse, or that the user put back, is not merged into that alert
again. An alert others are merged into is kept in the history as long as they are. (Of an alert merged by a version before 1.0.16 only the title of the alert it went into is known: where that title has changed since, RADAR learns which alert it is from the next scan that names it, and both hold from then on.) An alert that is in the reminders or snoozed does not
leave for one the user dismissed or snoozed; one found for the first time is merged into it. Within one scan the
order of the findings does not matter, nor whether an unchanged alert is read again. Where a rule never rates lower than a minimum (risky
sign-ins, device code / ROPC, legacy authentication, background activity abroad on an unknown device, a break-glass
account signing in) and the
reasons add up to less, a line says so and why. Nothing is counted twice: where the base of an assessment already
says something (the flow of a device code / ROPC sign-in, Entra's risk rating and the generic detection it is made
of, a device that is just being registered and so has no identity), it is named and not added again; and for a
risky sign-in that is also the first from a new country, the country counts only when the address is not one of
a cloud, VPN or hosting network.

Every context-dependent finding starts from a base for its pattern and gets points added or removed
for evidence in the sign-in and the local history. The **Risk assessment** box of an alert lists each
factor. Score → severity: < 25 Info (logged, no pop-up), < 45 Low, < 70 Medium, ≥ 70 High. The reminder list
is sorted by severity, then score.

| Raises the score | Lowers the score |
|---|---|
| Hosting / VPN / bulletproof / cloud network (ASN list in `netintel.py`) | Corporate network (trusted named location / `trusted_ips` / `scoring.trusted_asns`) |
| Entra ID Protection detections (anonymous IP, AiTM, anomalous token, …) | User's usual / **habitual** network (≥ 3 days); user **regularly uses VPNs** (≥ 3 days); network used by ≥ 3 colleagues - each in full only where something ties the sign-in to the account (see below) |
| Network never seen in the tenant | Known device of the user; on unmanaged devices a **known client** (same OS + browser family); MFA approved on the user's usual Authenticator - both in full only with such a tie |
| No device identity; device never seen for the user | Company-managed device (Entra/hybrid joined or compliant) |
| Password only (no MFA); SMS/voice MFA | Device-bound SSO token (PRT); phishing-resistant MFA (WHfB, FIDO2, passkey); passwordless phone sign-in |
| Attack-tool user agent; device code / ROPC flow | Same device active from the home country at the same time (VPN switch) |

Device and network familiarity come from a 30-day per-user **profile** built from *all* sign-ins (phones and desktop apps mostly sign in non-interactively, whose raw rows are only kept for 3 h - but wrong passwords, kept 30 days).

**What the account knows counts in full only where something ties the sign-in to it.** Its provider (habitual -15,
usual -10), a provider ≥ 3 colleagues use (-10), its habit of using VPNs (-10), its kind of browser (-10) and an
approval on its usual Authenticator (-10) are all things an attacker has as well: residential and mobile proxies are
sold by provider and city, any VPN will do, a phishing proxy passes the person's browser string on, and behind a
phishing page or in a flood of prompts the person approves on their own phone. So they are taken off in full only
when the sign-in is on an office network, on a device of the account's own (in use for 12 hours and vouched for, or
company-managed), or from an address the account used more than 12 hours before (IPv4 by its /24, IPv6 by its /64)
or that one of its own devices signs in from within 2 hours. Without that each takes off 5 and the Authenticator
nothing; the reason says why (*- but nothing ties this address to the account: a provider can be rented*), and
the *user's habitual VPN* label is not given. These amounts are the `UNANCHORED_*` constants in `scoring.py`.
A person at home mostly has the tie (the same line for days); what keeps only the small share: a phone on mobile
data that is registered nowhere (its addresses come from changing /24s and /64s), a line that was given an address
from another block, a private computer at a friend's or in a café, and a VPN exit the account never used. Accounts
that sign in without MFA get nothing off for a network they use or for a VPN habit, tie or not, as before.
Entra lists some sign-ins under one id twice - the sign-in by hand, and a background record of the same request (often a refused one). They are kept as two: the background copy never replaces the sign-in by hand, which stays its 30 days.

**Familiar needs age.** A device, a network, a client (OS + browser) or an Authenticator counts as the account's
own only once the account has used it for 12 hours (`scoring.familiar_after_hours`; the MFA-change rule's
`baseline_gap_hours` follows it unless set). What turned up moments ago cannot vouch for what
follows it: an attacker who registers a device signs in with it seconds later, from the network it was registered
from - that is not a *known device* on a *usual network*. Until then the device is named as *first used N min
before*, and its device-bound token lowers nothing (the token says as much as the device does). One exception: a
new network is the user's own at once when a device that is already familiar uses it - the phone on a hotel's
Wi-Fi.

**And somebody has to vouch for a device.** Age alone does not make a device the user's: it must also have been
seen where the account otherwise is - on an office network, on a network the account knew before the device
appeared, or on one an older device of the account uses. A device registered through a datacenter and only ever
used from there stays a stranger (*in use since ..., but only on networks the account does not otherwise use*),
its token lowers nothing, and the network it works from does not become a *usual* or *habitual* one through it.
The first devices of a new account need nobody to vouch, and a device nobody vouches for becomes the user's own
after 14 days all the same (`scoring.unvouched_after_days`) - a phone that only ever uses mobile data.

**A machine's place is not the person's.** A sign-in tells where the person is - unless it was made on a machine
the person works on from somewhere else, or on one that only asked for a token for them. Then the address, country
and network are the machine's:
- a virtual desktop or shared host listed in the settings (`virtual_desktops`: device name, wildcard pattern or
  address range - Citrix, Azure Virtual Desktop, terminal servers);
- a machine in a cloud data centre, learned from the records: a device with an identity of which at least 95 % of
  at least 20 sign-ins came from cloud or hosting networks (the ASN list in `netintel.py` and `scoring.extra_asns`;
  not `scoring.trusted_asns`), first seen at least 12 hours ago (`scoring.familiar_after_hours` - one that
  turned up in a data centre an hour ago is a stranger's as likely as not). Only its sign-ins from such a network
  count; the same machine anywhere else is judged as usual, and a laptop that is behind a cloud gateway most of the
  time is no such machine;
- a machine reached by remote desktop: a sign-in that came with a remote desktop token (and that machine's further
  activity at that address), or a registered computer (not a phone or tablet) that began signing in within
  3 minutes after the account's remote desktop client (Remote Desktop, Windows App, Azure Virtual Desktop,
  Windows 365) signed in from another device at another address;
- the machine that asked for a device code (see the device-code rule).

The rules that place the person pass such sign-ins over: impossible travel (also as the previous position), new
country, background activity from a new country (also the same device in two countries at once), sign-in from
unfamiliar surroundings, the wave of unusual sign-ins and *same device active from the home country*. No country is
learned from them: one the account knows only through such a machine is still new for the person. And they make no
network the account's usual or habitual one: of a network the account used on such a machine only its other use
counts, and on a cloud or hosting network colleagues who use it only on such machines are not counted among the
colleagues.

New-country / travel alerts are also **classified**: *corporate network*, *likely VPN / proxy*,
*user's habitual VPN* (only at a VPN exit something ties to the account, see above), *likely travel (known device)*
or *unknown device*. A trip with the user's managed laptop or a VPN
on it scores low and does not pop up. An unknown device on a hosting network does.

### Detail views, links and original log entries
Nothing in a detail view is cut off: summary, fields and risk factors wrap and scroll (a very long list of accounts
ends at a whole name and says how many more there are - "..., ... (+12 more)"; the evidence has them all); the
split between them and the evidence table is sized to the content and can be dragged. The selected evidence row is shown in full
below the table (long cells such as targets or user agents included). All text can be selected and copied.

**Blue text is a link.** Click = the most useful action, right-click = all actions + copy (the bottom line says
what a click will do):

| In the text | Click | Right-click adds |
|---|---|---|
| user / guest address, User ID | user in Entra | sign-in logs, authentication methods, audit logs of the user |
| app name, app id (Initiated by, App, Application, Targeted apps) | enterprise app in Entra - the one the alert is about, by its id; when only a name is known and several applications carry it, the link says so | its permissions; certificates & secrets and owners (apps registered in this tenant) |
| group, CA policy, device, role | the object in Entra / role description (Microsoft Learn) | group members, Roles and administrators |
| Graph permission | what it allows (Microsoft Learn) | |
| IP address, AS number | AbuseIPDB / ipinfo.io | the other one |
| a web address in a log value (user agent, reply address, an audit value) | copies it - it is never opened: anyone can put an address there | |
| tenant id | which organisation it is (shown in the window) | cross-tenant access settings |
| Sign-in ID / Audit ID / Correlation ID | the original log entry **in the app** | |
| alert title (a step of the story on top of the details, Correlated with, Related signals), the time of an earlier alert (*Earlier:*) | that alert | |
| session / request / token ids | copy | |

Names and addresses are looked up in Entra (read-only Graph, cached) to find the object id the portal link needs;
"not found" means deleted, external, or not a directory object. Entra does not document its portal routes: the
links use the routes the portal itself shows in its address bar.

Double-click an evidence row (or the button above the table) to open what it refers to: the complete **sign-in
record** (basic info, location/ASN, device, authentication steps, Conditional Access - double-click a policy to open
it - risk, raw JSON), the **audit entries of the operation** (every entry with the same correlation id: activity,
who - user or app, app-only note -, each target with all changed properties old -> new decoded from JSON, additional
details such as the User-Agent), the referenced **alert** (the steps an attack-chain alert of an earlier version
lists) or the **account** (MFA exposure report).
Right-click a row for the same plus copy cell / row. The *Ongoing attacks* window works the same way (right-click,
full row below the table, double-click an IP for its reputation).
All tables sort by clicking a column header (again = reverse). The Entra portal has no deep link to a single log
entry, so **Open in Entra portal** / **Entra: sign-in logs** copy the Request ID to the clipboard and open the
sign-in logs, where you add the *Request ID* filter and paste it.

Noise controls (in `config.json → plugins.signin_threats.settings`):
- `trusted_ips`: office / VPN egress IPs or CIDRs, either a list or named, e.g.
  `{"198.51.100.177": "NZ office (Auckland)"}` (alerts then say *Corporate network: NZ office*), and
  `trust_named_locations` (CA *trusted* named locations, on by default). Geo rules ignore them, the score drops.
  To find office IPs: many different users, mostly managed devices, on weekdays.
- `pinned_accounts.accounts` pins service accounts to IPs/CIDRs, e.g.
  `{"scanner@contoso.com": ["198.51.100.10"]}`, or `["trusted_ips"]` for "any office IP" (follows the office
  list): legacy auth from those IPs is expected, any successful sign-in from elsewhere is a High alert.
- `ignore_users`, `ignore_ips` exclude completely; `legacy_auth.allowed_users`,
  `device_code.allowed_users` allow-list per rule. User lists accept wildcards (`meetingroom-*@contoso.com`).
- Impossible travel skips the same device, the same country and country-level-only geolocation by default - and a phone or
  tablet on mobile data, whose address is located at the carrier's gateway (`impossible_travel.ignore_phone_networks`).
- `scoring.trusted_asns` (e.g. your VPN/ZTNA provider), `scoring.extra_asns`
  (`{"64500": ["Name", "vpn"]}`), `scoring.suspicious_user_agents` (regex list; `null` = built-in).
- Thresholds and windows per rule, `notify_min_severity` (general) for what pops up.

First run: imports a 30-day interactive baseline (Entra's full retention) and evaluates the last 24 h (≈ 4 minutes).
Raising `baseline_days` later fetches the missing older days once. After a time in which RADAR was not running, the
non-interactive sign-ins of the last `non_interactive_max_catchup_hours` (6) are read at once and those before in
the following scans, newest first (`backlog_pages_per_run` pages of 1000 per scan, up to
`non_interactive_backlog_days` = 7 back; 0 = skipped). Sign-ins made by hand are always read afterwards, as far back
as they are kept (`retention_days`, at most Entra's 30 days), and what a scan's own reading left unread within the
catch-up hours is read whatever that setting says. The same goes for more sign-ins than one scan reads
(`max_pages_per_run`, 400 pages of 1000; for the applications' own sign-ins 200): Microsoft lists the newest first,
so what the page limit left unread lies before the oldest sign-in read - it is owed and read by the following scans
in the same way, interactive, background and application sign-ins alike, and a baseline import the limit cut short
is completed by the following scans from where it stopped. What they read of it is baseline, never judged, and the
sign-ins the first scan is to judge wait until the baseline is complete - those scans follow one another at once,
and no check runs in them -, so they are judged against all of it. What is read afterwards feeds the profile (devices, networks, countries) and
the rules that judge each new sign-in; rules that compare within the last minutes or hours (session replay right
after a fresh MFA) see only what is still stored. Non-interactive sign-ins (thousands per hour in a mid-size tenant)
are kept for 3 h only (`non_interactive_retention_hours`; raise it to ~26 if you turn on `include_non_interactive`
for the geo rules). Those that failed with a wrong password (50126, 50053, 50056) are kept as long as the sign-ins
by hand (`retention_days`, 30; longer where the background ones are kept longer): the password spray checks count
them, and a campaign counted once is still there when a later scan looks at it again. They do not make an address
established or a client known (*New IP shared by several accounts*, *Wave*). About 1.7 MB per 1,000 of them.

**What is read late is judged too.** Sign-ins by hand and the audit log are read from where the last delivered scan
stopped - after a weekend with the PC off, from Friday. The audit log carries only when an entry happened, and
Microsoft lists entries minutes to an hour after that: every scan reads it again from an hour and a half before the
newest entry it has read (`overlap_minutes` of the audit check, 90), and what it reads again is told once. An entry
listed later still, after newer ones were read, is not read; a longer `overlap_minutes` reaches it. The sign-in
check reads the account changes its rules use - MFA methods, passwords, reported MFA prompts, role activations -
again from 90 minutes before the newest of them it has read as well (always 90, whatever the audit check's
`overlap_minutes` says). A sign-in Entra lists first as a preliminary record (the account's name not filled in yet)
waits up to 30 minutes for the completed record and is judged as completed; one not completed by then is judged as
listed, and judged again once when the completed record comes (incomplete records are read again for up to 6 hours).
The rules that look back a fixed time from *now* (a correct password stopped by MFA: 3 h; a wave of unusual
sign-ins: 6 h; MFA changes, admin role activations, reported MFA prompts: 24 h) then also reach back to what the
scan read: to the oldest sign-in by hand it judges - and as far before it as that sign-in bears on (the 24 h after
an MFA change, the hours of a wave) - and, for the account changes, to where it read the audit log from. An alert of
a day (an account's, an address's, a session's; a week's for an attack from rotating addresses and for a disabled
account's background sign-ins) is made from all of that day's sign-ins the history holds, whichever scan read them:
a scan that reads one more judges the day again and says the alert anew - a success after a password attack, an MFA
completed after denied prompts, a second spray from the same address, the sign-in by hand that came with an attack,
the first sign-in from a country listed after the second. Where an alert said too early would stay - RADAR never
takes one back - the rule waits until what could still change it can no longer come: a wrong password 30 minutes (it
can be put right), an admin role's activation until its sign-in is in the log (`wait_minutes`). Background activity
from a new country does not wait: a sign-in by hand there within the hour that a later scan reads makes the *New
country* alert take its place (merged into it). A correct password stopped by MFA is judged after `settle_minutes`
(15): completed later than that, within 30 minutes, its alert stays - but its address does not count against the
completion itself. A wave is still what lies within its window, a slow spray what became a campaign within its window and what
followed on that day, and an account's changes days
apart are each judged by themselves. The background sign-ins a backlog brings do not move these windows, and neither
does the run of the rules after an update over the stored hours: what lies further back has lost its background
sign-ins by then and would be judged on less than it was. That run (and `--rescore`) judges again only when the
sign-ins kept hold the background sign-ins as far back as all the others. The rules read everything kept: which
sign-ins were made on a machine reached by remote desktop is told by the remote desktop client's sign-ins of 31
days, mostly background ones; when an address or a country was first seen, by every sign-in kept. RADAR notes with
each clearing from when on it holds every background sign-in; what a version before 1.0.16 cleared is not known, so
that counts from this version's first scan on. Otherwise no rule is judged again, every alert stays as the scans
left it, and the log says why and from when on it could be. Background sign-ins are kept for 3 hours
(`non_interactive_retention_hours`; only wrong passwords longer): with the default, open alerts always keep the
ratings the scans gave them. Kept as long as everything else (720 with `retention_days` 30), the run judges every
rule again once RADAR has kept them that long - from the sign-ins of the hours it judges (72; `--rescore H`: H) and
with the rules' windows up to now: an alert of a day or a week that began before those hours is judged from the part
within them, and what has passed the 30 days since a scan judged is no longer there for it. For that reason the run
after an update confirms an alert or makes it worse, and never lowers it: a judgement that rates it lower leaves it
as the scans left it, as a scan's finding that reads it lower does. One that makes it worse - a higher level, or on
a High alert at least 10 points more - is announced. `--rescore` lowers as well: it is run on request, after a
setting was changed, and prints every alert it changed. The rules that count attempts within a time - a password
attack from rotating addresses (72 h), wrong passwords on an MFA-excluded account (24 h), refused sign-ins on a
disabled account (3 h) - count the window up to now and the window up to each attempt the scan read late (by hand or
in the background), as they would have on time, and every such window that holds enough is an episode of its own:
after five days with the PC off, an account attacked on Tuesday evening and again on Friday evening has both attacks
found, not only Friday's. One window at a time: the episodes never overlap (the later one keeps the attempts they
would share), so attempts days apart are never added up. Their alert goes by the week (the excluded account's: the
day) of the attempts, not of the scan - one raised before the PC was switched off is brought up to date, not
doubled; episodes in different weeks (days) are separate alerts. Two episodes in the period of one alert - Tuesday's
and Friday's attack in one week - are that one alert: its figures are those of the worse episode, never the two
added up as if they were one stream, and the field *Separate episodes* lists each with its own count (its evidence
shows each). A rotating-IP campaign is one alert per week too, naming each account once. An address nobody used
before is new for the sign-ins of its first 24 h, also when they are read days later. The run of the rules after an
update keeps to the windows up to now here too. The rules that count within an hour - a brute force on one account,
a password spray from one address, MFA prompts on one account - find every attack in what the scan read as well, not
only the busiest: attempts with a pause longer than the hour between them are two attacks, each counted and judged
by itself (a sign-in from the attacking address afterwards, the traffic the address carried, a prompt approved: what
followed that attack, not what came days later). An attack that goes on for hours is one, its busiest hour counted
as always; one that goes on past midnight has the busiest hour of each further day as well - on time it had an alert
each day. The slow spray across the tenant (24 h) goes through the attempts in their order, each campaign beginning at
the first attempt by which a window holds enough accounts: a campaign on another day is one of its own, one that
goes on for days comes out about once a day, read on time or late alike (where wrong passwords that count come
for more than a week without a pause of 24 h, how that stretch falls into campaigns can shift by hours), and a
network's campaign is part of the tenant's where the tenant's takes its attempts in. Each wrong password in it is
judged with what the account used up to a window before it, as on time: an address the person began to use on
Wednesday is theirs for a typo on Friday, and their laptop on a network on Sunday does not make Tuesday's wrong
password from there theirs. These alerts go by the day: two attacks on one day are that one alert, as above - the
figures of the worse, each in *Separate episodes* with its own count. A wave of unusual sign-ins was already found
wave by wave. Background activity abroad is judged with the 30 days before it - the countries the account was active
in, the accounts an application signs in for from a cloud network - and a second country read in the same scan with
what the account did up to then; a sign-in by hand there days later does not take its alert away. Read on time,
every alert keeps the key, score and figures it had.

**Nothing that was read is lost.** A bookmark - how far the sign-in log, the audit log, the applications' sign-ins
were read - moves only when what was read up to it is in the alert store. Sign-ins are marked *unjudged* in the
step that stores them and stay so until the findings of the scan that judged them are stored; they are not
cleared meanwhile, however old a background record is. A scan that is stopped (RADAR closed, the PC shut down),
crashes or fails - also in the middle of reading - therefore leaves nothing behind: the next scan reads from the
same place and judges what waits. It never gives up: a rule that fails keeps the scan open (its sign-ins are
judged again by the next scan), and after two scans in a row that did not finish, or a rule that failed, a reminder
says so until it works again. That goes for every reason a scan does not finish: a fault, Microsoft Graph
refusing (too many requests, a server error), findings that cannot be stored. "Not everything could be judged",
"scans go on without ..." (what keeps failing: a check, a break-glass group, the Conditional Access policies, a
group they exclude) and "the last scans did not finish" are reminders of their own. One you dismissed comes back
only when something new is in it. With reminders open, the tray adds "the last scans failed" after two in a row. A rule that fails in three scans in a row stops holding the scan back: from then on
the scan is complete without it - what it reads is judged by all the other rules, and not by that one afterwards -
while the rule is still tried with every scan and one reminder names the check that keeps failing until it works
again.

*No check holds a scan up.* Each check has `rule_timeout_seconds` (60; 0 = no limit) for what a scan gives it to
judge. One that is not done by then is stopped where it next asks the sign-in history, what it had found so far
is dropped (it is not all it would have found), and the scan goes on with the next check. The first time, the scan
stays open: the next scan judges the same sign-ins again. When the check runs out of time a second scan in a row,
the scan is complete without it - those sign-ins are not judged by that check, the next ones are - and the
reminder names the check, its limit, how many sign-ins it had and where it was (for example `the check 'New
country' (did not finish within 60 s on 50,000 sign-ins; it was at new_country, rules.py:1681)`). The log has a
line for every scan whose checks took a second or more: the total and the three slowest. What is done with the
findings after the checks - remembering the attacker addresses they prove, noting what each alert saw - has the same time and is treated the same way (and when checks run out of time in turn, the second such scan is
complete without whatever runs out of time in it): the first time the scan stays open and the findings whose notes are missing
wait for the next scan; given up, such an alert carries a mark that where it came from is not known. A scan that
stays open reads no application sign-ins; the next one does.

*A backlog is judged in portions.* A scan judges at most `judge_per_scan` (50,000; 0 = all at once) of the
sign-ins that wait, the oldest first, stores what it found and is followed at once by the next scan, until nothing
waits. The background sign-ins the waiting ones are to be judged with are kept until then
(`non_interactive_retention_hours` counts back from the oldest sign-in that still waits for a later scan).

*A scan that runs long is said.* When a scan has been running for `general.scan_warn_minutes` (30; 0 = never), a
reminder says since when, what it is doing right now (reading from Microsoft, judging sign-ins ... and where in
the code), that nothing is lost and that RADAR cannot stop a scan from outside; the log has the whole place. The
reminder goes when the scan ends. From two minutes on the tray says since when RADAR is scanning.

*Reading from Microsoft has its time too.* A scan that has read before reads the range since then in
`download_streams` (3; 1 to 4, 1 = one request after the other as before) equal time slices at once; when Microsoft
answers "too many requests", the rest of that scan's reading goes on one at a time. All reading of sign-ins in a
scan - every kind, then what is owed from before - has `download_seconds_per_scan` (240; 0 = no limit): when they
are used up no further page is asked for, and what was not read is owed and read by the scans after it, the newest
first, like what a page limit leaves. The first scan of all (the baseline) is neither sliced nor cut. When
sign-ins are still owed `behind_warn_hours` (6; 0 = never) after that was first noted, one reminder ("reading is
behind") says which sign-ins from when to when are not read yet and since when; it goes when everything is read.
What is owed and by now lies further back than RADAR reads (`retention_days`; for background and application
sign-ins `non_interactive_backlog_days`) is given up: the reminder says at once which sign-ins from when to when
were not read and will not be.
The log says how long a scan read whenever that was 30 s or more, or was cut.
Every request to the sign-in and audit logs - each scan, look-up and check, retries included - keeps to one pace: at
most `general.log_requests_per_10_seconds` (4; 0 = no pace; another whole number is kept to as written; anything else counts as 4 and the log says so)
within any 10 seconds; Microsoft allows 5, for all RADARs that sign in through the same application in one tenant together (each
RADAR keeps its own pace). A "too many
requests" that names a wait holds back every request to them for that long (with the pace at 0, only the request
that was answered). The sign-in scan's time for reading includes these pauses, and a pause ends when that time is up. Requests a person waits for (opening an entry, the set-up check) go first:
while one waits, no scan takes a free turn; the limit and any "too many requests" wait apply to them as well. The
log line after a scan says the most that went to these logs within 10 seconds and how long the scan waited.

*Sized for a large tenant - what is measured and what is worked out.* The checks are
measured on a made-up tenant of 3,000 accounts with 15,000 sign-ins by hand and 450,000 background sign-ins a day
(`tests/bench_scale.py`): those of a normal scan take about 18 s together, those of a portion of 50,000 about
18 s, those of the first scan after three days off about 46 s; no single check comes near its 60 s. Reading from
Microsoft cannot be tried at that size: its speed was measured (one request after the other 120 to
180 sign-ins a second, three slices at once 320 to 420, six are answered with "too many requests" - measured before
RADAR kept to a pace), and from that a normal scan of such a tenant - about 40,000 background sign-ins - reads for
about two minutes of its ten. With the pace of 1.0.16 the speed is worked out, not measured: at most 4 requests
within 10 seconds, 1,000 sign-ins each, is at most 400 sign-ins a second - 40,000 in 100 seconds.

The audit watch reads the same entries again, and its findings have fixed keys, so nothing is doubled. It keeps
little of its own: where it has read to, what it still owes, and - to tell a day's changes as one alert whichever
scan read them - who gave which role to whom, for which roles PIM settings were changed and the known attacker
addresses an account acted from (8 days back from the newest), what each of an admin's days (weeks) under the other
watched rules held and each application's week of permissions granted (8 days after the day or week ended), the
day's deletions, and the role-assignable groups
with the roles they hold (6 hours). What the user decides during a scan stands: a dismissal or snooze made while a scan is
storing its findings is not undone by that scan, even when its finding is worse; a later scan that finds the alert
worse still brings it back.

### Directory audit watch (`directory_audit`, every 15 min)
Watches the audit log for role assignments (a role alert says which role on what for whom - `Owner on <subscription>
(Azure subscription)` -, counts an assignment once although it is logged twice (*One decision, several entries*), tells of all the day's
assignments by that person and not only of the latest scan's,
and says when somebody gave a role to their own account, +5; a role on an Azure resource that can hand out access -
Owner, User Access Administrator, Role Based Access Control Administrator - adds 15, a top directory role 25), app credential changes, consent grants,
Conditional Access and domain federation changes, members added to groups excluded from any enforced Conditional
Access policy - or to a group nested inside one, read with the exclusions and cached 6 h (MFA exclusion 80, other
policies 60) -, BitLocker / LAPS secrets read (single reads logged, >= 5 per person and week Medium - counted over
all scans of the week, each entry once; a LAPS read Low), owners added to apps, a Global Administrator elevating to
Azure root (High), and optionally admin password/MFA resets. A Conditional Access policy **updated** is 55 as any
edit, unless the policy before and after it (both in the entry) show protection switched off: enforced -> disabled
or report-only +25, a new exclusion (users, groups, roles, applications, locations) +10, MFA / block / compliant or
hybrid-joined device / an authentication strength no longer required, or "all controls" turned into "any one" +20;
the factor says which. Device registrations (records that come up only when they follow on from an earlier step,
see *What follows on from what*: the device with its id - a link to it in Entra -, its kind and the address it was
registered from) and session revocations (responses, see *Responses lower the risk* below; the details of an alert
name them under *Since then*) are recorded.

*A dismissed audit alert and the next decision.* An audit alert sums up one actor's changes of a day (or week), all
of them, whichever scans read them - how many (each once; beyond 200 "more than 200 changes"), their activities and
roles, whom they were done to (the first 10, then "...") and the targets of the newest change, kept until 8 days
after the day or week ended: a
dismissed or snoozed one comes back - marked new, with *Came back for* naming the entries - when an entry arrives
that it did not hold when it was dismissed (the same admin gives a second role that day, adds another secret, edits
another policy). The same entries read again bring nothing back. *One decision, several entries.* Microsoft logs
one role assignment as a pair of entries under different names: PIM's "requested" and "completed", or the
directory's own entry and PIM's note "outside of PIM". The two entries of a pair about the same role, given the
same way (eligible or active, within an administrative unit or not) to the same receiver, within 15 minutes, are one
decision when none says another duration (permanent, time-bound) - the second brings nothing back, and stands in
the alert of the first one's day when midnight lies between them. Two entries of the same name are the role given
twice; an entry of the other pair is a decision of its own (a role given directly, then again through PIM). What the
scans before saw of this is kept as long as entries can still be read afterwards (8 days). (The directory's entry for an assignment made in PIM is written by
PIM itself, not by the admin: as Microsoft's own work it is not judged - unless RADAR cannot tell whose the
application behind it is.) A settings alert (`role_settings`) comes back for a further change of the rules, or at a higher
level - not for more first set-ups or notifications. Help-desk routine (keys read, passwords reset) and
mass deletions are left out of this: they come back only when they get worse. *More than one scan reads.* When the
page limit (`max_pages`) stops a scan with entries still to come, the part it did not read - Graph lists the newest
first - is read by the scans after it (`backlog_pages_per_run` pages each, up to 7 days back) instead of being lost
when the bookmark moves on.

*Who a finding is about.* A finding of the audit watch names everybody it concerns: the one who made the change
(an application is named as one, also when it is the actor), the accounts it was done to (*Done to*: who got the
role, was made an owner, had their MFA reset) and, for roles, owners and credentials, the application it was done
to. That is what the ties between alerts, the *repeated* line and "Don't remind again" go by. An application is told apart by its id where the alert names it (the application of a consent or of an app sign-in alert): another application with the same name is another application. One switched off by its name in an earlier version is held, the first time it would keep quiet an alert that names an application's id, to the one application of that name in the directory. If the directory holds several of that name, it no longer keeps quiet any alert that names an id: such an alert comes up once and can be switched off by its id. If the directory cannot be asked, it works by the name as before and is asked again with the next scan. Ties between alerts go by the application's id too. *From where.* When the one who made a
change acted from an address the sign-in checks know as an attacker's (on the day of the change, in any entry,
whichever scan read it; of each account's day the 10 addresses it acted from last are kept for that. An alert of a
day or week - role assignments, role settings and the other alerts of an actor's day or week - counts such an
address also when it is proven an attacker's only afterwards, from the next scan on; an alert of one change - a
member added to a group, a consent, a device registered - only while a scan still reads the change, up to an hour
and a half after the newest entry read), the finding names it
(*Known attacker address*) and gets +30 - and belongs to everything else about that address. A context signal (a
device registered - also by the address it was registered from -, a guest invited) only names it: it stays a signal,
and the address is what ties it to the rest.

**What switches other protections off** is watched too:

| Change | Why | Score |
|---|---|---|
| Named location added / changed / deleted (`named_locations`) | Conditional Access policies that leave out trusted locations stop applying to sign-ins from it - and RADAR itself counts a trusted location as the organisation's own network (`trust_named_locations`) | 45 (deleted 40), **marked trusted +20** |
| A role's settings changed in PIM (`role_settings`, one alert per person and day) | who may activate a role, for how long, with whose approval and who is told. Rated by what the log entry says was done: PIM setting up its settings for a role for the first time ("Creating new policy" - the entry does not say with which settings) 30; nothing but notifications - sections "Notification updates in ..." whose clauses ("Admin / Requestor / Approver settings - ...", and what follows within such a group) each name e-mails, recipients or notifications, nothing of a role's rules (approval, MFA, duration, justification, assignment ...) and hold nothing but plain English words and e-mail addresses, with no word after the last address (any other character, as two statements joined by a comma would bring, makes it a change of the rules); RADAR goes by this form of Microsoft's text and not by a list of wordings - 30; anything else - also a wording RADAR does not know - 55, quoted in the summary (the first 300 characters of up to three: the highest-rated first, among equals the newest); the title names the role whose change is rated High. Where the rules may have changed, +15 for a role that can hand out access on an Azure resource (Owner, User Access Administrator, Role Based Access Control Administrator) and +25 for a highly privileged directory role. The alert counts the day's roles across scans (up to 2,000 by name; beyond that it says "more than"); what brings a dismissed one back: *A dismissed audit alert and the next decision*. It is not a role assignment: nobody was given a role | 30-80 |
| Authentication methods policy, an authentication strength, security defaults (`auth_methods_policy`) | which sign-in methods the tenant allows and what counts as strong, for everybody | 50 / 45 / 60 |
| Member or owner added to a group that can hold admin roles (`privileged_group`) | the group's roles are the member's at once, and no role assignment is logged for the person - only "Add member to group". The role-assignable groups are read from Entra with the roles each holds (cached 6 h, and read again at once when the audit log shows a role given to or taken from a group, a new group, or a member added after the last reading; points come off only when nothing RADAR has read says the group held a role when the member was added - where its knowledge is older than the change the alert says when the roles were last read; the member is rated by the roles the group held when they were added, as far as the audit log shows it: a role the log shows given to the group after the addition (before the roles were read) does not count for it - it is an alert of its own -, one taken from it then still does; the alert then names the roles "when this change was made". A role given later whose entry Microsoft lists only after the addition was told still counts (an alert is not lowered); a member added to a group deleted before it was read again is told from the last reading; field *Roles of the group*): member 60, owner 55, eligible member 50, eligible owner 45; +25 when the group holds a highly privileged role for the whole tenant, +15 when it is only eligible for one, -25 when it holds no role (role-assignable only), -10 when it holds no active role and its eligible roles could not be read (they need Entra ID P2 and RoleEligibilitySchedule.Read.Directory); a role in an administrative unit counts like any other role; roles that could not be read change nothing; -30 known automation. Also through **PIM for Groups**: a membership or ownership given there - Entra logs it as "Add (eligible) member to role in PIM ...", category GroupManagement - is one alert per assignment and day with the admin who made it (requested and completed are one; PIM's own "Add member to group" adds nothing). An assignment of the day of the update to 1.0.16 or before is rated as the version before rated it: its alert is the one already told. Additions by other Microsoft services (an approval) count too. Just-in-time **activations** of an eligibility are left out here: they are judged by where the account was at that moment (`role_activation`, sign-in checks, which name the group). PIM for a group that holds no admin role stays a role assignment ("Member of *group*") | 60 (owner 55; made eligible 50, eligible owner 45), then by the roles the group holds (see left) |
| Rare changes of the tenant itself (`tenant_changes`, one reminder per person and week) | a domain added or verified (it can be federated) 25-35; a private network connector registered 35; on an **existing** application a new reply address (where its sign-in tokens go) 20, +20 unencrypted to another machine, +20 wildcard; public client flows switched on 30; the authorization policy changed (what every user may do without an admin: inviting guests, registering applications) 30 | 20-70 |
| Outside organisations given admin access (`partner_access`) | a partner given delegated administration 70; an outside organisation made a service provider that can be given admin roles 50, +25 when a highly privileged role is among them. Microsoft Support during a support case is recorded with the case, not here | 50-75 |
| Many objects deleted at once (`mass_deletion`, per actor and day) | accounts (from 5), groups (from 10) or applications (from 5) deleted by one actor in a day 50, three times that 70; +10 deleted for good, +10 several kinds; -30 known automation. An application and its enterprise application count once. The day's deletions add up over all scans of the day (each entry once). The counts are the setting `mass_deletion` (0 = not watched) | 20-90 |

Your automation (`automation_initiators`) gets -30 here as everywhere. How far along an attack they are (see *What
follows on from what*): the rare changes of the tenant itself are a way to stay (stage 4), the others more power
(stage 5).

**What follows on from what** (`radar/ties.py`, each time an alert is stored). RADAR raises no alert of its own for
a series of steps. An alert that follows on from an earlier one says so - under its title in the reminders and on
top of its details - and is rated higher for it. What decides is proof that both alerts carry, recorded when their
findings were made - never the same account and a close time alone.

*The proof.* Every finding records what it saw that can tie it to another one (its keys, `ProofKey` in
`plugin_api.py`) when it is made - by a scan, and by the run of the rules after an update - from the sign-ins and
audit entries at hand then: a background sign-in is gone after a few hours, its key stays.
- A finding of the sign-in checks: the address, session and device of every sign-in behind it (none of the
  enrolment service's sign-ins for a company device), the session its *Session ID* field names, the device it saw
  being registered, and the known attacker addresses it names or its evidence shows. For an account change behind
  it (an MFA change, a role activation, a reported prompt): the admin who made it to the account, the address the
  audit entry names and - when whoever made it had exactly one session among their sign-ins from that address in
  the hour before it (up to 5 minutes after) - that session.
- A finding of the audit watch, from each audit entry behind it (also one an earlier scan read without raising
  anything: the deletions a mass deletion counts): the account that did it to somebody or something
  else (another account, an application, a group, a policy - not its own account, its own device or the role it
  took), the address it was done from, the device it registered, the key id of a credential it added to an
  application (only an id the entry gives in full) and the known attacker address the finding names, at the latest
  time the finding's maker used it on its day - whichever scan read that entry. Responses
  (sessions revoked, a password reset ...) record nothing.
- An application's own sign-ins: the credential it signed in with and the address - the address is its own when
  the application signed in from that network (/24) before.

One key per kind, value and source, at its latest use; at most 40 of a kind per finding, the newest. The alert keeps
every key its findings brought: a later scan adds what it saw, nothing is replaced or taken away, and the keys go
only with the alert.

*The account's own.* Each key says whether it was the account's own at the time of the finding's first event; an
own key never ties two alerts. An address was the account's own when it was an office in the settings
(`trusted_ips`), a trusted named location that was one then already, an address at least 3 accounts had already
signed in from more than 3 days before, or the account's own place then: its /24 (IPv6: its /64) in use by the account
since more than 12 hours before (`scoring.familiar_after_hours`), or a device of its own (or a company device it
already had) signing in from that network within 2 hours of the use. A device was the account's own when it was
one then (in use long enough and vouched for, see *Familiar needs age* above); a session when it was used from an
address or a device of the account's own; an application's credential when the application had used it before,
and from that network. A device or credential a finding saw being added is not the account's own - except a
device that came through the organisation's own enrolment -, and a known attacker address is nobody's. What became
known only after the first event makes nothing the account's own - a named location added later, a device that has
been in use long enough only by now: an attacker who adds the one or registers the other must not make his own
steps look like the person's. For a client on IPv6 Entra writes one of Microsoft's own IPv4 addresses into the audit
log: when the one who made the change has no successful sign-in from that address in the hour before the entry (up
to 5 minutes after) and was on IPv6 then, the address is such a gateway - shared by everybody, nobody's place - and
counts as own: it ties nothing. The audit watch judges the addresses of its entries with the sign-in checks'
history; the offices of their settings are not read there (an office counts by the many accounts signing in from it).

*How far along.* Whether a later step "goes further" is told by the stage of its rule (`radar/chains.py`):
1 targeted (password guessing, sprays, attack tools, an MFA-excluded account tried) -> 2 password known (MFA stopped
it, MFA prompts denied, a prompt reported as not the user's) -> 3 suspicious access (risky sign-in, new country,
unfamiliar surroundings, impossible travel, session theft, AiTM, device code, legacy protocols, a wave of unusual
sign-ins ...) -> 4 persistence (MFA change, device registration, admin tools, consent, app credentials and owners,
guest invite, MFA exclusion, a new domain or reply address ...) -> 5 escalation (an admin role given or activated,
Conditional Access, federation, named locations, the sign-in methods policy, privileged groups, partners and
cross-tenant trust, BitLocker / LAPS reads, mass deletion). A guessing campaign in which the password worked is
stage 2; a known attacker address used again is 1, 2 with the right password, 3 with a successful sign-in - both only for the accounts whose password they got, stage 1 for those only tried; an
application signing in from a country it never used is 5, its secrets tried from outside its networks 1, a new or
failing credential no stage at all. "Goes further" is a strictly higher stage.

*The ties.* B follows on from A when B came after A - up to 2 hours before it when B goes further (the sign-in and
audit logs can swap neighbouring events) -, they are alerts of two different rules, both are steps (no response, no
notice of RADAR's own, no report, no attack-chain alert of an earlier version, nothing merged into another alert),
A was at least Low as its rule judged it - whatever became of it since - and the first of these holds. "On one
account": the two share an account or application they are about, not through the one who only did it to somebody
else. "Under suspicion": A is about that account and at least Medium. The windows run between the moments the
shared value was seen; in time, between the two alerts.

| Tie | Within | When | The step says |
|---|---|---|---|
| Session | 24 h | the same sign-in session, not the account's own on both sides. On one account when B goes further; across accounts when the account under suspicion is the one that did B | *same session*; *in admin@contoso.com's session* |
| Known attacker address | 7 days | the same known attacker address: across accounts always, on one account when B goes further | *the same known attacker address* |
| Address | 72 h | the same address, new to the account at A (what it became by B does not count, unless B came from a device that is the person's own). On one account when B goes further; across accounts when the account under suspicion is the one that did B | *same address, new to the account*; *from the address of admin@contoso.com's session* |
| Device | 72 h | A registered a device that was not the account's own, B is a sign-in of the same account with it | *the device registered then* |
| Credential | 7 days | A saw a credential added to an application, B is a sign-in with it. Not when B came from a network the application signed in from before: a new secret used where the application always runs is a rotation. | *the credential added then* |
| In time | 24 h | nothing shared: the same account, B goes further, and A is *password known* for that account (stage 2) with B at stage 3 or more - or both are at least Medium and B is at stage 4 or more. Never when it is not known where one of the two came from (its notes could not be worked out and it holds no address or device of its own) | *nothing shared; it followed within 6 h* |

*Two guards.* What its rule rated below 10 follows on from nothing (a consent that only lets an app sign somebody in), also when
a reassessment rates it so later. An alert a context signal follows on from is not its correlation partner as well:
one earlier alert raises it once. Where the lines would take a score past 100 or below 0 they give way - the tie
line first - so the points of a tie, a correlation and a response add up to the score. What its rule judged harmless (below Low: logged only, such as a role activated at the desk) follows
on only from a suspicion of at least Medium: a Low finding does not bring an administrator's logged routine up. And
two rules that judge the very same sign-in are one event seen twice, not one step after another: when both alerts
hold the same sign-in, B does not follow on from A - unless B is stage 4 or 5 (what was done in that sign-in, a
method added, a device registered, stays a step).

*Never a tie:* the same account and a close time alone (beyond the in-time tie above), the same country, keys that
were the account's own, two accounts at one new address (unless it is a known attacker address, or the account
under suspicion acted on the other). A step made wholly from the person's own place or device - every key of it
that says where it came from (address, known attacker address, device) is own - is the person's own doing: as the
later step it follows on neither in time nor through a device or a credential (the person set the device up and
used it), as the earlier one nothing follows on from it in time (an MFA prompt reported by mistake from the
person's own laptop is no *password known*). Nor does the person's own device at a place that became theirs: an
address that is the account's own by the later step, used from a device of the person's own, ties nothing (a
hotel, a new home line).

*New at the earlier step is what counts.* Whether an address is the account's own is settled at the earlier step:
one that was new then does not become the person's by being held for a day - that is exactly what somebody who got
in does before the next step. So the address tie goes by A's key, whatever B's says, and in time an address of B
that was new at A is not the person's place - unless B came from a device of the person's own: then the place
became theirs.

*The rating.* B's score is raised to the higher of its own score and A's own score, plus 10 (in time: plus 5), at
most 100 - one line in its risk assessment: *Follows on from <A's title> (<the sentence above>)*. An alert's own
score is what its rule gave it: without what responses took off or added, what correlations added and what a tie
added. Of several earlier steps the one that raises it most (then the oldest) gives the line. It is worked out from
the own score each time the alert is stored, reassessed or correlated, so it never stacks: a step after a raised
step is raised by that step's own score, not by what a tie made of it. What a correlation or a response adds or
takes off comes after the tie line and keeps its points; where they would take the score past 100 the tie line
gives way, so the points shown always add up to the score. The alert shows the severity of its raised score (a
response still lowers it); A keeps its own.

*Written once.* The store looks for ties each time an alert is stored: among the alerts of the 7 days before and
after it that share a key with it or are about one of its accounts - both ways, because the log of the earlier
step can arrive after the later one (the audit log is late, a backlog is read after days off). A tie is written
once, on the later alert, with its sentence, and never worked out again: it is a fact about two alerts, kept as
long as both are.

*When an alert comes back.* When a new tie makes an alert worse - also one that was dismissed, snoozed or only
logged - and it then reaches the level that pops up (`notify_min_severity`), it comes back as a reminder, marked new.
Worse means what it means for a scan's finding: it shows a higher level with the tie than without it, or it showed High
already and the tie adds at least 10 points. A tie that only moves it within its level is written and shown on its
card, and brings nothing back. An example: a
device registration, only a record on its own, comes up when it was made from the new address a device-code phish
came from shortly before. Not when *Don't remind again* covers its rule and account at that severity (the level its check rates the alert at, with what it follows on from - what a response on record took off or added does not count, on the card you switch it off from as little as later. An entry made before 1.0.16 was made at the level the card showed: it also keeps quiet an alert that shows no more than that), and not for an
alert about what happened before RADAR was updated to this version: that is tied and rated, but not brought back
(the first scans would otherwise return alerts dismissed long ago). The same ties worked out again bring nothing back.
An alert you put back (*Alert history > Reactivate*) is settled at once: what it follows on from, what follows on from
it, the responses on record and what it is correlated with are worked out when you put it back. Another alert that this
makes worse comes back, announced, as a scan would bring it back; the alert you put back is shown without attention.
Put back while *Don't remind again* covers it, it is shown from then on without the note that it is switched off,
and it is shown for merges too (what is merged into it stays, another alert may be merged into it); the entry still
covers every other alert of its kind and account. An entry made after you put it back covers it again (changing the
end of the entry it had does not).

A Low alert the user has opened closes by itself (*Closed*: by RADAR, seen and unchanged) after
`general.auto_close_low_days` days (7; 0: never) without a change the user would see - its level, score, reasons,
texts, fields, evidence or state; a scan that reads it again as it was is no change. The details window's *updated*
time is the time of that change.

*Attack chains and incidents of earlier versions.* RADAR no longer raises "Possible attack chain" or "Attack across
N accounts" alerts, the *Incidents* page is gone, and the setting `general.attack_chains` is no longer read. Chain
alerts that were still open or snoozed are dismissed when RADAR starts after the update, with *Closed*: "RADAR no
longer raises attack-chain alerts; what follows on from what is now shown on the alert itself". The others stay in
the alert history as they were; none of them is a step of anything.

*What the screens show.* One row of the reminders is one decision. A row is shown by its latest step and stands for
the open alerts (reminders or snoozed) it follows on from - directly or through other steps - and for the earlier
open alerts of the same rule about the same account, and again for theirs; its level and score are the highest
among them. *Dismiss*, *Snooze* and *Don't remind again* act on all of it (*Don't remind again* switches off only
the rule of the alert itself; the others are dismissed and their rules stay on); what was dismissed before stays as
it was. The tray menu and the title of the reminders count rows. Under a row's title are at most two lines:
- *follows on from "Sign-in through a phishing proxy…", 07.12. 09:14 UTC-5 (+1 more)*: the latest earlier step,
  its title cut at 40 characters, and how many earlier steps there are besides;
- *repeated: 3rd time since 02.12. · earlier ones dismissed, last 05.12. · same device and address as before*: the
  earlier alerts of the same rule about an account both name, or an application both name by its id, in the 30 days before; then how many
  are still open - or when the last was dismissed, or that they were only logged -; then what the alert names
  under *Device*, *IP address* (*IP addresses*), *Country* and *Application* (*App*) just as an earlier one did.

A page in *Search* shows the first line under each open alert as well. On top of an alert's details, for an alert
that is part of a story - from either end -, a card: *How it came about* when the alert is the last step, *What
followed* when later steps follow on from it. It lists the steps oldest first (at most 10), each with its time and
title (a link; the alert itself in bold, with *this alert* under it) and under it the sentence of its tie to the
step above (*same session*, *nothing shared; it followed within 6 h* ...; a tie to another step names that step)
and how it left the reminders: *still open*, *you dismissed it <time>*, *closed by RADAR <time>*, *merged into
"..."* or *logged only*. Then what was done about its accounts after the last step - *Since then: Sessions revoked:
..., <time>; ...* (sessions revoked, a password reset, the account disabled or enabled, a registered device removed;
four named, the rest counted) - or *No sessions revoked, no password reset since.* The *Repeated* line ends the card,
with links to the earlier alerts (*Earlier:* the newest five, the rest counted); for an alert that is no step of a
story but came before, it is the whole card. The risk assessment then names the
tie only as *Follows on from an earlier step*, with its points.

*What it does not see.*
- An attacker who uses a new address for every step, with a first step below Medium: nothing is shared, and in time
  ties only after *password known* or between two steps of at least Medium, the later a way to stay or more power.
- Steps through the person's own device (a session taken over on it, malware): its keys are the account's own and
  tie nothing - the scores stay as they are.
- Steps further apart than the windows: a day for a session and in time, 72 hours for an address or a device,
  7 days for a known attacker address or a credential.
- What an application does with a consent: what it reads with the permission is in no log RADAR reads, and its
  sign-ins carry nothing the consent recorded.
- Mailbox rules: RADAR reads no mailbox and no mailbox audit, so an inbox rule set up after a phish is no step.
- Alerts made before this version: proof is recorded only for findings made from this version on. An alert stored
  before has none - unless a scan or a reassessment of this version finds it again - and is tied only in time.

**Known attacker addresses** (`signin_threats/indicators.py`, setting `hostile_indicators`: `enabled`, `days` = 7).
Rules judge one account at a time; what one of them proves about an address is kept and used by all. After every
scan the findings of at least Medium from these rules mark the addresses of their sign-ins: a reported MFA prompt,
session theft, AiTM / session replay, a password attack that got past the password, a guessed password (+25 on any
later assessment), and a correct password stopped by MFA, repeated MFA prompts (whoever causes them knows the password), a new
address shared by several accounts, attack-tool
sign-ins, a password spray (+15). Only sign-ins foreign to their account mark an address (no office network; no
device, network or address the account used before), never an address three or more accounts regularly sign in
from (a hotel, a mobile carrier). The mark then counts in **every rule's assessment** of a sign-in from that
address - to any account, when the sign-in came after what proved it (a scan that proves an address judges its own later sign-ins again with it; a sign-in an earlier scan judged before the proof was listed keeps its rating) - as "Known attacker address: used in ...", except for
sign-ins from a device the account already used. It never counts against the sign-ins it was proved with: what
proved it is the alert that marked it, with its latest sign-in - also one a later scan reads for that alert (a
session replayed twice, or two rounds of MFA prompts in one day's alert, never count against themselves, however the
scans fell), and an alert that names the address says "proved" with that time. Proved again by another alert it
keeps its first proof - the alert whose sign-ins began first, also when that one is read later. A correct password stopped by MFA never counts against the person completing it: a successful sign-in of that account from that address up to 30 minutes after the attempt (from 5 minutes before), which the rule takes for the person - a scan that judged the attempt before the completion came rates the completion as one scan reading both does, without the address named and without a tie to the attempt's alert. Another account, a later sign-in or a failure from there still meets the mark, and so does the completion where an earlier attempt from there was never completed. An attempt is never rated by the mark its own day's alert proved. Alerts
whose evidence contains such an address get the field *Known attacker address*.

*Networks that only guess.* A guessing campaign changes its address with every attempt, so its addresses say
nothing about the next one - the networks it rents them in stay the same for weeks. A network (AS) from which the
passwords of at least `network_min_accounts` (3) accounts were guessed at within `days`, and from which nobody in
the tenant has ever signed in, is remembered as well. It adds +15 to the assessment of whatever gets past a password
from it (a successful sign-in, a right password that was stopped), on no device and no network the account knows -
never to the guessing itself, and no longer once anybody signs in from that network (a mobile carrier or a home
provider stops being one with the first person on it). The mark is withdrawn then, and what the scan judges is
judged without it; a sign-in an earlier scan judged while the mark stood keeps its +15.

**Microsoft 365 support cases.** Opening a case in the admin center adds the Microsoft Support tenant
(`b4c546a4-…`) as cross-tenant service provider (actor: the admin, recorded silently); while an engineer works on it,
Microsoft's Assist API (app `2b8844d8-…`, checked against its service principal id in your tenant) adds
support-tenant groups to the read-only *Microsoft 365 Support Engineer* role. With a case opened by your admins in
the 30 days before, that assignment is logged as Info; without one it is Low ("who requested support?"); assigned
by anything that is not the real Assist API it is High. A case whose entry Microsoft lists only after a scan told
the engineer's role leaves that alert as told (Low): an alert is not lowered. See [Microsoft's description of the
flow](https://learn.microsoft.com/microsoft-365/admin/support-diagnostic-information-collection).

**App consent is judged by what is granted - and by whom, where that says something.** With user consent disabled every
consent is an admin decision, mostly routine. Grouped per app and week. The alert says what the whole week says,
whichever scan read which grant: every permission granted to the app that week and who granted it (up to 20 names,
then "..."). Once the week is an alert it stays one: a later grant that is only context on its own, or the same
permission granted again, goes into it and does not make it a signal. A week begun before the update to 1.0.16 also
counts the permissions the version before kept as first granted that week (named in lower case, as it kept them).

| Grant | Treatment |
|---|---|
| App-only permission that controls the tenant (`AppRoleAssignment.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, `DelegatedPermissionGrant.ReadWrite.All`, `Group(Member).ReadWrite.All`, `full_access_as_app` …) | alert, 75 |
| App-only access to content (mail, files, sites, chats, calendars, hunting …) or any `*.ReadWrite*` | alert, 55 |
| App-only read of directory data; any delegated consent (acts within each user's own rights) | **signal** 5–35: alerts only with another ≥ Medium alert about the consenting admin or the app from up to 7 days before the consent to 1 day after it (+25) - the suspicion comes first. Consents that only let an app sign people in (below 10) are left out. App credential/consent alerts do not count as partner (app onboarding), nor does an attack-chain alert of an earlier version that the consent is itself a step of. When the partner no longer counts, the consent goes back to being context |
| The same permission granted to the same app again (just-in-time pattern, remembered in plugin state per application - its service principal, not its name: a new app named like one that holds a permission is judged as new. What versions before 1.0.14 kept by name is moved, at the first scans after the update, to the applications that carry the name then; each permission counts from its own grant: one granted minutes after another to the same app is no re-grant) | signal ("re-grant") |
| A non-admin consented while user consent is disabled / user consent switched on in the authorization policy (a setting that cannot be read is not taken as disabled: the consent is judged by what was granted, and a line says so) | alert, ≥ 70 |

Your automation (`automation_initiators`) gets -30 only if no person was involved. When an app grants a
permission to itself, the alert shows what the same program did with it and when it removed it again
("Used for": e.g. *Update a partner cross-tenant access setting shortly after …; removed again*).

**App-only changes name no person.** An app that signs in with its own secret/certificate appears in the audit
log only as the app. Alerts about such changes therefore show where the app signed in (IP, city, named location),
which credential it used (name, validity, long-lived secrets flagged), who signs in to the app themselves, and -
only on a quiet network, not an office - who else signed in from that IP at the time. RADAR looks this up for up to
five such alerts a scan, the highest rated first; an alert beyond them, or whose look-up failed, stays without it.

**Cross-tenant trust** (`cross_tenant_access`): trusting a partner tenant's MFA is Low (40), also its devices
Medium (50), any trust in the default setting for *all* organisations High (75); B2B scope, consent suppression
and inbound user sync are rated too. The alert names the partner and its users seen here in the last 14 days.

**Guest invitations and account disables are context signals, not alerts.** Users may invite guests themselves
(also a private mailbox, to test), so an invite on its own is recorded silently (still scored:
private mailboxes higher, the inviter's own private mailbox highest). It only becomes a reminder in combination
with something else (`radar/correlation.py`):

| Signal | Combined with | Result |
|---|---|---|
| Guest invite | any other alert of at least Medium about the inviter within ±7 days | invite +15, both alerts link to each other ("Correlated with" / "Related signals") |
| Guest invite of a private mailbox (score ≥ 50) | the inviter's account is disabled 0–30 days later | invite +25 ("leaver taking data?") |

Correlation runs in both directions (the invite can come before or after the other alert), so an activated invite
pops up like a new alert.

**Responses lower the risk of what they answer.** What was done about an account - sessions revoked (-15), password
reset (-15), account disabled (-20; cancelled when the account is enabled again), a registered device removed again
(-15, for the alert about exactly that device) - is linked to the alerts about that account it does something about
(revoking sessions answers a stolen session, not password guessing) and lowers their score: the alert lists it under
*Response*, the response names the alert under *Related alerts* (and stops naming it when it no longer counts for
it). A response counts from the moment the alert began - its earliest event, also one read later than the rest -
for up to 30 days. What was done **before** an alert's first event is no answer to it - it is what came before, often
its cause: a password reset (Entra logs "sessions revoked" with it) and the person signs in minutes later; an account
disabled, and then a sign-in of it. Successful sign-ins of the alert more than 10 minutes after a response (the audit
log and the sign-in log do not agree to the minute) mean it did not end it: the response counts for nothing, +15
("the activity continued after the response"), a dismissed alert comes back once and an open one already seen is marked new once - for each response, also when RADAR stopped before it had linked it (the next scan tells it). Refused attempts after it change
nothing. An alert about several accounts is answered only by what was done about all of them. A slow password spray - like a known attacker address used on several accounts -
names every account it tried, but what needs doing is about the accounts that got past the password and those whose
own sign-in is to check: a password reset or the account disabled counts for it when each of those accounts has it -
its points once, not per account - and only that account's own successful sign-ins after its response mean it did not
end it. While only some have it, it is listed with who is done and who is still open, and counts nothing yet. What
was done about an account that did not get in changes nothing, revoking the sessions alone does not answer it (the
guessed password still works), and a campaign nobody got into is answered by nothing. This is worked out afresh with
every scan and once at start, so an alert that carries a response that no longer counts loses it, with its points.
Only the relevant audit categories are fetched (provisioning/sync is most of the
volume), Microsoft system actors (`system_initiators`: MS-PIM, AAD App Management, Cloud Sync, … - an application counts as one only when it has such a name and belongs to Microsoft's own tenant, read from the directory; the name alone counts where the entry names no application, and a user account never counts as one: whoever creates an account chooses its name) and the PIM
activation lifecycle are ignored, role changes are rated by role (Global/Privileged Role/Security/CA Admin …
High), your own automations (`automation_initiators`) get −30 so routine changes are
logged without pop-up, and reminders are grouped per person and day (consent/credential changes per week).
