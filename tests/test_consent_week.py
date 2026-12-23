"""A consent alert says what the application's whole week of grants says, however the scans fell: a later grant
that is only context on its own does not mute it, the same permission granted again is no signal, and every
permission of the week is named (consent_weeks). Each runs the same entries once read by scans that cut them and once
by one scan at the end (scan_cuts_audit). Example data only (contoso.com, documentation addresses, example GUIDs)."""
from datetime import timedelta

from scan_cuts_audit import World, at_times, local, make, one_scan, run, user
from test_audit_overlap import app_grant
from test_scan_cuts_audit import user_consent

DAY = (2026, 11, 3)          # a Tuesday (ISO week 45)
UNWATCHED = "Update user"    # a change no rule watches: it moves the bookmark on


def unwatched(i, at):
    return make(i, UNWATCHED, at=at, who="helpdesk@contoso.com", category="UserManagement",
                targets=[user(f"user{i}@contoso.com")])


def alert(result, key):
    return result.end["alerts"][key]


def test_a_later_grant_that_alone_is_only_a_signal_does_not_mute_the_open_consent_alert(tmp_path):
    # The user sees: "Permissions granted to Contoso CRM" (App-only access to all users' data: Mail.Read) comes up at
    # 10:05 - and at 11:45 it leaves the reminders by itself, muted as "Consent ... Context signal", because a scan read
    # the app's later grant (User.Read.All, app-only read: a signal on its own) without the earlier one. Read by one
    # scan, both grants are one alert that stays open.
    t = local(*DAY, 10, 0)
    world = World([app_grant(1, t, "Mail.Read"), app_grant(2, t + timedelta(minutes=50), "User.Read.All"),
                   unwatched(3, t + timedelta(minutes=95))])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=100), t + timedelta(minutes=105))
    key = "consent|Contoso CRM|2026-W45"
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    assert (alert(one, key)["status"], alert(one, key)["signal"]) == ("active", "")
    assert (alert(cut, key)["status"], alert(cut, key)["signal"]) == ("active", "")




def test_the_same_permission_granted_again_later_does_not_mute_the_open_consent_alert(tmp_path):
    # The user sees: "Permissions granted to Contoso CRM" (Mail.Read, app-only) at 10:05 - at 11:55 it is muted as a
    # "Consent ... Context signal": a scan read only the second grant of the same permission (an admin granted it again
    # after removing it) and took it for a re-grant that is a signal on its own. Read by one scan, the alert stays open.
    t = local(*DAY, 10, 0)
    world = World([app_grant(1, t, "Mail.Read"), unwatched(3, t + timedelta(minutes=95)),
                   app_grant(2, t + timedelta(minutes=110), "Mail.Read")])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=100), t + timedelta(minutes=115))
    key = "consent|Contoso CRM|2026-W45"
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    assert (alert(one, key)["status"], alert(one, key)["signal"]) == ("active", "")
    assert (alert(cut, key)["status"], alert(cut, key)["signal"]) == ("active", "")




def test_a_consent_alert_of_the_week_lists_every_permission_granted_that_week(tmp_path):
    # The user sees: "eve@contoso.com granted Mail Helper delegated permissions (Files.Read)" - Mail.Read, granted to the
    # same app by the same person at 10:00, is gone from the summary, the field "Delegated permissions" and the reason,
    # because the last scan only read the 11:50 consent. Read by one scan: "Files.Read, Mail.Read, offline_access".
    t = local(*DAY, 10, 0)
    world = World([user_consent(1, t, "eve@contoso.com"), unwatched(3, t + timedelta(minutes=95)),
                   user_consent(2, t + timedelta(minutes=110), "eve@contoso.com", scopes="Files.Read")])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=100), t + timedelta(minutes=115))
    key = "consent|Mail Helper|2026-W45"
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    assert alert(one, key)["fields"]["Delegated permissions"] == "Files.Read, Mail.Read, offline_access"
    assert alert(cut, key)["fields"]["Delegated permissions"] == "Files.Read, Mail.Read, offline_access"




def test_a_consent_alert_that_began_as_a_signal_is_no_signal_once_it_is_an_alert(tmp_path):
    # The user sees: the same open alert "Permissions granted to Contoso CRM" - but the store still files it as a
    # context signal (signal "app_consent"): from then on a merge may take it out of the reminders as a signal its
    # partners no longer hold up (alerts.py: held), a switch-off rule (quiet) does not apply to it, and its
    # recommendation reads "No action needed on its own". Read by one scan, it is an alert with no signal mark.
    t = local(*DAY, 10, 0)
    world = World([app_grant(1, t, "User.Read.All"), unwatched(3, t + timedelta(minutes=95)),
                   app_grant(2, t + timedelta(minutes=110), "Mail.Read")])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=100), t + timedelta(minutes=115))
    key = "consent|Contoso CRM|2026-W45"
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    assert (alert(one, key)["status"], alert(one, key)["signal"]) == ("active", "")
    assert (alert(cut, key)["status"], alert(cut, key)["signal"]) == ("active", "")
