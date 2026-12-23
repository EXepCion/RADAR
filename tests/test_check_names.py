"""A check's name is shown in the settings, the tray menu, an alert's source line and the list of reminders switched
off: it is the name and nothing else. When a check applies is its description (the line under its switch). And the
alert about a role given says in its title who gave which role to whom - the check's name is no title."""
import pytest

from radar.alerts import AlertCenter
from radar.plugins import directory_audit as da
from radar.plugins.directory_audit import DirectoryAuditPlugin
from radar.plugins.signin_threats.plugin import SignInThreatsPlugin
from radar.store import Store

from test_audit_watch_gaps import ADMIN, Watch, entry, role, user
from test_one_assignment_once import SP2, directory_entry, pim_entry, role_alert

DAY = f"{da.parse_time('2026-11-03T10:05:00Z').astimezone():%Y-%m-%d}"     # (the day where this PC stands)
NOTED = {"role_assignment": "Admin role assignments", "consent_grant": "App consent", "guest_invites": "Guest invitations",
         "device_registration": "Device registrations", "session_revocations": "Session revocations",
         "device_enrolment": "Corporate device enrolments"}


def rules():
    return {r.id: r for p in (DirectoryAuditPlugin, SignInThreatsPlugin) for r in p.rules}


def test_the_name_is_the_name_and_when_the_check_applies_is_its_description():
    for rid, name in NOTED.items():
        r = rules()[rid]
        assert r.name == name and len(r.description) > 20 and not r.description.endswith("."), rid
    said = rules()["role_assignment"].description.lower()
    assert "activat" in said and "eligible" in said                             # what the bracket used to mean
    assert "record" in rules()["device_enrolment"].description.lower()
    assert "other suspicious activity" in rules()["guest_invites"].description
    # what else a switch governs is said under it
    assert "disabled" in rules()["guest_invites"].description and "removed" in rules()["device_registration"].description
    assert "passwords reset" in rules()["session_revocations"].description
    consent = rules()["consent_grant"].description.lower()
    assert "what is granted" in consent and "whole tenant" not in consent and "one user" not in consent


def test_the_consent_check_says_what_makes_an_alert_and_who_consented_is_part_of_it():
    # the first grant of a dangerous permission is not all: a user's consent to mail or files, a non-admin's consent
    # where users may not consent and user consent switched on are alerts too
    said = rules()["consent_grant"].description
    assert "not by who" not in said and "clicked" not in said
    assert "non-admin" in said and "mail or files" in said and "user consent switched on" in said
    assert "context" in said and len(said) <= 255


def test_the_consent_check_lists_the_four_cases_that_are_alerts():
    # one list, each case on its own - not "a non-admin's consent while user consent is off and switched on"
    said = rules()["consent_grant"].description
    for case in ("for the first grant of a dangerous permission", "for a user's consent to mail or files",
                 "for a non-admin's consent while user consent is off", "and for user consent switched on"):
        assert case in said, case
    assert "off and user consent" not in said


def test_what_else_a_switch_governs_is_said_as_what_switching_it_off_stops():
    for rid, records in (("guest_invites", "accounts disabled or enabled again"),
                         ("device_registration", "devices removed"),
                         ("session_revocations", "passwords reset by someone else")):
        said = rules()[rid].description
        assert f"Switching it off also stops recording {records}" in said and "This switch" not in said, rid


def test_the_role_check_names_the_check_activations_are_judged_by_as_it_is_named():
    assert rules()["role_activation"].name in rules()["role_assignment"].description


def test_no_check_name_carries_a_bracket_of_when_or_how():
    assert rules()["role_settings"].name == "PIM role settings changed"


def test_no_check_name_says_when_it_applies():
    for rid, r in rules().items():
        for words in ("only with", "shown when", "context:", "record only", "no PIM", "others only"):
            assert words not in r.name, (rid, r.name)


def given(i, role_name, to, minute=5, activity="Add member to role"):
    return entry(i, activity, targets=[role(role_name), user(to)], minute=minute)


def alert(tmp_path, *entries):
    return next(f for f in Watch(tmp_path).scan(*entries) if f.rule_id == "role_assignment")


def test_one_assignment_is_told_in_the_title_with_who_got_it(tmp_path):
    f = alert(tmp_path, given(1, "Global Administrator", "anna@contoso.com"))
    assert f.title == f"Admin role assigned by {ADMIN}: Global Administrator for anna@contoso.com"
    assert "(" not in f.title


def test_one_assignment_is_named_once_and_the_summary_says_what_the_title_does_not(tmp_path):
    # the title names who gave which role to whom; the summary tells when, how and whether it was their own account.
    # (The fields Roles and Done to name the role and the account again: the card makes its links from them.)
    f = alert(tmp_path, given(1, "Global Administrator", "anna@contoso.com"))
    assert f.summary == f"Given on {DAY}."
    told = [f.title, f.summary]
    assert sum("Global Administrator" in t for t in told) == 1 and sum("anna@contoso.com" in t for t in told) == 1
    timed = alert(tmp_path / "b", given(1, "Owner", "anna@contoso.com", activity="Add member to role in PIM completed (timebound)"))
    assert timed.summary == f"Given on {DAY} (time-bound)."
    lasting = alert(tmp_path / "c", given(1, "Owner", "anna@contoso.com", activity="Add member to role outside of PIM (permanent)"))
    assert lasting.summary == f"Given on {DAY} (permanent)."
    scoped = alert(tmp_path / "d", given(1, "User Administrator", "anna@contoso.com", activity="Add scoped member to role"))
    assert scoped.summary == f"Given on {DAY} (scoped)."
    own = alert(tmp_path / "e", given(1, "Billing Reader", ADMIN))
    assert own.title.endswith(f"Billing Reader for {ADMIN}") and own.summary == f"Given to their own account on {DAY}."


def test_the_other_checks_count_their_changes_in_words(tmp_path):
    def policy(i):
        return entry(i, "Update conditional access policy", minute=i, category="Policy",
                     targets=[{"type": "Policy", "id": "p", "displayName": "Require MFA"}])
    one = next(f for f in Watch(tmp_path).scan(policy(1)) if f.rule_id == "conditional_access")
    assert one.summary.startswith(f"{ADMIN} made 1 change on {DAY}: Update conditional access policy.")
    two = next(f for f in Watch(tmp_path / "b").scan(policy(1), policy(2)) if f.rule_id == "conditional_access")
    assert two.summary.startswith(f"{ADMIN} made 2 changes on {DAY}: ")
    assert "(s)" not in one.summary + two.summary


def test_a_check_of_the_week_counts_its_changes_in_the_week(tmp_path):
    e = entry(1, "Add service principal credentials", category="ApplicationManagement",
              targets=[{"type": "ServicePrincipal", "id": "sp", "displayName": "svc-deploy"}])
    f = next(f for f in Watch(tmp_path).scan(e) if f.rule_id == "app_credentials")
    year, week, _ = da.parse_time(e["activityDateTime"]).astimezone().isocalendar()
    assert f.summary.startswith(f"{ADMIN} made 1 change in week {year}-W{week:02d}: Add service principal credentials.")


# what the entry says of how the role was given - directly or through PIM, for how long - and the summary's words for it
GIVEN_HOW = {
    "Add member to role in PIM completed (timebound)": ("Assigned an admin role through PIM (time-bound)", " (time-bound)"),
    "Add member to role in PIM requested (permanent)": ("Assigned an admin role through PIM (permanent)", " (permanent)"),
    "Add member to role outside of PIM (permanent)": ("Assigned an admin role directly (permanent)", " (permanent)"),
    "Add member to role": ("Assigned an admin role directly", ""),
    "Add scoped member to role": ("Assigned a scoped admin role directly", " (scoped)"),
    "Add eligible member to role in PIM completed (timebound)": ("Made eligible for an admin role through PIM "
                                                                 "(time-bound)", " (time-bound)"),
    "Add eligible member to role in PIM requested (permanent)": ("Made eligible for an admin role through PIM "
                                                                 "(permanent)", " (permanent)"),
    # the directory's own entry of an eligibility: there is none outside PIM - never "directly"
    "Add eligible member to role": ("Made eligible for an admin role through PIM", ""),
    "Add member to role by a way Microsoft adds one day": ("Assigned an admin role", ""),
}


@pytest.mark.parametrize("activity", GIVEN_HOW)
def test_the_risk_line_says_how_the_role_was_given_as_the_entry_and_the_summary_do(tmp_path, activity):
    # "add member to role" begins PIM's names too: an assignment through PIM, time-bound, was rated "directly
    # (permanent)" under a summary that said "(time-bound)"
    line, said = GIVEN_HOW[activity]
    f = alert(tmp_path, given(1, "Global Administrator", "anna@contoso.com", activity=activity))
    assert f.factors[0][1] == line and f.summary == f"Given on {DAY}{said}."
    assert "user" not in line                                                    # (it may be an application or a group)


def test_what_the_role_is_on_and_an_application_are_in_the_title(tmp_path):
    e = entry(1, "Add member to role in PIM completed (permanent)", category="ResourceManagement", targets=[
        {"type": "Role", "id": "r", "displayName": "Owner", "modifiedProperties": []},
        {"type": "Subscription", "id": "s", "displayName": "Contoso Production"},
        {"type": "ServicePrincipal", "id": "sp", "displayName": "svc-deploy", "modifiedProperties": []}])
    f = alert(tmp_path, e)
    assert f.title == f"Admin role assigned by {ADMIN}: Owner on Contoso Production (Azure subscription) for svc-deploy (application)"


def test_an_eligibility_is_not_called_an_assignment(tmp_path):
    f = alert(tmp_path, given(1, "Global Administrator", "anna@contoso.com", activity="Add eligible member to role"))
    assert f.title == f"Admin role eligibility given by {ADMIN}: Global Administrator for anna@contoso.com"


def test_an_eligibility_the_directory_logs_is_rated_as_before_and_never_said_to_be_given_directly():
    # (only the words changed: the points are the entry's as they were - 45, and 25 for a top role)
    for activity in ("Add eligible member to role", "Add eligible member to role outside of PIM"):
        points, factors = da.score_audit("role_assignment", given(1, "Global Administrator", "anna@contoso.com",
                                                                  activity=activity), [])
        assert points == 70 and factors[0][0] == 45 and "directly" not in factors[0][1], (activity, factors)


def test_an_entry_that_names_nobody_says_so(tmp_path):
    f = alert(tmp_path, entry(1, "Add member to role", targets=[{"type": "Role", "id": "r", "displayName": "Reports Reader"}]))
    assert f.title == f"Admin role assigned by {ADMIN}: Reports Reader for an account"


def test_several_are_counted_and_the_roles_that_matter_most_come_first(tmp_path):
    f = alert(tmp_path, given(1, "Attribute Log Reader", "anna@contoso.com"), given(2, "Billing Reader", "anna@contoso.com", 6),
              given(3, "Global Administrator", "ben@contoso.com", 7), given(4, "Global Administrator", "cleo@contoso.com", 8))
    assert f.title == f"4 admin role assignments by {ADMIN}: Global Administrator, Attribute Log Reader, Billing Reader"
    assert f"{ADMIN} made 4 role assignments on {DAY}: " in f.summary


def test_a_long_list_of_roles_in_the_title_is_cut_in_whole_names(tmp_path):
    f = alert(tmp_path, *[given(i, f"Custom Admin Role {i:03d}", "anna@contoso.com") for i in range(40)])
    assert f.title.startswith(f"40 admin role assignments by {ADMIN}: Custom Admin Role 000, ") and f.title.endswith("more)")
    assert len(f.title) <= 260


def test_one_assignment_logged_by_two_entries_one_of_which_names_nobody_is_one(tmp_path):
    named = given(1, "Global Administrator", "anna@contoso.com")
    bare = entry(2, "Add member to role outside of PIM (permanent)", minute=6,
                 targets=[{"type": "Role", "id": "r", "displayName": "Global Administrator"}])
    f = alert(tmp_path, named, bare)
    assert f.title.endswith("Global Administrator for anna@contoso.com") and f.summary == f"Given on {DAY}."


def test_the_other_checks_of_the_watch_keep_their_titles(tmp_path):
    e = entry(1, "Update conditional access policy", targets=[{"type": "Policy", "id": "p", "displayName": "Require MFA"}],
              category="Policy")
    f = next(f for f in Watch(tmp_path).scan(e) if f.rule_id == "conditional_access")
    assert f.title == f"Conditional Access policy changes: {ADMIN}" and da.DirectoryAuditPlugin.rules[0].id == "role_assignment"


def test_an_eligibility_and_an_assignment_of_the_same_role_to_the_same_account_are_two(tmp_path):
    f = alert(tmp_path, given(1, "Global Administrator", "anna@contoso.com", activity="Add eligible member to role"),
              given(2, "Global Administrator", "anna@contoso.com", 9))
    assert f.title.startswith(f"2 admin role assignments by {ADMIN}: Global Administrator")
    assert f"made 2 role assignments on {DAY}: " in f.summary
    assert "Global Administrator for anna@contoso.com" in f.summary and "Global Administrator (eligible) for anna@contoso.com" in f.summary


def test_several_eligibilities_are_not_called_assignments(tmp_path):
    f = alert(tmp_path, given(1, "Global Administrator", "anna@contoso.com", activity="Add eligible member to role"),
              given(2, "Billing Reader", "ben@contoso.com", 9, activity="Add eligible member to role"))
    assert f.title == f"2 admin role eligibilities given by {ADMIN}: Global Administrator, Billing Reader"


def test_title_and_summary_call_eligibilities_the_same(tmp_path):
    f = alert(tmp_path, given(1, "Global Administrator", "anna@contoso.com", activity="Add eligible member to role"))
    assert "eligibility given" in f.title and f.summary == f"Given on {DAY}."     # (what it is: said in the title)
    two = alert(tmp_path / "b", given(1, "Global Administrator", "anna@contoso.com", activity="Add eligible member to role"),
                given(2, "Billing Reader", "ben@contoso.com", 9, activity="Add eligible member to role"))
    assert "eligibilities given" in two.title and f"{ADMIN} gave 2 admin role eligibilities on {DAY}: " in two.summary
    for g in (f, two):
        assert "assignment" not in g.summary and "(eligible)" not in g.summary      # (what they are is said once)


def test_two_applications_of_one_name_are_two_receivers(tmp_path):
    def to_app(i, app_id):
        return entry(i, "Add member to role", minute=i, targets=[role("Global Administrator"), {
            "type": "ServicePrincipal", "id": app_id, "displayName": "svc-reporting", "modifiedProperties": []}])
    f = alert(tmp_path, to_app(1, "aaaaaaaa-0000-4000-8000-0000000000c1"), to_app(2, "aaaaaaaa-0000-4000-8000-0000000000c2"))
    assert f.title.startswith("2 admin role assignments") and "made 2 role assignments" in f.summary


# ------------------------------------------------------------------- what is counted and named is what the alert holds
GA = "Global Administrator"


def test_the_count_of_assignments_is_the_count_of_decisions_in_the_evidence(tmp_path):
    # pairs the decisions keep apart (test_decisions: wider, for longer, given twice) are two in the title and summary
    cases = {
        "scoped and tenant-wide": (directory_entry(1, GA, minute=5, activity="Add scoped member to role"),
                                   pim_entry(2, GA, minute=7)),
        "time-bound and permanent": (pim_entry(3, GA, minute=20, activity="Add member to role in PIM requested (timebound)"),
                                     pim_entry(4, GA, minute=22, activity="Add member to role in PIM completed (permanent)")),
        "given twice": (directory_entry(5, GA, minute=5), directory_entry(6, GA, minute=9)),
    }
    wrong = {}
    for i, (case, entries) in enumerate(cases.items()):
        f = role_alert(Watch(tmp_path / str(i)).scan(*entries))
        decisions = len({row["_decision"] for row in f.evidence if row.get("_decision")})
        if f"made {decisions} role assignments" not in f.summary or f.title.startswith("Admin role assigned by"):
            wrong[case] = (decisions, f.title, f.summary)
    assert not wrong, sorted(wrong)


def test_how_two_decisions_of_one_role_differ_is_said(tmp_path):
    scoped = role_alert(Watch(tmp_path / "a").scan(directory_entry(1, GA, minute=5, activity="Add scoped member to role"),
                                                   pim_entry(2, GA, minute=7)))
    assert f"{GA} (scoped) for svc-reporting (application); {GA} for svc-reporting (application)" in scoped.summary
    twice = role_alert(Watch(tmp_path / "b").scan(directory_entry(5, GA, minute=5), directory_entry(6, GA, minute=9)))
    assert f"{GA} for svc-reporting (application), twice." in twice.summary


def test_the_title_does_not_name_one_assignment_when_the_alert_holds_two(tmp_path):
    # the alert holds the day's evidence, the title and summary of the latest finding: they tell of the whole day
    # (the second scan no longer reads the first entry: it lies before the overlap)
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = directory_entry(1, "Directory Readers", minute=5)
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first)))
    ac.dismiss([alert.id])
    later = {**directory_entry(2, "Billing Reader", sp=SP2, name="svc-other"), "activityDateTime": "2026-11-03T10:59:00Z"}
    ac.ingest("directory_audit", watch.scan(later))
    held = ac.get(alert.id)
    assert len(held.evidence) == 2
    assert "Directory Readers" in held.title + held.summary, (held.title, held.summary)
    assert held.title.startswith("2 admin role assignments") and "made 2 role assignments" in held.summary
    assert held.fields["Roles"] == "Billing Reader, Directory Readers"


def test_a_lower_rated_assignment_later_that_day_is_told_with_the_first(tmp_path):
    # the alert keeps the title of the finding rated highest: the later one is rated as high as the day's worst
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    alert = role_alert(ac.ingest("directory_audit", watch.scan(directory_entry(1, GA, minute=5))))
    ac.dismiss([alert.id])
    later = {**directory_entry(2, "Billing Reader", sp=SP2, name="svc-other"), "activityDateTime": "2026-11-03T10:59:00Z"}
    found = role_alert(watch.scan(later))
    assert found.score == alert.score and any(GA in t for _p, t in found.factors)
    ac.ingest("directory_audit", [found])
    held = ac.get(alert.id)
    assert held.title == f"2 admin role assignments by {ADMIN}: {GA}, Billing Reader"
    assert "Billing Reader for svc-other (application)" in held.summary and f"{GA} for svc-reporting" in held.summary
