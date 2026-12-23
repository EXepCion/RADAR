"""One role assignment is one decision, however often Microsoft logs it: the directory's own entry and PIM's
"outside of PIM" entry arrive a minute apart, often in two scans - the second one brings a dismissed alert back
for nothing. And the alert's card stays readable: a field as long as a book is shown shortened (the whole of it is
what Copy gives), and what an alert came back for is the first thing among its details."""
import pytest

from radar import linkify
from radar.alerts import REOPENED_FIELD, AlertCenter
from radar.store import Store
from radar.ui import details

from test_audit_watch_gaps import ADMIN, Watch, entry
from test_ui import FakeApp, root  # noqa: F401  (the Tk fixture)

SP = "aaaaaaaa-0000-4000-8000-0000000000b1"
SP2 = "aaaaaaaa-0000-4000-8000-0000000000b2"


def directory_entry(i, role_name, sp=SP, minute=5, name="svc-reporting", activity="Add member to role"):
    """'Add member to role' as the directory logs it: the receiver (with the role among its properties), then the role."""
    props = [{"displayName": "Role.ObjectID", "newValue": '"r-1"'}, {"displayName": "Role.DisplayName", "newValue": f'"{role_name}"'},
             {"displayName": "Role.TemplateId", "newValue": '"aaaaaaaa-0000-4000-8000-00000000000d"'}]
    return entry(i, activity, minute=minute, targets=[
        {"type": "ServicePrincipal", "id": sp, "displayName": name, "modifiedProperties": props},
        {"type": "Role", "id": "role-object", "displayName": None, "modifiedProperties": []}])


def pim_entry(i, role_name, sp=SP, minute=6, name="svc-reporting", activity="Add member to role outside of PIM (permanent)"):
    """The same assignment as PIM logs it a minute later: the role, the directory twice, the receiver, a request."""
    e = entry(i, activity, minute=minute, targets=[
        {"type": "Role", "id": "role-def", "displayName": role_name, "modifiedProperties": []},
        {"type": "Directory", "id": "dir", "displayName": "Contoso"}, {"type": "Directory", "id": "dir", "displayName": "Contoso"},
        {"type": "ServicePrincipal", "id": sp, "displayName": name, "modifiedProperties": []},
        {"type": "Request", "id": f"req-{i}", "displayName": None}, {"type": "Other", "id": f"o-{i}", "displayName": None}])
    return {**e, "loggedByService": "PIM"}


def role_alert(found):
    return next(a for a in found if a.rule_id == "role_assignment")


def test_the_second_log_entry_of_one_assignment_brings_nothing_back(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = directory_entry(1, "Directory Readers")
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first)))
    ac.dismiss([alert.id])
    late = pim_entry(2, "Directory Readers")                                     # read by the next scan
    assert ac.ingest("directory_audit", watch.scan(first, late)) == []
    held = ac.get(alert.id)
    assert held.status == "dismissed" and REOPENED_FIELD not in held.fields
    assert len(held.evidence) == 2                                               # ... and it is on record all the same


def test_another_role_or_another_receiver_is_a_decision_of_its_own(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = directory_entry(1, "Directory Readers")
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first)))
    ac.dismiss([alert.id])
    other_role = pim_entry(2, "Global Administrator", minute=20)
    assert [a.id for a in ac.ingest("directory_audit", watch.scan(first, other_role))] == [alert.id]
    assert "Global Administrator" in ac.get(alert.id).fields[REOPENED_FIELD]
    ac.dismiss([alert.id])
    other_receiver = pim_entry(3, "Directory Readers", sp=SP2, minute=30, name="svc-other")
    assert [a.id for a in ac.ingest("directory_audit", watch.scan(first, other_role, other_receiver))] == [alert.id]


def test_the_same_role_given_to_the_same_account_again_later_that_day_is_a_decision_of_its_own(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first, second = directory_entry(1, "Global Administrator", minute=5), pim_entry(2, "Global Administrator", minute=6)
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first, second)))
    ac.dismiss([alert.id])
    again = directory_entry(3, "Global Administrator", minute=40)                 # taken away in between, or not
    assert [a.id for a in ac.ingest("directory_audit", watch.scan(first, second, again))] == [alert.id]
    ac.dismiss([alert.id])
    its_echo = pim_entry(4, "Global Administrator", minute=41)                    # ... and that one's second entry: nothing
    assert ac.ingest("directory_audit", watch.scan(first, second, again, its_echo)) == []


def test_eligible_and_then_active_are_two_decisions(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = pim_entry(1, "Global Administrator", activity="Add eligible member to role in PIM completed (permanent)")
    alert = role_alert(ac.ingest("directory_audit", watch.scan(first)))
    ac.dismiss([alert.id])
    active = pim_entry(2, "Global Administrator", minute=30)
    assert [a.id for a in ac.ingest("directory_audit", watch.scan(first, active))] == [alert.id]


def test_an_entry_that_does_not_name_role_and_receiver_is_judged_as_before(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    bare = entry(1, "Add member to role", minute=5, targets=[{"type": "Role", "id": "r", "displayName": "Directory Readers"}])
    alert = role_alert(ac.ingest("directory_audit", watch.scan(bare)))
    assert all("_decision" not in row for row in alert.evidence)
    ac.dismiss([alert.id])
    more = entry(2, "Add member to role", minute=9, targets=[{"type": "Role", "id": "r", "displayName": "Directory Readers"}])
    assert [a.id for a in ac.ingest("directory_audit", watch.scan(bare, more))] == [alert.id]


def test_what_tells_two_entries_to_be_one_decision_is_not_shown():
    row = {"Time": "t", "Activity": "Add member to role", "_decision": "x", "Audit ID": "a"}
    assert "_decision" not in details.visible_columns([row])


# --------------------------------------------------------------------------------------------- the alert's card
def test_a_very_long_field_is_shown_shortened_in_whole_names_and_the_copy_holds_all_of_it():
    roles = [f"Custom Role {i:04d} on Contoso Production (Azure subscription)" for i in range(1500)]
    fields = {"Initiated by": ADMIN, "Roles": ", ".join(roles), REOPENED_FIELD: "1 entry it did not hold when it was dismissed"}
    rows = dict(details.card_rows(fields))
    assert len(rows["Roles"]) <= details.FIELD_SHOWN <= 1500 and rows["Roles"].startswith(roles[0] + ", " + roles[1])
    shown = rows["Roles"].split(", ")
    assert shown[-1].startswith("... (+") and shown[-1].endswith(" more)") and all(x in roles for x in shown[:-1])
    assert len(shown) - 1 + int(shown[-1].split("+")[1].split()[0]) == 1500    # nothing is lost count of
    assert not [e for e in linkify.find_entities(shown[-1], "Roles")]            # (the rest is no name)
    assert rows["Initiated by"] == ADMIN                                         # a short one is as it is
    assert dict(details.shown_fields(fields))["Roles"] == ", ".join(roles)       # what Copy writes: all of it


def test_a_long_text_without_a_list_is_cut_at_a_word():
    text = "word " * 2000
    shown = details.card_value(text)
    assert len(shown) <= details.FIELD_SHOWN + 40 and "more characters)" in shown and not shown.startswith(" ")
    assert details.card_value("short") == "short" and details.card_value(7) == "7"
    one_long_name = "x" * 5000 + ", b"
    assert len(details.card_value(one_long_name)) <= details.FIELD_SHOWN + 40


def test_a_field_of_1200_characters_is_shown_whole_and_one_more_is_cut():
    assert details.card_value("x" * 1200) == "x" * 1200
    assert details.card_value("x" * 1201) == "x" * 1200 + " ... (+1 more characters)"
    assert details.card_value(" " * 1200) == " " * 1200                       # (blank, but not long)
    assert details.card_value(" " * 1201) == "(blank: 1,201 characters)"


def test_a_long_field_cut_at_a_word_never_shows_a_time_without_its_zone():
    # a line of entries joined by "; " (as "Came back for" and the role checks write them): wherever the cut falls, a
    # time is shown with its zone or not at all
    from radar import timefmt

    entry = "Update role setting in PIM for Global Administrator at 2026-11-03 10:02:00 UTC-5; "
    bad = []
    for lead in range(len(entry)):
        shown = details.card_value("x" * lead + " " + entry * 40)
        assert "more characters)" in shown and len(shown) <= details.FIELD_SHOWN + 40
        bad += [(lead, t) for t in timefmt.unzoned(shown)]
    assert not bad, bad[:3]


@pytest.mark.parametrize("value", ["\n" * 100000, " \n" * 50000, "Reader\n" + "\n" * 100000 + "Writer", " " * 5000,
                                   "\t" * 5000],
                         ids=["line-breaks", "spaces-and-line-breaks", "between-two-names", "spaces", "tabs"])
def test_a_long_run_of_blank_lines_is_one_and_a_value_of_nothing_else_is_said_by_its_length(value):
    shown = details.card_value(value)
    assert shown.count("\n") <= 2, shown.count("\n")
    if value.strip():
        assert shown == "Reader\n\nWriter"
    else:
        assert shown == f"(blank: {len(value):,} characters)"


def test_what_an_alert_came_back_for_is_said_once_where_what_happened_is_told(root):  # noqa: F811
    from radar.plugin_api import Finding, Severity
    from radar.ui.details import DetailsWindow

    fields = {"Initiated by": ADMIN, "Roles": "Reader", "_hidden": "x", REOPENED_FIELD: "1 entry ..."}
    assert [k for k, _v in details.card_rows(fields)] == ["Initiated by", "Roles"]   # not among the details
    app = FakeApp()
    app.alerts.ingest("directory_audit", [Finding(
        key="k", rule_id="role_assignment", severity=Severity.MEDIUM, score=55, title="Admin role assignments: x",
        summary="The admin made 3 role assignments.", fields={"Initiated by": ADMIN})])
    alert = app.alerts.active()[0]
    alert.fields[REOPENED_FIELD] = "1 entry it did not hold when it was dismissed: Add member to role Reader"
    win = DetailsWindow(root, app, alert, on_dismiss=lambda a: None)
    try:
        root.update()
        shown = win.info.get("1.0", "end") + (win.facts.get("1.0", "end") if win.facts is not None else "")
        story = win.info.get("1.0", "end")
        assert story.count(REOPENED_FIELD) == 1 and (win.facts is None or REOPENED_FIELD not in win.facts.get("1.0", "end"))
        assert story.index("What happened") < story.index(REOPENED_FIELD) < story.index("The admin made 3")
        assert "Initiated by" in shown
    finally:
        win.top.destroy()
        root.update()


# ------------------------------------------------------------------------------------- who got the role is named
def test_an_application_or_a_group_that_got_a_role_is_named(tmp_path):
    f = role_alert(Watch(tmp_path).scan(directory_entry(1, "Directory Readers"), pim_entry(2, "Directory Readers")))
    assert f.title == f"Admin role assigned by {ADMIN}: Directory Readers for svc-reporting (application)"   # one
    assert "for an account" not in f.title + f.summary
    group = entry(3, "Add member to role", minute=9, targets=[
        {"type": "Group", "id": "g1", "displayName": "Tier0 Admins", "modifiedProperties": [
            {"displayName": "Role.DisplayName", "newValue": '"Global Administrator"'}]},
        {"type": "Role", "id": "r", "displayName": None, "modifiedProperties": []}])
    g = role_alert(Watch(tmp_path / "b").scan(group))
    assert g.title.endswith("Global Administrator for Tier0 Admins (group)")


def test_titles_of_other_alerts_are_cut_between_titles_never_inside_one():
    titles = [f"Password spray on anna{i}@contoso.com, ben{i}@contoso.com, cleo{i}@contoso.com (3 accounts)" for i in range(60)]
    shown = details.card_value("\n".join(titles)).split("\n")
    assert all(line in titles for line in shown[:-1]) and shown[-1] == f"... (+{60 - len(shown) + 1} more)"
    assert len("\n".join(shown)) <= details.FIELD_SHOWN


def test_copy_writes_every_field_whole_however_long(tmp_path):
    from radar.alerts import Alert
    from radar.plugin_api import Finding, Severity
    roles = ", ".join(f"Custom Role {i:04d}" for i in range(1500))
    a = Alert.from_finding("directory_audit", Finding(key="k", rule_id="role_assignment", severity=Severity.MEDIUM, score=55,
                                                      title="t", summary="s", fields={"Roles": roles}))
    assert f"Roles: {roles}" in details.alert_as_text(a) and len(dict(details.card_rows(a.fields))["Roles"]) <= details.FIELD_SHOWN
