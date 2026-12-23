"""A change to a role's settings in PIM is not a role assignment. The alert says what was done - for how many roles
PIM set up its settings for the first time, for how many only the notifications changed, and what else was changed -
is rated by that, counts the whole day and does not come back for more of the same. (The entries are shaped as
Microsoft logs them: a Role, the directory or subscription twice, a Policy and an Other target, no account.)"""
import time

import pytest

from radar import chains
from radar.alerts import AlertCenter
from radar.plugin_api import Severity
from radar.plugins import directory_audit as da
from radar.store import Store

from test_audit_watch_gaps import ADMIN, Watch, entry, role, user

NEW = "Creating new policy"
SECTION = "Notification updates in {} - "
MAILS = "{} settings - Critical email settings enabled. "
NOTICE = "Setting changes in this session: " + SECTION.format("eligible members activate the role") + MAILS.format("Approver")
ALL_NOTICES = "Setting changes in this session: " + "".join(
    SECTION.format(s) + "".join(MAILS.format(r) for r in ("Admin", "Requestor", "Approver"))
    for s in ("eligible members activate the role", "members are assigned as active to the role",
              "members are assigned as eligible to the role"))
RULES = "Setting changes in this session: Activation maximum duration changed. Approval no longer required. "
SUB = "Contoso Production"


def setting(i, role_name, reason=NEW, scope=SUB, who=ADMIN, minute=None, day="2026-11-03"):
    """'Update role setting in PIM' as Microsoft logs it, for a role on a subscription (``scope``) or in the directory
    (``scope=None``)."""
    kind, name, category = ("Subscription", scope, "ResourceManagement") if scope else ("Directory", "Contoso", "RoleManagement")
    targets = [{"type": "Role", "id": f"role-{role_name}", "displayName": role_name, "modifiedProperties": [
                    {"displayName": "RoleDefinitionOriginId", "oldValue": '""', "newValue": f'"/roles/{role_name}"'},
                    {"displayName": "RoleDefinitionOriginType", "oldValue": '""', "newValue": '"BuiltInRole"'},
                    {"displayName": "TemplateId", "oldValue": '""', "newValue": '"aaaaaaaa-0000-4000-8000-00000000000f"'}]},
               {"type": kind, "id": f"id-{name}", "displayName": name, "modifiedProperties": []},
               {"type": kind, "id": f"id-{name}", "displayName": name, "modifiedProperties": []},
               {"type": "Policy", "id": f"policy-{i}", "displayName": None, "modifiedProperties": []},
               {"type": "Other", "id": f"other-{i}", "displayName": None, "modifiedProperties": []}]
    e = entry(i, "Update role setting in PIM", who, targets=targets, category=category, minute=minute, day=day)
    return {**e, "resultReason": reason, "loggedByService": "PIM", "operationType": "Update"}


def settings_of(findings):
    return [f for f in findings if f.rule_id == "role_settings"]


def one(findings):
    found = settings_of(findings)
    assert len(found) == 1, [f.key for f in findings]
    return found[0]


# ------------------------------------------------------------------------------------ what the entry says was done
def test_what_was_done_is_read_from_the_entry():
    assert da.pim_setting(setting(1, "Reader")) == da.SETTING_NEW
    assert da.pim_setting(setting(1, "Reader", NEW + ". ")) == da.SETTING_NEW
    assert da.pim_setting(setting(1, "Reader", NOTICE)) == da.SETTING_NOTICES
    assert da.pim_setting(setting(1, "Reader", ALL_NOTICES)) == da.SETTING_NOTICES
    assert da.pim_setting(entry(1, "Add member to role", targets=[role("Reader"), user("anna@contoso.com")])) is None


def test_what_radar_cannot_read_as_harmless_is_a_change_of_the_rules():
    for reason in (RULES, "", None, "Something Microsoft words differently one day",
                   NOTICE + "Approval no longer required. ",                      # notifications and something else
                   "Setting changes in this session: ",                            # says nothing
                   "Setting changes in this session: Approver settings - approvers removed. ",   # no notification section
                   "Creating new policy and removing the approval",
                   # a change of the rules joined to a notification clause, or worded as one
                   NOTICE.replace("enabled. ", "enabled, Approval requirement disabled. "),
                   NOTICE.replace("Critical email settings enabled", "Approval requirement settings disabled"),
                   NOTICE.replace("Critical email settings enabled", "Critical email settings enabled and approvers removed"),
                   NOTICE.replace("Critical email settings enabled", "Default recipients and MFA on activation disabled"),
                   # a clause that does not name notifications at all, or stands outside a notification section
                   NOTICE.replace("Critical email settings enabled", "Something else enabled"),
                   "Setting changes in this session: Admin settings - Critical email settings enabled. "):
        assert da.pim_setting(setting(1, "Reader", reason)) == da.SETTING_RULES, reason


def test_the_notification_wordings_microsoft_uses_are_read_as_such():
    # two wordings Microsoft uses, and others written the same way (Microsoft documents none of them):
    # read by their build, not by a list
    for what in ("Critical email settings enabled", "Critical email settings disabled", "Default recipients settings disabled",
                 "Default recipients settings enabled", "Additional recipients settings enabled",
                 "Additional recipients updated to ops@contoso.com; anna.o'neil@mail.contoso.co.uk",
                 "Additional recipients updated to ops@contoso.com, ben@contoso.com,anna@contoso.com",
                 "Additional recipients: ops@contoso.com", "Only critical e-mails are sent",
                 "Notifications to the default recipients switched off"):
        reason = NOTICE.replace("Critical email settings enabled", what)
        assert da.pim_setting(setting(1, "Reader", reason)) == da.SETTING_NOTICES, reason


def test_two_notification_changes_in_one_section_are_notifications_only():
    # a wording Microsoft uses (Microsoft documents none of it): the second change of the "Admin
    # settings" group does not repeat "Admin settings -". Both name recipients / e-mail and nothing of the rules:
    # notifications only (Low), not a change of the rules - rated as one, a Global Administrator's notification
    # settings come out High (80).
    seen = ("Setting changes in this session: Notification updates in eligible members activate the role - "
            "Admin settings - Critical email settings enabled. Default recipients settings disabled.")
    e = setting(1, "Global Administrator", seen, scope=None)
    assert da.pim_setting(e) == da.SETTING_NOTICES
    assert da.score_audit("role_settings", e, [])[0] == 30
    # ... and such a clause is judged as any other of its group
    for what in ("Approval no longer required", "Something else disabled"):
        assert da.pim_setting(setting(1, "Reader", seen.replace("Default recipients settings disabled", what))) \
            == da.SETTING_RULES, what
    assert da.pim_setting(setting(1, "Reader", "Setting changes in this session: Default recipients settings disabled. "
                                  + seen.split(": ", 1)[1])) == da.SETTING_RULES   # (before any group: none)


def test_a_clause_that_joins_two_statements_is_no_notification_change():
    # what RADAR does not know counts as a change of the rules: a clause that names e-mail and, in words outside the
    # English list, removes the approval does not pass as notifications (a clause body Microsoft words in the
    # tenant's language while the frame stays English). A list of addresses is one thing named.
    for what in ("Alertes e-mail inactives, approbation non requise",
                 "Avvisi e-mail disattivati; approvazione rimossa",
                 "Avisos de e-mail desativados - exigencia removida",
                 "E-mail-ilmoitukset pois (vaatimus poistettu)",
                 "E-mailmeldingen uit\nvereiste verwijderd",
                 "Additional recipients updated to ops@contoso.com, exigence retiree",
                 "Responsabile ops@contoso.com rimosso"):                       # (an address alone names no notification)
        text = NOTICE.replace("Critical email settings enabled", what)
        assert da.pim_setting(setting(1, "Global Administrator", text, scope=None)) == da.SETTING_RULES, what


LONG_TEXTS = {"one long word": "a" * 200_000, "full stops": "a." * 100_000, "at signs": "a@" * 100_000,
              "a word then an at": "a" * 200_000 + "@b", "long domains": ("x@" + "b" * 1000) * 200,
              "full stops before capitals": ".A" * 100_000, "domain sides before capitals": "@a.A" * 50_000,
              "local parts with capitals": "a.A@" * 50_000, "at and full stop": "@." * 100_000,
              "addresses before capitals": "ops@contoso.com.Approvers " * 8_000,
              "a list of addresses": "ops@contoso.com, " * 12_000}


@pytest.mark.parametrize("text", LONG_TEXTS.values(), ids=LONG_TEXTS.keys())
def test_reading_a_long_settings_text_takes_linear_time(text):
    # an e-mail address searched from inside a long word took quadratic time (100 kB: ~16 s); 200 kB made to be slow
    reason = "Setting changes in this session: Notification updates in x - Admin settings - " + text
    started = time.perf_counter()
    da.pim_setting(setting(1, "Reader", reason))
    assert time.perf_counter() - started < 1.0


def test_only_the_groups_microsoft_names_are_read_as_notification_settings():
    assert da.pim_setting(setting(1, "Reader", NOTICE.replace("Approver settings", "Requestor settings"))) == da.SETTING_NOTICES
    assert da.pim_setting(setting(1, "Reader", NOTICE.replace("Approver settings", "Owner settings"))) == da.SETTING_RULES
    later = NOTICE + "Owner settings - Critical email settings enabled. "                 # (as a group of its own, too)
    assert da.pim_setting(setting(1, "Reader", later)) == da.SETTING_RULES


def test_notifications_are_read_only_after_the_words_microsoft_begins_with():
    body = NOTICE.split(": ", 1)[1]
    assert da.pim_setting(setting(1, "Reader", "Setting changes in this session: " + body)) == da.SETTING_NOTICES
    for reason in ("Changes: " + body, body, "Setting changes in another session: " + body):
        assert da.pim_setting(setting(1, "Reader", reason)) == da.SETTING_RULES, reason


@pytest.mark.parametrize("word", ["requirement", "approval", "MFA", "multi-factor", "authentication", "duration",
                                  "justification", "ticket", "activation", "expiry", "permanent", "maximum",
                                  "eligibility", "assignment", "conditional", "context", "policy"])
def test_a_clause_that_names_any_of_a_roles_rules_is_no_notification_change(word):
    text = NOTICE.replace("Critical email settings enabled", f"Critical email {word} settings enabled")
    assert da.pim_setting(setting(1, "Reader", text)) == da.SETTING_RULES


def test_a_section_that_names_no_settings_group_radar_knows_is_a_change_of_the_rules():
    # after a group of a notification section: a further section is not taken for one of the group's clauses
    later = NOTICE + "Notification updates in default recipients enabled. "
    assert da.pim_setting(setting(1, "Reader", later)) == da.SETTING_RULES


def section(when):
    return (f"Setting changes in this session: Notification updates in {when} - Admin settings - Critical email settings "
            f"enabled.")


def test_a_change_of_the_rules_in_a_notification_sections_header_is_no_notification():
    # the header names what the notifications are sent for - read as a clause is, not passed unread
    text = section("approval no longer required and MFA on activation disabled")
    assert da.pim_setting(setting(1, "Global Administrator", text, scope=None)) == da.SETTING_RULES


@pytest.mark.parametrize("when", ["eligible members activate the role without approval", "members are assigned as "
                                  "permanent to the role", "eligible members activate the role for a maximum duration",
                                  "eligible members activate the role, approvers removed", "eligible members activate "
                                  "the role 2", "eligible members activate the röle", "eligible members activate the "
                                  "role\tnow", "ops@contoso.com", "", " "])
def test_a_header_with_anything_of_a_roles_rules_or_more_than_plain_words_is_a_change_of_the_rules(when):
    assert da.pim_setting(setting(1, "Reader", section(when))) == da.SETTING_RULES


@pytest.mark.parametrize("when", ["eligible members activate the role", "members are assigned as active to the role",
                                  "members are assigned as eligible to the role", "members are assigned as eligible to "
                                  "the group", "Eligible  Members Activate The Role"])
def test_a_header_is_read_by_its_build_not_by_a_list_of_wordings(when):
    # Microsoft's three, and others written the same way: what notifications are sent for may name members being made
    # eligible or active, and activating the role - nothing else of its rules
    assert da.pim_setting(setting(1, "Reader", section(when))) == da.SETTING_NOTICES


# ------------------------------------------------------------------ a clause is one statement in plain words
HEAD = ("Setting changes in this session: Notification updates in eligible members activate the role - "
        "Admin settings - ")


def kind(text):
    return da.pim_setting(setting(1, "Global Administrator", HEAD + text, scope=None))


def test_an_address_does_not_swallow_the_full_stop_before_a_change_of_the_rules():
    # a full stop before white space or the end ends a clause - and one on the domain side of an address before a
    # capital letter
    assert kind("Additional recipients updated to ops@contoso.com.Approvers removed.") == da.SETTING_RULES
    assert kind("Additional recipients updated to ops@contoso.com. Approvers removed.") == da.SETTING_RULES
    assert kind("Additional recipients updated to ops@contoso.com.") == da.SETTING_NOTICES


@pytest.mark.parametrize("address", ["Anna.Smith@contoso.com", "SOC.Team@contoso.com", "J.Doe@contoso.com"])
def test_a_full_stop_in_the_part_of_an_address_before_its_at_ends_no_clause(address):
    # First.Last@ with capitals is the common form of an address: cut at ".S" ("... updated to Anna" and
    # "Smith@contoso.com", which names no notification), a Global Administrator's notifications came out High (80)
    assert kind(f"Additional recipients updated to {address}.") == da.SETTING_NOTICES
    e = setting(1, "Global Administrator", HEAD + f"Additional recipients updated to ops@contoso.com, {address}.",
                scope=None)
    assert da.score_audit("role_settings", e, [])[0] == 30


@pytest.mark.parametrize("rest", ["approvers removed", "approval no longer needed", "mfa off"])
def test_no_word_follows_the_last_address_of_a_clause(rest):
    # before a lower-case letter the full stop after an address ends no clause, and the address takes the next word
    # into its domain ("contoso.com.approvers"): the words after it are a sentence of their own, not an address
    assert kind(f"Additional recipients updated to ops@contoso.com.{rest}.") == da.SETTING_RULES


def test_words_between_addresses_and_separators_after_them_are_part_of_a_notification():
    for what in ("Additional recipients updated from a@contoso.com to b@contoso.com.",
                 "Additional recipients updated to a@contoso.com; b@contoso.com;.",
                 "Additional recipients updated to a@contoso.com; b@contoso.com;"):
        assert kind(what) == da.SETTING_NOTICES, what


def test_a_full_stop_that_ends_no_clause_stays_in_it_and_is_no_plain_word():
    for what in ("Critical email settings enabled e.g. for admins",       # (an abbreviation)
                 "Additional recipients updated to ops@Contoso.Com"):     # (an address cut at its upper-case part)
        assert kind(what + ".") == da.SETTING_RULES, what


@pytest.mark.parametrize("joined", ["\t", " ", "\x85", "， ", "、", " ‒ ", " − ", " ‐ ",
                                    " -", "- ", "。", " & ", " / ", " + ", " "],
                         ids=["tab", "line-separator", "next-line", "fullwidth-comma", "ideographic-comma",
                              "figure-dash", "minus-sign", "unicode-hyphen", "dash-before-a-word", "dash-after-a-word",
                              "ideographic-full-stop", "ampersand", "slash", "plus", "no-break-space"])
def test_two_statements_joined_by_anything_but_a_space_are_no_notification_change(joined):
    # a clause body in the tenant's language, the approval removed in words the English list does not know: what joins
    # the two statements is what tells them from one. Letters, digits, ordinary spaces, and a hyphen or an apostrophe
    # inside a word are all a clause may hold
    assert kind(f"Alertes e-mail inactives{joined}exigence retiree.") == da.SETTING_RULES


def test_a_clause_with_letters_outside_ascii_is_not_read():
    # Microsoft writes this text in English: a letter outside ASCII is a text RADAR cannot read
    assert kind("Notifications par e-mail modifiées.") == da.SETTING_RULES
    assert kind("Notificatión settings enabled.") == da.SETTING_RULES


def test_two_statements_joined_by_a_word_of_another_language_read_as_one():
    # Where reading this text ends. RADAR relies on Microsoft's fixed English wording and on the words it names a
    # role's rules with (_RULE_WORDS): a clause in another language that joins two statements by a word of that
    # language ("e") is plain words - it cannot be told from one statement without knowing the language, and it is
    # rated by the words it holds: notifications only, here.
    assert kind("Avisos de e-mail desativados e exigencia removida.") == da.SETTING_NOTICES


@pytest.mark.parametrize("address", ["r&d@contoso.com", "it/ops@contoso.com", "o'neil+pim@contoso.com",
                                     "a!b#c$d%e*f=g?h^i`j{k|l}m~n@contoso.com"])
def test_an_address_with_any_character_mail_allows_before_the_at_is_one_thing_named(address):
    assert kind(f"Additional recipients updated to {address}.") == da.SETTING_NOTICES
    assert kind(f"Additional recipients updated to ops@contoso.com, {address}.") == da.SETTING_NOTICES


# ----------------------------------------------------------------------------------------------------- the rating
def score(e, automation=()):
    return da.score_audit("role_settings", e, list(automation))


def test_a_settings_entry_is_no_role_assignment():
    assert da.score_audit("role_assignment", setting(1, "Owner"), []) is None
    assert score(entry(1, "Add member to role", targets=[role("Reader"), user("anna@contoso.com")])) is None


def test_first_set_up_and_notifications_are_low_and_a_change_of_the_rules_is_medium():
    assert score(setting(1, "Reader"))[0] == 30 and score(setting(1, "Reader", NOTICE))[0] == 30
    assert score(setting(1, "Reader", RULES))[0] == 55
    assert da.severity_for(30) == Severity.LOW and da.severity_for(55) == Severity.MEDIUM
    said = score(setting(1, "Reader"))[1][0][1]
    assert "first time" in said and "does not say" in said                     # what RADAR cannot know is said
    said = score(setting(1, "Reader", RULES))[1][0][1]                         # why it is rated so (the summary quotes)
    assert "more than its notifications" in said and "Approval" not in said


def test_the_role_counts_where_the_rules_may_have_changed_and_not_for_notifications():
    # a role that can hand out access, on a subscription; a top role in the directory
    assert score(setting(1, "Owner", RULES))[0] == 70
    assert score(setting(1, "Global Administrator", RULES, scope=None))[0] == 80
    points, factors = score(setting(1, "Owner"))                               # first set up: the settings are not said
    assert points == 45 and not any("give itself" in t for _p, t in factors)   # (nothing was given to anybody)
    assert any(p == 15 and "Owner on Contoso Production" in t for p, t in factors)
    assert score(setting(1, "Owner", NOTICE))[0] == 30 and score(setting(1, "Global Administrator", NOTICE, scope=None))[0] == 30


def test_known_automation_of_the_tenant_is_rated_lower():
    assert score(setting(1, "Reader", RULES), [ADMIN])[0] == 25 and score(setting(1, "Reader"), [ADMIN])[0] == 0


# ------------------------------------------------------------------------------------------------------ the alert
def test_the_alert_says_settings_and_never_assignments(tmp_path):
    f = one(Watch(tmp_path).scan(setting(1, "Reader"), setting(2, "Contributor")))
    day = f"{da.parse_time('2026-11-03T10:01:00Z').astimezone():%Y-%m-%d}"     # (the day where this PC stands)
    assert f.key == f"diraudit|role_settings|{ADMIN}|{day}" and f.title == f"PIM role settings changed: {ADMIN} (2 roles)"
    assert "assignment" not in (f.title + f.summary).lower() and "for an account" not in f.summary
    assert "settings of 2 roles" in f.summary and "2 set up for the first time" in f.summary
    assert f.score == 30 and f.severity == Severity.LOW and "Done to" not in f.fields
    assert f.subjects == [ADMIN]
    assert not [x for x in Watch(tmp_path / "b").scan(setting(1, "Reader")) if x.rule_id == "role_assignment"]


def test_each_kind_is_counted_and_a_change_of_the_rules_is_quoted(tmp_path):
    f = one(Watch(tmp_path).scan(*[setting(i, f"Role {i}") for i in range(5)],
                                 setting(10, "Billing Reader", NOTICE), setting(11, "Billing Reader", NOTICE),
                                 setting(20, "Owner", RULES)))
    assert "settings of 7 roles" in f.summary                                   # a role logged twice is one role
    assert "5 set up for the first time" in f.summary and "1 with changes to notifications only" in f.summary
    assert "1 with changes to other settings" in f.summary and "Owner on Contoso Production (Azure subscription)" in f.summary
    assert "Approval no longer required" in f.summary
    assert f.score == 70 and f.severity == Severity.HIGH
    assert f.evidence[0]["Targets"].startswith("Owner")                         # what matters most comes first


def test_the_same_role_on_two_subscriptions_is_two(tmp_path):
    f = one(Watch(tmp_path).scan(setting(1, "Reader"), setting(2, "Reader", scope="Contoso Test")))
    assert "settings of 2 roles" in f.summary


def test_a_script_over_a_thousand_roles_is_one_low_alert_that_stays_readable(tmp_path):
    f = one(Watch(tmp_path).scan(*[setting(i, f"Custom Role {i:04d}", minute=i % 60) for i in range(1100)]))
    assert "settings of 1100 roles" in f.summary and "1100 set up for the first time" in f.summary
    assert f.score == 30 and len(f.fields["Roles"]) <= 600 and "more)" in f.fields["Roles"]
    assert len(f.summary) <= 900 and len(f.title) <= 200 and len(f.evidence) == 50


def test_the_count_is_the_days_and_an_entry_read_again_counts_once(tmp_path):
    watch = Watch(tmp_path)
    first = [setting(i, f"Role {i}", minute=5) for i in range(60)]
    assert "settings of 60 roles" in one(watch.scan(*first)).summary
    more = [setting(100 + i, f"Role {100 + i}", minute=20) for i in range(40)]
    again = one(watch.scan(*first[-10:], *more))                                 # the overlap reads ten of them again
    assert "settings of 100 roles" in again.summary and "100 set up for the first time" in again.summary
    later = one(watch.scan(setting(300, "Owner", RULES, minute=50)))             # the worst of the day stays what it is
    assert "settings of 101 roles" in later.summary and later.score == 70
    after = one(watch.scan(setting(301, "Role 301", minute=55)))
    assert after.score == 70 and "Approval no longer required" in after.summary and "settings of 102 roles" in after.summary


def test_another_day_and_another_person_are_counted_on_their_own(tmp_path):
    watch = Watch(tmp_path)
    watch.scan(*[setting(i, f"Role {i}") for i in range(3)])
    out = settings_of(watch.scan(setting(10, "Role 10", day="2026-11-04"), setting(11, "Role 11", who="other@contoso.com")))
    assert sorted("settings of 1 role " in f.summary for f in out) == [True, True]


def test_an_assignment_and_a_settings_change_on_one_day_are_two_alerts(tmp_path):
    out = Watch(tmp_path).scan(setting(1, "Reader"),
                               entry(2, "Add member to role", targets=[role("Global Administrator"), user("anna@contoso.com")]))
    assert sorted(f.rule_id for f in out if f.rule_id in ("role_assignment", "role_settings")) == ["role_assignment", "role_settings"]
    given = next(f for f in out if f.rule_id == "role_assignment")
    assert "Update role setting" not in given.fields["Activities"]


def test_a_long_list_of_roles_given_is_kept_whole_in_its_field(tmp_path):
    # (the details card shortens a long field; Copy and Search have all of it)
    given = [entry(i, "Add member to role", targets=[role(f"Custom Admin Role {i:03d}"), user("anna@contoso.com")])
             for i in range(200)]
    f = next(f for f in Watch(tmp_path).scan(*given) if f.rule_id == "role_assignment")
    assert all(f"Custom Admin Role {i:03d}" in f.fields["Roles"] for i in range(200)) and "more)" not in f.fields["Roles"]


# ------------------------------------------------------------------------------------------- in the alert store
def test_more_of_the_same_does_not_bring_a_dismissed_alert_back_and_a_change_of_the_rules_does(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    alert = one(ac.ingest("directory_audit", watch.scan(*[setting(i, f"Role {i}", minute=5) for i in range(30)])))
    ac.dismiss([alert.id])
    assert ac.ingest("directory_audit", watch.scan(*[setting(50 + i, f"Role {50 + i}", minute=10) for i in range(30)])) == []
    held = ac.get(alert.id)
    assert held.status == "dismissed" and "settings of 60 roles" in held.summary   # ... and it still counts the day
    popped = ac.ingest("directory_audit", watch.scan(setting(90, "Reader", RULES, minute=30)))
    back = ac.get(alert.id)
    assert [a.id for a in popped] == [alert.id] and back.status == "active" and back.severity == Severity.MEDIUM


def test_a_dismissed_settings_alert_comes_back_for_a_change_of_the_rules_read_out_of_order(tmp_path):
    # a script changed the rules of 50 roles (11:00-11:49); the alert is dismissed. The next scan reads them again
    # (overlap) and one entry Microsoft delivered late: Contributor's rules, 10:30, rated the same. It is among the
    # finding's evidence, behind fifty newer rows - the alert store sees that it did not hold it
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    batch = [{**setting(100 + i, f"Role {i:02d}", RULES), "activityDateTime": f"2026-11-03T11:{i:02d}:00Z"}
             for i in range(50)]
    alert = one(ac.ingest("directory_audit", watch.scan(*batch)))
    ac.dismiss([alert.id])
    late = {**setting(999, "Contributor", RULES + "Approvers removed."), "activityDateTime": "2026-11-03T10:30:00Z"}
    found = one(watch.scan(*batch, late))
    assert found.new_entries_reopen and found.evidence[0]["Audit ID"] == late["id"] and len(found.evidence) == 50
    ac.ingest("directory_audit", [found])
    back = ac.get(alert.id)
    assert back.status == "active" and back.fields["Came back for"].startswith("1 entry it did not hold"), back.fields
    ac.dismiss([alert.id])
    assert ac.ingest("directory_audit", watch.scan(*batch, late)) == []          # read again: nothing more
    assert ac.get(alert.id).status == "dismissed"


def test_the_next_change_of_the_rules_that_day_is_a_decision_of_its_own(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = setting(1, "Reader", RULES, minute=5)
    alert = one(ac.ingest("directory_audit", watch.scan(first)))
    ac.dismiss([alert.id])
    assert ac.ingest("directory_audit", watch.scan(first)) == []                  # read again: nothing
    assert ac.ingest("directory_audit", watch.scan(first, setting(2, "Role 2", minute=10))) == []   # a first set-up: nothing
    popped = ac.ingest("directory_audit", watch.scan(first, setting(3, "Contributor", RULES, minute=40)))
    assert [a.id for a in popped] == [alert.id] and "Contributor" in ac.get(alert.id).fields["Came back for"]


def test_a_settings_alert_back_for_a_top_roles_rules_names_that_role_in_title_and_summary(tmp_path):
    # after four changes of the rules of other roles, the one that brings the dismissed alert back - Global
    # Administrator's MFA and approval switched off, High - is what the tray shows: named in the title, quoted first
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = [setting(i, f"Role {i}", RULES + f"Change {i}.", minute=5) for i in range(4)]
    alert = one(ac.ingest("directory_audit", watch.scan(*first)))
    assert alert.title == f"PIM role settings changed: {ADMIN} (4 roles)"            # (none of them High)
    ac.dismiss([alert.id])
    ga = setting(50, "Global Administrator", "Setting changes in this session: MFA on activation requirement disabled. "
                 "Approval requirement disabled.", scope=None, minute=50)
    ac.ingest("directory_audit", watch.scan(ga))
    held = ac.get(alert.id)
    assert held.status == "active" and held.score == 80
    assert held.title == f"PIM role settings changed: {ADMIN} (Global Administrator and 4 more roles)"
    assert held.summary.split(" - ", 1)[1].startswith('Global Administrator: "Setting changes in this session: MFA on')


def test_the_changes_quoted_are_those_that_matter_most_and_of_equals_the_latest():
    earlier: dict = {}

    def run(*entries):
        return da.role_settings_finding(ADMIN, "2026-11-03", [(e, *score(e)) for e in entries], earlier)

    def quoted(f):
        return [q.split(":")[0] for q in f.summary.split(" - ", 1)[1].split("; ")]
    f = run(setting(1, "Reader", RULES, minute=5), setting(2, "Owner", RULES, minute=6),
            setting(3, "Contributor", RULES, minute=7), setting(4, "Billing Reader", RULES, minute=8))
    assert quoted(f) == ["Owner on Contoso Production (Azure subscription)",              # rated highest (70)
                         "Billing Reader on Contoso Production (Azure subscription)",     # of equals the latest
                         "Contributor on Contoso Production (Azure subscription)"]
    assert f.summary.endswith(" ...") and f.title == f"PIM role settings changed: {ADMIN} (Owner on Contoso " \
                                                     f"Production (Azure subscription) and 3 more roles)"
    later = run(setting(5, "Tag Contributor", RULES, minute=9))                          # read by the next scan
    assert quoted(later)[:2] == ["Owner on Contoso Production (Azure subscription)",
                                 "Tag Contributor on Contoso Production (Azure subscription)"]
    assert len(earlier[f"{ADMIN}|2026-11-03"]["quotes"]) == da.SETTING_QUOTES + 1


# -------------------------------------------------------------------------------------------------- where it belongs
def test_it_is_a_rule_of_its_own_that_is_on_and_a_step_towards_more_power():
    rule = next(r for r in da.DirectoryAuditPlugin.rules if r.id == "role_settings")
    assert rule.default_enabled and "PIM" in rule.name
    assert chains.stage_of("role_settings") == chains.stage_of("role_assignment") == 5
    assert da.DirectoryAuditPlugin.rules[0].id == "role_assignment"


def test_switched_off_it_reports_nothing_and_is_no_role_assignment_either(tmp_path):
    watch = Watch(tmp_path)
    watch.rules = watch.rules - {"role_settings"}
    out = watch.scan(setting(1, "Owner", RULES))
    assert not [f for f in out if f.rule_id in ("role_settings", "role_assignment")]


# ------------------------------------------------- what is quoted, what is kept of a day, which role comes first
def test_a_long_text_from_microsoft_is_quoted_in_part_and_says_so(tmp_path):
    long = "Setting changes in this session: " + "Activation maximum duration changed to eight hours. " * 60
    said = one(Watch(tmp_path / "one").scan(setting(1, "Reader", long))).summary
    assert len(said) < da.SETTING_QUOTE_SHOWN + 200 and "more characters)" in said and "Activation maximum" in said
    f = one(Watch(tmp_path).scan(*[setting(i, f"Role {i}", long + str(i), minute=5) for i in range(6)]))
    assert len(f.summary) < 1600 and max(len(t) for _p, t in f.factors) < da.SETTING_QUOTE_SHOWN + 120
    assert f.summary.count('"Setting changes') == da.SETTING_QUOTES and " ..." in f.summary   # three quoted, more said
    assert da._quoted("short text") == "short text" and da._quoted("x" * 500, 100).startswith("x" * 100 + " ...")


def test_what_is_kept_of_a_day_is_bounded(tmp_path):
    # (how many days are kept: test_role_memory)
    watch = Watch(tmp_path)
    for day in ("2026-11-01", "2026-11-02"):
        watch.scan(*[setting(i, f"Role {i}", RULES + str(i), day=day) for i in range(da.SETTING_ROLES_SHOWN + 8)])
    kept = watch.state.get("role_settings")
    assert len(kept) == 2
    for day in kept.values():
        assert len(day["quotes"]) <= da.SETTING_QUOTES + 1 and len(day["names"]) <= da.SETTING_ROLES_SHOWN


def test_a_role_whose_rules_changed_is_named_first_and_kept_among_the_names(tmp_path):
    watch = Watch(tmp_path)
    many = [setting(i, f"Role {i:02d}", minute=5) for i in range(da.SETTING_ROLES_SHOWN + 5)]
    f = one(watch.scan(*many, setting(50, "Owner", RULES, minute=6)))
    assert f.fields["Roles"].startswith("Owner on Contoso Production (Azure subscription), Role 00 on")
    # a role read as a first set-up before is moved to the front when its rules change ...
    again = one(watch.scan(setting(60, "Role 03", RULES, minute=7)))
    assert again.fields["Roles"].startswith("Role 03 on Contoso Production (Azure subscription), Owner on")
    # ... and one no longer among the names kept is named again, first
    last = f"Role {da.SETTING_ROLES_SHOWN + 4:02d}"
    later = one(watch.scan(setting(70, last, RULES, minute=8)))
    assert later.fields["Roles"].startswith(f"{last} on Contoso Production (Azure subscription), Role 03 on")


def test_the_summary_ends_with_one_full_stop(tmp_path):
    f = one(Watch(tmp_path).scan(setting(1, "Reader", RULES)))
    assert f.summary.endswith('Approval no longer required."'), f.summary       # (Microsoft's full stop, quoted)
    many = one(Watch(tmp_path / "b").scan(*[setting(i, f"Role {i}", RULES + f"Change {i}.", minute=5) for i in range(6)]))
    assert many.summary.endswith('." ...'), many.summary
    new = one(Watch(tmp_path / "c").scan(setting(1, "Reader")))
    assert new.summary.endswith("1 set up for the first time.")


def test_after_hundreds_of_changes_of_the_rules_one_read_again_is_still_known(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    changes = [setting(i, f"Role {i}", RULES, minute=5) for i in range(300)]
    alert = one(ac.ingest("directory_audit", watch.scan(*changes)))
    ac.dismiss([alert.id])
    # the overlap reads every one of them again, with one first set-up: nothing further
    assert ac.ingest("directory_audit", watch.scan(*changes, setting(900, "Role 900", minute=9))) == []
    assert ac.get(alert.id).status == "dismissed"
    assert len(watch.state.get("role_settings")[next(iter(watch.state.get("role_settings")))]["judged"]) == 300


def test_the_changes_remembered_are_the_latest_read(tmp_path):
    earlier: dict = {}
    def run(ids):
        items = [(e, *score(e)) for e in (setting(i, f"Role {i}", RULES, minute=5) for i in ids)]
        return da.role_settings_finding(ADMIN, "2026-11-03", items, earlier)
    run(range(da.SETTINGS_JUDGED + 100))
    assert len(earlier[f"{ADMIN}|2026-11-03"]["judged"]) == da.SETTINGS_JUDGED
    assert not run(range(da.SETTINGS_JUDGED - 50, da.SETTINGS_JUDGED + 100)).new_entries_reopen   # the latest: known
    assert run([da.SETTINGS_JUDGED + 500]).new_entries_reopen                                    # a further one


def test_a_change_read_again_is_never_new_again(tmp_path):
    # the changes kept are the latest by their time, and where they begin is kept: one read again - also one let go
    # of, before where they begin - is counted already, however often the overlap reads it
    earlier: dict = {}
    def run(ids, minute=5):
        items = [(e, *score(e)) for e in (setting(i, f"Role {i}", RULES, minute=minute) for i in ids)]
        return da.role_settings_finding(ADMIN, "2026-11-03", items, earlier)
    run(range(da.SETTINGS_JUDGED))
    run([0, *range(da.SETTINGS_JUDGED, da.SETTINGS_JUDGED + 10)])     # the first read again, then ten further ones
    assert len(earlier[f"{ADMIN}|2026-11-03"]["judged"]) == da.SETTINGS_JUDGED
    assert not any(run([i]).new_entries_reopen for i in range(da.SETTINGS_JUDGED + 10))      # each read again
    assert run([da.SETTINGS_JUDGED + 500], minute=6).new_entries_reopen                     # a further one


def test_a_role_counts_as_the_worst_that_was_done_to_it(tmp_path):
    f = one(Watch(tmp_path).scan(setting(1, "Reader", RULES, minute=5), setting(2, "Reader", minute=6),
                                 setting(3, "Reader", NOTICE, minute=7)))
    assert "settings of 1 role " in f.summary and "1 with changes to other settings" in f.summary
    assert "first time" not in f.summary and "notifications only" not in f.summary


def test_the_same_change_logged_twice_is_quoted_once(tmp_path):
    f = one(Watch(tmp_path).scan(setting(1, "Reader", RULES, minute=5), setting(2, "Reader", RULES, minute=6)))
    assert f.summary.count("Approval no longer required") == 1


def test_the_check_has_a_plain_name_and_says_under_it_what_it_is_about():
    rule = next(r for r in da.DirectoryAuditPlugin.rules if r.id == "role_settings")
    assert rule.name == "PIM role settings changed" and "approval" in rule.description and "e-mail" in rule.description


def test_one_role_of_a_kind_is_counted_in_the_singular(tmp_path):
    f = one(Watch(tmp_path).scan(setting(1, "Reader"), setting(2, "Billing Reader", NOTICE), setting(3, "Owner", RULES)))
    assert "1 notifications" not in f.summary and "1 other settings" not in f.summary
    assert "settings of 3 roles" in f.summary and "1 set up for the first time" in f.summary
    assert "1 with changes to notifications only" in f.summary and "1 with changes to other settings" in f.summary


def test_each_fact_of_the_settings_alert_is_said_once(tmp_path):
    f = one(Watch(tmp_path).scan(*[setting(i, f"Role {i}") for i in range(3)], setting(10, "Billing Reader", NOTICE),
                                 setting(20, "Owner", RULES)))
    told = [f.title, f.summary, *f.fields.values(), *(t for _p, t in f.factors)]
    assert sum("Approval no longer required" in t for t in told) == 1           # Microsoft's words: in the summary
    assert sum("Role 1" in t for t in told) == 1 and "Role 1" in f.fields["Roles"]   # the roles: in their field
    assert sum("3 set up for the first time" in t for t in told) == 1 and "Changed" not in f.fields   # the counts
    new = one(Watch(tmp_path / "b").scan(setting(1, "Reader")))
    told = [new.title, new.summary, *new.fields.values(), *(t for _p, t in new.factors)]
    assert sum("does not say" in t for t in told) == 1                          # what the log leaves out: why it is Low
    assert any("does not say" in t for _p, t in new.factors)
    # the tray shows title and summary alone: what was changed of which role is in them
    assert "Owner on Contoso Production" in f.summary and "Approval no longer required" in f.summary


def test_the_summary_quotes_as_much_as_the_constant_says(tmp_path):
    long = "Setting changes in this session: " + "Activation maximum duration changed to eight hours. " * 60
    f = one(Watch(tmp_path).scan(setting(1, "Reader", long)))
    said = f.summary.split('"')[1].split(" ... (+")[0]
    assert long.startswith(said) and da.SETTING_QUOTE_SHOWN - 60 < len(said) <= da.SETTING_QUOTE_SHOWN


def test_of_many_changes_of_the_rules_three_are_quoted_and_that_there_are_more_is_said(tmp_path):
    f = one(Watch(tmp_path).scan(*[setting(i, f"Role {i}", RULES + f"Change {i}.", minute=5) for i in range(6)]))
    assert f.summary.count("Approval no longer required") == da.SETTING_QUOTES and '." ...' in f.summary
    few = one(Watch(tmp_path / "b").scan(*[setting(i, f"Role {i}", RULES + f"Change {i}.", minute=5) for i in range(2)]))
    assert few.summary.count("Approval no longer required") == 2 and '." ...' not in few.summary


def test_the_roles_named_do_not_depend_on_which_scan_read_which_change(tmp_path):
    # Owner's rules 10:05, Contributor's 10:40: the latest change of the rules first, however the scans read them (a
    # portion a page limit left unread is read afterwards on its own)
    owner, contributor = setting(1, "Owner", RULES, minute=5), setting(2, "Contributor", RULES, minute=40)
    whole = one(Watch(tmp_path / "one").scan(owner, contributor))
    watch = Watch(tmp_path / "two")
    watch.scan(contributor)
    late = one(watch.scan(owner))
    assert late.fields["Roles"] == whole.fields["Roles"] == (
        "Contributor on Contoso Production (Azure subscription), Owner on Contoso Production (Azure subscription)")


def test_what_changed_is_cut_in_the_evidence_as_in_the_summary(tmp_path):
    long = "Setting changes in this session: " + "Activation maximum duration changed to eight hours. " * 60
    f = one(Watch(tmp_path).scan(setting(1, "Reader", long)))
    shown = f.evidence[0]["What changed"]
    assert shown == da._quoted(long) and len(shown) < da.SETTING_QUOTE_SHOWN + 40 and shown.endswith("more characters)")



# ---------------------------------------------------------------------------------- the version before, the numbers
def test_a_settings_change_is_rated_by_its_role_now_and_as_the_version_before_rated_it():
    # by its role: + 25 for a highly privileged role in the directory, + 15 for one that can hand out access on its
    # scope; logged before the update, as the version before rated it: 55, + 25 / + 15, 30 off for known automation
    def points(role_name, scope=None):
        return [p for p, _why in da._setting_factors(setting(1, role_name, RULES, scope=scope))]
    assert points("User Administrator") == [55]
    assert points("Global Administrator") == [55, 25]
    assert points("Owner", scope=SUB) == [55, 15]
    assert points("Reader", scope=SUB) == [55]
    assert da.setting_as_before(setting(1, "Global Administrator", RULES, scope=None), [])[0] == 80
    assert da.setting_as_before(setting(2, "Owner", RULES), [])[0] == 70
    assert da.setting_as_before(setting(3, "Reader", RULES), [])[0] == 55
    assert da.setting_as_before(setting(4, "Reader", RULES), [ADMIN])[0] == 25


def a_day(n, reason=NEW, earlier=None):
    earlier = {} if earlier is None else earlier
    items = [(e, *score(e)) for e in (setting(i, f"Role {i:04d}", reason, minute=5) for i in range(n))]
    return da.role_settings_finding(ADMIN, "2026-11-03", items, earlier), earlier[f"{ADMIN}|2026-11-03"]


@pytest.mark.parametrize("n, said", [(2000, "the PIM settings of 2000 roles on"),
                                     (2001, "the PIM settings of more than 2000 roles on")])
def test_the_roles_of_a_day_are_counted_up_to_two_thousand(n, said):
    f, _kept = a_day(n)
    assert said in f.summary, f.summary


@pytest.mark.parametrize("n, cut", [(2000, False), (2001, True)])
def test_two_thousand_changes_of_the_rules_are_remembered_for_a_day(n, cut):
    _f, kept = a_day(n, RULES)
    assert len(kept["judged"]) == min(n, 2000) and ("judged_cut" in kept) == cut


def test_twelve_role_names_are_kept_for_a_days_alert():
    _f, kept = a_day(13)
    assert len(kept["names"]) == 12
