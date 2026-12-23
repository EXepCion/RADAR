"""The audit check under scan cuts: for one fixed set of audit entries, however time is cut into scans -
one scan at the end, scans every few minutes, seeded random scans, scans right after each entry is listed, entries
listed late, RADAR closed and started again between scans - the alert store ends in the same state, a scan that reads
only what was read before announces and changes nothing, and an alert is announced again only when it got worse.

Every rule of the plug-in (DirectoryAuditPlugin.rules) has its scenarios, with the near-misses around its thresholds
and windows. Where a dependency on the cut is known, the part of the end state
it touches is named in ``ignore`` - the rest must hold.

SCAN_CUTS_SEEDS (environment, default 1): how many seeded random cuts each scenario is swept with; from 4 on the
other cuts and latenesses are swept too (BIG). The big hunting run: SCAN_CUTS_SEEDS=40 (see the ledger). Example data only (contoso.com, documentation addresses, example GUIDs)."""
from __future__ import annotations

import os
from datetime import timedelta

import pytest

from radar.plugins.directory_audit import DirectoryAuditPlugin
from scan_cuts_audit import when_of
from scan_cuts_audit import (ADMIN, EXCLUDED, GRAPH_SP, ROLE_GROUP, ROLE_LISTS, World, announcement_problems,
                             at_times, compare, differences, every, first_scan, group, holding, local, make, one_scan,
                             role, run, seeded, signin_finding, user)

SEEDS = int(os.environ.get("SCAN_CUTS_SEEDS", "1"))
BIG = SEEDS > 3   # the big run: every cut and every lateness besides
#: the runs end this long after the last entry is listed: every scan of the overlap after it - those that read part of
#: what one scan reads whole - is among them
AFTER = timedelta(minutes=110)
DAY = (2026, 11, 3)          # a Tuesday, ISO week 45
OPS = "ops.admin@contoso.com"
HELPDESK = "helpdesk@contoso.com"
CLEANER = "cleanup@contoso.com"
EVIL = "203.0.113.66"        # an address the sign-in checks prove an attacker's
OFFICE = "198.51.100.10"
SP_CRM = "aaaaaaaa-0000-4000-8000-0000000000c1"
SP_TOOL = "aaaaaaaa-0000-4000-8000-0000000000c2"


def t(hour, minute=0, second=0, day=DAY):
    return local(*day, hour, minute, second)


def mins(n):
    return timedelta(minutes=n)


# --------------------------------------------------------------------------------------------- entries of each rule
def given(i, at, to, name="Global Administrator", activity="Add member to role", who=ADMIN, ip=None):
    return make(i, activity, at=at, who=who, ip=ip, targets=[role(name), user(to)])


def pair(i, at, to, name="Global Administrator", gap=40, who=ADMIN, ip=None):
    """One role given directly: the directory's entry and PIM's note "outside of PIM", ``gap`` seconds apart."""
    return [given(i, at, to, name, who=who, ip=ip),
            given(i + 1, at + timedelta(seconds=gap), to, name, "Add member to role outside of PIM (permanent)", who=who,
                  ip=ip)]


def pim_pair(i, at, to, name="Privileged Authentication Administrator", eligible=True, gap=20):
    kind = "eligible member" if eligible else "member"
    return [given(i, at, to, name, f"Add {kind} to role in PIM requested (permanent)"),
            given(i + 1, at + timedelta(seconds=gap), to, name, f"Add {kind} to role in PIM completed (permanent)")]


def setting(i, at, name="Global Administrator", reason="Setting changes in this session: Approval requirement disabled.",
            who=ADMIN, ip=None):
    return make(i, "Update role setting in PIM", at=at, who=who, ip=ip, targets=[role(name)], reason=reason)


NOTICE_ONLY = ("Notification updates in Eligible members activate the role - Admin settings - Critical email settings "
               "enabled.")


def group_pim(i, at, member, activity="Add member to role in PIM completed (timebound)", who=ADMIN, what="Member"):
    return make(i, activity, at=at, who=who, category="GroupManagement",
                targets=[{"type": "Role", "id": f"r-{what}", "displayName": what, "modifiedProperties": []},
                         user(member), group(ROLE_GROUP)])


def group_add(i, at, member, gid=ROLE_GROUP, who=OPS, ip=None, activity="Add member to group"):
    return make(i, activity, at=at, who=who, ip=ip, category="GroupManagement", targets=[user(member), group(gid)])


def role_to_group(i, at, give=True, name="Global Administrator"):
    return make(i, "Add member to role" if give else "Remove member from role", at=at,
                targets=[role(name), group(ROLE_GROUP)])


def app_grant(i, at, permission, sp=SP_CRM, name="Contoso CRM", who=ADMIN):
    props = [("AppRole.Value", permission), ("ServicePrincipal.ObjectID", sp), ("ServicePrincipal.DisplayName", name)]
    return make(i, "Add app role assignment to service principal", at=at, who=who, category="ApplicationManagement",
                targets=[{"id": GRAPH_SP, "type": "ServicePrincipal", "displayName": "Microsoft Graph",
                          "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}])


def user_consent(i, at, who, scopes="Mail.Read offline_access", sp=SP_TOOL, name="Mail Helper"):
    perms = (f"[] => [[Id: abc, ClientId: {sp}, PrincipalId: {who}, ResourceId: {GRAPH_SP}, ConsentType: Principal, "
             f"Scope: {scopes}, CreatedDateTime: , LastModifiedDateTime ]]; ")
    props = [("ConsentContext.IsAdminConsent", False), ("ConsentContext.IsAppOnly", False),
             ("ConsentContext.OnBehalfOfAll", False), ("ConsentAction.Permissions", perms)]
    return make(i, "Consent to application", at=at, who=who, category="ApplicationManagement",
                targets=[{"id": sp, "type": "ServicePrincipal", "displayName": name,
                          "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}])


def consent_on(i, at, who=ADMIN):
    return make(i, "Update authorization policy", at=at, who=who, category="Policy",
                targets=[{"type": "Policy", "id": "authorizationPolicy", "displayName": "Authorization Policy",
                          "modifiedProperties": [{"displayName": "PermissionGrantPoliciesAssigned", "oldValue": "[]",
                                                  "newValue": '["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]'}]}])


def credential(i, at, app="Contoso Payroll", who=ADMIN, ip=None):
    return make(i, "Update application - Certificates and secrets management ", at=at, who=who, ip=ip,
                category="ApplicationManagement",
                targets=[{"type": "Application", "id": f"app-{app}", "displayName": app, "modifiedProperties": []}])


def owner_added(i, at, app="Contoso Payroll", who=ADMIN, to="eve@contoso.com"):
    return make(i, "Add owner to application", at=at, who=who, category="ApplicationManagement",
                targets=[user(to), {"type": "Application", "id": f"app-{app}", "displayName": app,
                                    "modifiedProperties": []}])


def ca_change(i, at, name="Require MFA", activity="Update conditional access policy", who=ADMIN, ip=None):
    return make(i, activity, at=at, who=who, ip=ip, category="Policy",
                targets=[{"type": "Policy", "id": f"pol-{name}", "displayName": name, "modifiedProperties": []}])


def deleted(i, at, name, who=CLEANER, activity="Delete user"):
    return make(i, activity, at=at, who=who, category="UserManagement", targets=[user(f"{name}@contoso.com")])


def invite(i, at, email="partner@fabrikam.example", who=OPS):
    local_part, domain = email.split("@")
    return make(i, "Invite external user", at=at, who=who, category="UserManagement",
                targets=[{"type": "User", "id": f"guest-{i}", "userPrincipalName": f"{local_part}_{domain}#EXT#@contoso.com",
                          "displayName": email, "modifiedProperties": []}])


def account(i, at, upn, activity="Disable account", who=ADMIN):
    return make(i, activity, at=at, who=who, category="UserManagement", targets=[user(upn)])


def key_read(i, at, who=HELPDESK):
    return make(i, "Read BitLocker key", at=at, who=who, category="KeyManagement",
                targets=[{"type": "Device", "id": f"dev-{i}", "displayName": f"LAPTOP-{i}", "modifiedProperties": []}])


def named_location(i, at, trusted=False, activity="Update named location"):
    props = [{"displayName": "IsTrusted", "newValue": '"{\\"isTrusted\\":true}"' if trusted else '"{}"'}]
    return make(i, activity, at=at, category="Policy",
                targets=[{"type": "Policy", "id": "loc-1", "displayName": "HQ", "modifiedProperties": props}])


def auth_methods(i, at, activity="Authentication Methods Policy Update"):
    return make(i, activity, at=at, category="Policy",
                targets=[{"type": "Policy", "id": "amp", "displayName": "Authentication Methods Policy",
                          "modifiedProperties": []}])


def domain_added(i, at, activity="Add verified domain", who=ADMIN):
    return make(i, activity, at=at, who=who, category="DirectoryManagement",
                targets=[{"type": "Other", "id": "d1", "displayName": "contoso-sales.example", "modifiedProperties": []}])


def partner_added(i, at, who=ADMIN):
    return make(i, "Add partner to company", at=at, who=who, category="DirectoryManagement",
                targets=[{"type": "Other", "id": "aaaaaaaa-0000-4000-8000-0000000000d1", "displayName": "Fabrikam",
                          "modifiedProperties": []}])


def elevated(i, at, who=ADMIN):
    return make(i, "User has elevated their access to User Access Administrator for their Azure Resources", at=at,
                who=who, category="AzureRBACRoleManagementElevateAccess", targets=[user(who)])


def federation(i, at, who=ADMIN):
    return make(i, "Set domain authentication", at=at, who=who, category="DirectoryManagement",
                targets=[{"type": "Other", "id": "d2", "displayName": "contoso.com", "modifiedProperties": []}])


def admin_reset(i, at, to, who=HELPDESK):
    return make(i, "Reset password (by admin)", at=at, who=who, category="UserManagement", targets=[user(to)])


def revoked(i, at, upn, who=ADMIN):
    return make(i, "Update StsRefreshTokenValidFrom Timestamp", at=at, who=who, category="UserManagement",
                targets=[user(upn)])


def unwatched(i, at, who=HELPDESK, ip=None):
    return make(i, "Update user", at=at, who=who, ip=ip, category="UserManagement", targets=[user(f"u{i}@contoso.com")])


# ------------------------------------------------------------------------------------------------------- the cuts
def cuts(world: World, end=None, seeds=None) -> dict[str, list]:
    """The ways of cutting a world into scans every scenario is tried with: every 15 minutes at three phases (every
    hour for worlds days long, and every 20 minutes besides), a scan right after each entry is listed, and seeded
    random cuts; in the big run (BIG) also every 5 minutes and a minute after each listing."""
    long = (end or world.end()) - world.start() > timedelta(hours=8)   # (days long: every hour instead)
    step = 60 if long else 15
    out = {f"{step}min+{o}": every(world, step, offset=o, end=end) for o in (3, 8, 13)}
    if BIG or long:
        out["5min" if not long else "20min"] = every(world, 20 if long else 5, end=end)
    listings = sorted({world.listed_at(e) for e in world.entries})
    out["each listing"] = at_times(world, *listings, end=end)
    if BIG:
        out["each listing +1"] = at_times(world, *(x + mins(1) for x in listings), end=end)
    for seed in range(SEEDS if seeds is None else seeds):
        out[f"seed{seed}"] = seeded(world, seed, end=end)
    return out


def check(world: World, tmp_path, end=None, ignore=(), seeds=None, reread=True, **kw):
    """The world under every cut of ``cuts``: the end state equals the one-scan run's (but for ``ignore``), the
    announcements keep to the store's rule (an alert is announced again only when worse), and a scan before which nothing new was listed changes nothing."""
    end = end or world.end() + AFTER
    one = run(world, one_scan(world, end), tmp_path / "one",
              **{k: v for k, v in kw.items() if k in ("settings", "rules", "strict_feed", "signin_first")})
    bad = {}
    for name, scans in cuts(world, end, seeds).items():
        cut = run(world, scans, tmp_path / name.replace(" ", "_").replace("+", "p"), check_reread=reread, **kw)
        # (a known cause in ``ignore`` shows in a scan that reads nothing new as well: the same columns are left out)
        reread = [(at, told, kept) for at, told, diffs in cut.reread_changes
                  for kept in [[d for d in diffs if not ignore or (d[1] if len(d) == 4 else d[0]) not in ignore]]
                  if told or kept]
        found = differences(one.end, cut.end, ignore) + announcement_problems(one, cut) + reread
        if found:
            bad[name] = found
    assert bad == {}
    return one


# ------------------------------------------------------------------------------------------- role assignments
@pytest.mark.parametrize("busy", [False, True], ids=["quiet", "busy"])
@pytest.mark.parametrize("scenario", ["one pair", "pair 13 min apart", "two days of decisions", "three by one admin",
                                      "PIM requested and completed", "eligible and a setting", "same role twice"])
def test_role_assignments_end_as_one_scan_reads_them(tmp_path, busy, scenario):
    entries = {
        "one pair": pair(1, t(10, 5), "eve@contoso.com"),
        "pair 13 min apart": pair(1, t(10, 5), "eve@contoso.com", gap=13 * 60),
        "two days of decisions": pair(1, t(10, 5), "eve@contoso.com") + pair(3, t(11, 50), "bob@contoso.com",
                                                                             "Exchange Administrator"),
        "three by one admin": [given(1, t(9, 5), "alice@contoso.com"),
                               given(2, t(9, 40), "bob@contoso.com", "Exchange Administrator"),
                               given(3, t(11, 30), "carol@contoso.com", "Application Administrator")],
        "PIM requested and completed": pim_pair(1, t(10, 30), "carol@contoso.com"),
        "eligible and a setting": pim_pair(1, t(10, 30), "carol@contoso.com") + [setting(3, t(12, 10))],
        "same role twice": [given(1, t(10, 5), "eve@contoso.com"), given(2, t(10, 50), "eve@contoso.com")],
    }[scenario]
    check(World(entries, busy=busy), tmp_path)


@pytest.mark.parametrize("late", [10, 45, 85])
def test_the_second_entry_of_a_role_pair_listed_late_ends_as_on_time(tmp_path, late):
    # PIM's note "outside of PIM" listed 10 / 45 / 85 minutes after the directory's entry, newer entries read meanwhile
    first, second = pair(1, t(10, 5), "eve@contoso.com")
    world = World([first, second, given(3, t(10, 40), "bob@contoso.com", "Exchange Administrator")], busy=True,
                  listed={second["id"]: t(10, 5) + mins(late)})
    check(world, tmp_path)


@pytest.mark.parametrize("second_at", [(23, 59, 50), (0, 0, 30)])
def test_a_role_pair_either_side_of_local_midnight_is_one_alert_of_the_first_entrys_day(tmp_path, second_at):
    first = given(1, t(23, 59, 20), "eve@contoso.com")
    day = DAY if second_at[0] == 23 else (2026, 11, 4)
    second = given(2, local(*day, *second_at), "eve@contoso.com", activity="Add member to role outside of PIM (permanent)")
    one = check(World([first, second], busy=True), tmp_path)
    assert [k for k in one.end["alerts"] if "role_assignment" in k] == [f"diraudit|role_assignment|{ADMIN}|2026-11-03"]


# --------------------------------------------------------------------------------------------- PIM role settings
@pytest.mark.parametrize("scenario", ["rules then notices", "notices then rules", "same role twice", "across midnight"])
def test_role_settings_days_end_as_one_scan_reads_them(tmp_path, scenario):
    entries = {
        "rules then notices": [setting(1, t(10, 0)), setting(2, t(11, 45), "Exchange Administrator", NOTICE_ONLY)],
        "notices then rules": [setting(1, t(10, 0), "Exchange Administrator", NOTICE_ONLY), setting(2, t(11, 45))],
        "same role twice": [setting(1, t(10, 0)), setting(2, t(11, 45))],
        "across midnight": [setting(1, t(23, 50)), setting(2, local(2026, 11, 4, 0, 20), "Exchange Administrator")],
    }[scenario]
    check(World(entries, busy=True), tmp_path)


# ---------------------------------------------------------------------------------------------- PIM for Groups
@pytest.mark.parametrize("scenario", ["requested and completed", "requested listed 85 min late", "two members",
                                      "owner then member", "eligible"])
def test_pim_for_groups_ends_as_one_scan_reads_it(tmp_path, scenario):
    req = "Add member to role in PIM requested (timebound)"
    entries, listed = {
        "requested and completed": ([group_pim(1, t(10, 0), "mallory@contoso.com", req),
                                     group_pim(2, t(10, 0, 30), "mallory@contoso.com")], {}),
        "requested listed 85 min late": ([group_pim(1, t(10, 0), "mallory@contoso.com", req),
                                          group_pim(2, t(10, 0, 30), "mallory@contoso.com")], {"e1": t(11, 25)}),
        "two members": ([group_pim(1, t(10, 0), "mallory@contoso.com"), group_pim(2, t(11, 50), "bob@contoso.com")], {}),
        "owner then member": ([group_pim(1, t(10, 0), "mallory@contoso.com", what="Owner"),
                               group_pim(2, t(11, 50), "mallory@contoso.com")], {}),
        "eligible": ([group_pim(1, t(10, 0), "mallory@contoso.com",
                                "Add eligible member to role in PIM completed (timebound)")], {}),
    }[scenario]
    one = check(World(entries, listed=listed, busy=True), tmp_path)
    assert any(k.startswith("privgroup|pim|") for k in one.end["alerts"]), sorted(one.end["alerts"])


# ------------------------------------------------------------------------------------------ privileged groups
@pytest.mark.parametrize("late", [0, 10, 45, 85] if BIG else [0, 85])
@pytest.mark.parametrize("scenario", ["member", "owner", "two members a day", "added and removed", "role group none"])
def test_privileged_group_additions_end_as_one_scan_reads_them(tmp_path, scenario, late):
    roles = [(t(6, 0), {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []})]
    entries = {
        "member": [group_add(1, t(10, 0), "eve@contoso.com")],
        "owner": [group_add(1, t(10, 0), "eve@contoso.com", activity="Add owner to group")],
        "two members a day": [group_add(1, t(10, 0), "eve@contoso.com"), group_add(2, t(11, 50), "bob@contoso.com")],
        "added and removed": [group_add(1, t(10, 0), "eve@contoso.com"),
                              group_add(2, t(10, 30), "eve@contoso.com", activity="Remove member from group")],
        "role group none": [group_add(1, t(10, 0), "eve@contoso.com"), group_add(2, t(11, 50), "bob@contoso.com")],
    }[scenario]
    if scenario == "role group none":
        roles = [(t(6, 0), {ROLE_LISTS[0]: [], ROLE_LISTS[1]: []})]
    world = World(entries, busy=True, roles=roles, listed={entries[-1]["id"]: when_of(entries[-1]) + mins(late)})
    one = check(world, tmp_path, seeds=1 if late else None)
    assert "privgroup|e1" in one.end["alerts"]


@pytest.mark.parametrize("change", ["given after", "taken after", "given before", "eligible given after"])
def test_a_privileged_group_addition_is_rated_by_the_roles_the_group_held_when_it_was_made(tmp_path, change):
    # the group holds Exchange Administrator; Global Administrator is given to it 20 minutes after the member was
    # added (or taken from it then, or given 10 minutes before): the addition is rated - and told - by what the group
    # held when it was made, as far as the log shows, however the scans fell (the role given later is an alert of its
    # own: role_assignment)
    held = [holding("Exchange Administrator")]
    with_ga = held + [holding("Global Administrator")]
    at = {"given before": t(9, 50)}.get(change, t(10, 20))
    if change == "eligible given after":
        entry = make(2, "Add eligible member to role in PIM completed (permanent)", at=at,
                     targets=[role("Global Administrator"), group(ROLE_GROUP)])
        roles = [(t(6, 0), {ROLE_LISTS[0]: held, ROLE_LISTS[1]: []}),
                 (at, {ROLE_LISTS[0]: held, ROLE_LISTS[1]: [holding("Global Administrator")]})]
    else:
        entry = role_to_group(2, at, give=change != "taken after")
        before, after = (with_ga, held) if change == "taken after" else (held, with_ga)
        roles = [(t(6, 0), {ROLE_LISTS[0]: before, ROLE_LISTS[1]: []}), (at, {ROLE_LISTS[0]: after, ROLE_LISTS[1]: []})]
    world = World([group_add(1, t(10, 0), "eve@contoso.com"), entry], busy=True, roles=roles)
    # (the words, not the rating: told after the role was given or taken, the alert says what the group held "when this
    # change was made"; told before, what it "holds" - each true when told)
    one = check(world, tmp_path, ignore=("summary", "fields", "factors") if change != "given before" else ())
    assert one.end["alerts"]["privgroup|e1"]["score"] == {"taken after": 85, "given before": 85}.get(change, 60)
    if change != "given before":
        assert one.end["alerts"]["privgroup|e1"]["fields"]["Roles of the group"].endswith(" when this change was made")


def test_a_group_that_held_no_role_and_is_given_one_after_the_addition_is_the_known_limit(tmp_path):
    # DOCUMENTED LIMIT: the group held no role when the member was added at 10:00; Global
    # Administrator is given to it at 10:20. A scan before 10:20 reads the group holding none: 25 off (35). One scan
    # after it takes the role back and finds none - but a role given or taken after the addition leaves what the group
    # held then open (as before): nothing taken off (60). Upward only
    world = World([group_add(1, t(10, 0), "eve@contoso.com"), role_to_group(2, t(10, 20))], busy=True,
                  roles=[(t(6, 0), {ROLE_LISTS[0]: [], ROLE_LISTS[1]: []}),
                         (t(10, 20), {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []})])
    one = run(world, one_scan(world, t(13, 0)), tmp_path / "one")
    early = run(world, at_times(world, t(10, 5), end=t(13, 0)), tmp_path / "early")
    assert [r.end["alerts"]["privgroup|e1"]["score"] for r in (one, early)] == [60, 35]
    assert one.end["alerts"]["privgroup|e1"]["fields"]["Roles of the group"] == "None known when this change was made"


def test_a_role_given_to_the_group_after_the_addition_whose_entry_is_listed_late_is_the_known_limit(tmp_path):
    # Global Administrator given to the group at 10:20, after the member was added at 10:00 - its entry listed at
    # 11:00. A scan between 10:20 and 11:00 reads the addition with roles that hold it, and nothing it read says when
    # it was given: the addition is told at 85. One scan after 11:00 reads both entries: 60. An alert told is not
    # lowered later - the end differs in that one cut, upward only (said as a limit in docs/DETECTION.md)
    held = [holding("Exchange Administrator")]
    world = World([group_add(1, t(10, 0), "eve@contoso.com"), role_to_group(2, t(10, 20))], busy=True,
                  listed={"e2": t(11, 0)},
                  roles=[(t(6, 0), {ROLE_LISTS[0]: held, ROLE_LISTS[1]: []}),
                         (t(10, 20), {ROLE_LISTS[0]: held + [holding("Global Administrator")], ROLE_LISTS[1]: []})])
    one = run(world, one_scan(world, t(13, 0)), tmp_path / "one")
    early = run(world, at_times(world, t(10, 5), end=t(13, 0)), tmp_path / "early")
    between = run(world, at_times(world, t(10, 40), end=t(13, 0)), tmp_path / "between")
    assert [r.end["alerts"]["privgroup|e1"]["score"] for r in (one, early, between)] == [60, 60, 85]


def test_a_privileged_group_addition_rated_while_the_copy_of_the_role_groups_cannot_be_read(tmp_path):
    # role_groups_failed pauses the reading; the end is the same however the scans fall
    world = World([group_add(1, t(10, 0), "eve@contoso.com"), group_add(2, t(10, 40), "bob@contoso.com")], busy=True,
                  role_groups=[(t(6, 0), RuntimeError("throttled")), (t(10, 30), {ROLE_GROUP: "Helpdesk Admins"})])
    one = check(world, tmp_path)
    assert sorted(k for k in one.end["alerts"] if k.startswith("privgroup|")) == ["privgroup|e1", "privgroup|e2"]


# ------------------------------------------------------------------------------------------------ MFA exclusion
@pytest.mark.parametrize("scenario", ["added", "added and removed", "two a day"])
def test_mfa_exclusion_changes_end_as_one_scan_reads_them(tmp_path, scenario):
    entries = {
        "added": [group_add(1, t(10, 0), "eve@contoso.com", gid=EXCLUDED)],
        "added and removed": [group_add(1, t(10, 0), "eve@contoso.com", gid=EXCLUDED),
                              group_add(2, t(11, 40), "eve@contoso.com", gid=EXCLUDED, activity="Remove member from group")],
        "two a day": [group_add(1, t(10, 0), "eve@contoso.com", gid=EXCLUDED),
                      group_add(2, t(11, 50), "bob@contoso.com", gid=EXCLUDED)],
    }[scenario]
    one = check(World(entries, busy=True), tmp_path)
    assert any(k.startswith("mfaexcl|") for k in one.end["alerts"])


# ------------------------------------------------------------------------------------------- consent and policy
@pytest.mark.parametrize("scenario", ["one grant", "two grants 50 min apart", "signal then alert", "user consent",
                                      "consent policy opened"])
def test_consent_ends_as_one_scan_reads_it(tmp_path, scenario):
    entries = {
        "one grant": [app_grant(1, t(10, 0), "Mail.Read")],
        "two grants 50 min apart": [app_grant(1, t(10, 0), "Mail.Read"), app_grant(2, t(10, 50), "Files.Read.All")],
        "signal then alert": [app_grant(1, t(10, 0), "User.Read.All"), app_grant(2, t(11, 50), "Mail.Read")],
        "user consent": [user_consent(1, t(10, 0), "eve@contoso.com")],
        "consent policy opened": [consent_on(1, t(10, 0))],
    }[scenario]
    # (what the alert says is the week's, in every cut. "signal then alert": the store keeps the
    # first scan's signal mark on the alert)
    ignore = ("signal",) if scenario == "signal then alert" else ()
    one = check(World(entries, busy=True), tmp_path, ignore=ignore)
    assert one.end["alerts"]


# ----------------------------------------------- an admin's changes of a day or a week (one alert per actor and day)
DAY_RULES = {
    "app_credentials": lambda i, at: credential(i, at),
    "app_owner_change": lambda i, at: owner_added(i, at, to=f"user{i}@contoso.com"),
    "conditional_access": lambda i, at: ca_change(i, at, f"Policy {i}"),
    "named_locations": lambda i, at: named_location(i, at),
    "auth_methods_policy": lambda i, at: auth_methods(i, at),
    "tenant_changes": lambda i, at: domain_added(i, at),
    "elevate_access": lambda i, at: elevated(i, at),
    "domain_federation": lambda i, at: federation(i, at),
    "partner_access": lambda i, at: partner_added(i, at),
    "admin_credential_reset": lambda i, at: admin_reset(i, at, f"admin{i}@contoso.com"),
}
ALL_RULES = frozenset(r.id for r in DirectoryAuditPlugin.rules)


@pytest.mark.parametrize("gap", [40, 130] if BIG else [130])
@pytest.mark.parametrize("rule", list(DAY_RULES))
def test_an_admins_changes_of_a_day_or_week_end_as_one_scan_reads_them(tmp_path, rule, gap):
    # two changes 40 and 130 minutes apart. In a tenant with other changes the bookmark moves on, and a scan in the
    # 90 minutes after the first one left the overlap reads the second alone - also 40 minutes apart: what the alert
    # says ("made N changes", Activities, Done to) is the day's all the same (watch_days), as are
    # its level, score, reasons, evidence, status and keys
    entries = [DAY_RULES[rule](1, t(10, 0)), DAY_RULES[rule](2, t(10, 0) + mins(gap))]
    one = check(World(entries, busy=True), tmp_path, rules=ALL_RULES)
    assert any(f"|{rule}|" in k for k in one.end["alerts"]), sorted(one.end["alerts"])


@pytest.mark.parametrize("rule", ["conditional_access", "app_credentials"])
def test_a_day_or_week_alert_either_side_of_local_midnight_and_the_week_boundary(tmp_path, rule):
    # Sunday 23:55 and Monday 00:05 local (2026-11-08/09): two days, two weeks - two alerts however the scans fall
    sunday, monday = local(2026, 11, 8, 23, 55), local(2026, 11, 9, 0, 5)
    one = check(World([DAY_RULES[rule](1, sunday), DAY_RULES[rule](2, monday)], busy=True), tmp_path)
    assert len([k for k in one.end["alerts"] if f"|{rule}|" in k]) == 2


# ------------------------------------------------------------------------------------------------ mass deletion
@pytest.mark.parametrize("scenario", ["crosses the limit during the day", "listed out of order", "four: near miss",
                                      "across midnight", "groups"])
def test_mass_deletion_ends_as_one_scan_counts_it(tmp_path, scenario):
    listed = {}
    if scenario == "crosses the limit during the day":
        entries = [deleted(10 + k, t(12, 0) + mins(25 * k), f"leaver{k}") for k in range(6)]
    elif scenario == "listed out of order":
        entries = [deleted(10 + k, t(12, 0) + mins(3 * k), f"leaver{k}") for k in range(5)]
        listed = {"e14": t(12, 0) + mins(14), "e10": t(12, 0) + mins(85)}
    elif scenario == "four: near miss":
        entries = [deleted(10 + k, t(12, 0) + mins(30 * k), f"leaver{k}") for k in range(4)]
    elif scenario == "across midnight":
        entries = [deleted(10 + k, t(23, 20) + mins(10 * k), f"leaver{k}") for k in range(6)]
    else:
        entries = [deleted(10 + k, t(12, 0) + mins(12 * k), f"team{k}", activity="Delete group") for k in range(11)]
    one = check(World(entries, busy=True, listed=listed), tmp_path)
    alerts = [k for k in one.end["alerts"] if "mass_deletion" in k]
    assert len(alerts) == {"four: near miss": 0, "across midnight": 0}.get(scenario, 1), alerts  # 4 + 2: neither day


# ------------------------------------------------------------------------------------------------ guest invites
@pytest.mark.parametrize("scenario", ["invite", "invite then the inviter disabled", "invite by a guest"])
def test_guest_invites_and_their_partners_end_alike(tmp_path, scenario):
    entries = {
        "invite": [invite(1, t(10, 0))],
        "invite then the inviter disabled": [invite(1, t(10, 0), "eve.private@mail.example", who="eve@contoso.com"),
                                             account(2, t(12, 0), "eve@contoso.com")],
        "invite by a guest": [invite(1, t(10, 0), who="vendor_fabrikam.example#EXT#@contoso.com")],
    }[scenario]
    one = check(World(entries, busy=True), tmp_path)
    assert any(k.startswith("guest|") for k in one.end["alerts"])


# --------------------------------------------------------------------------------------------- sensitive reads
@pytest.mark.parametrize("scenario", ["five in a week", "four: near miss", "across the week boundary"])
def test_secrets_read_in_a_week_end_as_one_scan_counts_them(tmp_path, scenario):
    if scenario == "across the week boundary":
        times = [local(2026, 11, 8, 22, 0) + mins(30 * k) for k in range(5)]   # three on Sunday, two on Monday
    else:
        times = [t(9, 0) + mins(40 * k) for k in range(5 if scenario == "five in a week" else 4)]
    world = World([key_read(1 + k, at) for k, at in enumerate(times)], busy=True)
    one = check(world, tmp_path)
    reads = [k for k in one.end["alerts"] if "sensitive_reads" in k]
    assert len(reads) == {"across the week boundary": 2}.get(scenario, 1)


# ------------------------------------------------------------------------------------------ device registration
DEVICE_ID = "dddddddd-0000-4000-8000-0000000000d1"


def device_entry(i, at, activity="Register device", who="eve@contoso.com", ip=OFFICE):
    return make(i, activity, at=at, who=who, ip=ip, category="Device", service="Device Registration Service",
                details={"Device Id": DEVICE_ID, "Device OS": "Windows", "Device Trust Type": "Workplace"},
                targets=[{"type": "Device", "id": "obj-d1", "displayName": "DESKTOP-EVE1", "modifiedProperties": []}])


@pytest.mark.parametrize("scenario", ["registered", "registered then removed", "registered from an attacker address"])
def test_a_device_registered_and_removed_ends_alike(tmp_path, scenario):
    # (devreg|<entry> and devdel|<entry> - one entry each, signals; the address
    # proven an attacker's before the registration)
    entries = [device_entry(1, t(10, 0), ip=EVIL if scenario.endswith("address") else OFFICE)]
    if scenario == "registered then removed":
        entries.append(device_entry(2, t(11, 30), "Delete device", who=ADMIN))
    world = World(entries, busy=True, hostile=[(EVIL, t(9, 0), "a stolen session")])
    one = check(world, tmp_path)
    assert "devreg|e1" in one.end["alerts"]
    assert ("devdel|e2" in one.end["alerts"]) == (scenario == "registered then removed")


def test_an_alert_of_one_change_whose_address_is_proven_after_it_is_no_longer_read_is_the_known_limit(tmp_path):
    # DOCUMENTED LIMIT: an alert of one change (not of a day or a week) is rated by a known attacker
    # address of its maker's day only while a scan still reads the change - proven at 13:00, three hours after the
    # registration, it counts where one scan read both, not where scans every 15 minutes read the registration
    world = World([device_entry(1, t(10, 0), ip=EVIL)], busy=True, hostile=[(EVIL, t(13, 0), "a stolen session")])
    end = world.end() + timedelta(hours=4)
    one = run(world, one_scan(world, end), tmp_path / "one")
    cut = run(world, every(world, 15, 3, end), tmp_path / "cut")
    assert one.end["alerts"]["devreg|e1"]["fields"].get("Known attacker address", "").startswith(EVIL)
    assert not cut.end["alerts"]["devreg|e1"]["fields"].get("Known attacker address")


# ------------------------------------------------------------------------------------------------ cross-tenant
def tenant_trust(i, at, default=False):
    props = [{"displayName": "inboundTrust", "oldValue": '{"isMfaAccepted":false}', "newValue": '{"isMfaAccepted":true}'}]
    return make(i, "Update a partner cross-tenant access setting" if not default else
                "Update the company default cross-tenant access setting", at=at, category="CrossTenantAccessSettings",
                targets=[{"type": "Policy", "id": "xt", "displayName": "CrossTenantAccessPolicy", "modifiedProperties": props}])


def test_cross_tenant_trust_changes_end_alike(tmp_path):
    one = check(World([tenant_trust(1, t(10, 0)), tenant_trust(2, t(11, 50), default=True)], busy=True), tmp_path)
    assert len([k for k in one.end["alerts"] if k.startswith("xtenant|")]) == 2


# ------------------------------------------------------------------------------------------------ support cases
ASSIST_APP = "2b8844d8-6c87-4fce-97a0-fbec9006e140"
ASSIST_SP = "aaaaaaaa-0000-4000-8000-0000000000a5"
SUPPORT_TENANT = "b4c546a4-7dac-46a6-a7dd-ed822a11efd3"


def case_opened(i, at):
    return make(i, "Add a partner to cross-tenant access setting", at=at, category="CrossTenantAccessSettings",
                targets=[{"type": "Policy", "displayName": "CrossTenantAccessPolicy", "modifiedProperties": [
                    {"displayName": "tenantId", "newValue": f'"{SUPPORT_TENANT}"'},
                    {"displayName": "isServiceProvider", "newValue": "true"}]}])


def engineer_added(i, at):
    return make(i, "Add member to role", at=at, who="AssistAPI", app=True, sp_id=ASSIST_SP,
                details={"Principal Tenant ID": SUPPORT_TENANT},
                targets=[{"type": "Group", "id": f"g{i}", "modifiedProperties": [
                    {"displayName": "Role.DisplayName", "newValue": '"Microsoft 365 Support Engineer"'},
                    {"displayName": "Role.TemplateId", "newValue": '"00cf5c54-4693-4f59-a0ac-ab79ef0a974d"'}]}])


@pytest.mark.parametrize("gap, late", [(20, 0), (150, 0), (150, 60)],
                         ids=["20 min", "150 min", "150 min, the case listed an hour late"])
def test_a_support_engineer_added_after_the_case_ends_alike(tmp_path, gap, late):
    # the case opened (kept in state: support_cases) and the engineer's role read by one scan or by two - the case's
    # entry also listed an hour late, still before the engineer's)
    world = World([case_opened(1, t(10, 0)), engineer_added(2, t(10, 0) + mins(gap))], busy=True,
                  listed={"e1": t(10, 0) + mins(late)} if late else {},
                  sps={ASSIST_APP: [{"id": ASSIST_SP, "appId": ASSIST_APP}]})
    one = check(world, tmp_path)
    assert any(f[1].startswith("Microsoft Support access for the support case") for a in one.end["alerts"].values()
               for f in a["factors"]), sorted(one.end["alerts"])


def test_a_support_case_listed_after_the_engineers_role_was_told_is_the_known_limit(tmp_path):
    # DOCUMENTED LIMIT: the case opened at 10:00 is listed at 11:00, the engineer's
    # role given at 10:20 is listed at once. A scan between them tells the role with "no support case was opened"
    # (-25); one scan after 11:00 reads both (-55, "for the support case"). An alert told is not lowered: the end
    # differs where a scan fell between the two listings - upward only
    world = World([case_opened(1, t(10, 0)), engineer_added(2, t(10, 20))], busy=True, listed={"e1": t(11, 0)},
                  sps={ASSIST_APP: [{"id": ASSIST_SP, "appId": ASSIST_APP}]})
    end = world.end() + AFTER
    key = "diraudit|role_assignment|AssistAPI|2026-11-03"
    one = run(world, one_scan(world, end), tmp_path / "one")
    between = run(world, at_times(world, t(10, 30), end=end), tmp_path / "between")
    after = run(world, at_times(world, t(11, 5), end=end), tmp_path / "after")
    assert one.end["alerts"][key]["score"] == after.end["alerts"][key]["score"] < between.end["alerts"][key]["score"]


# ------------------------------------------------------ known attacker addresses: proven before or after the reading
@pytest.mark.parametrize("proven", [(9, 0), (10, 3), (10, 20), (13, 0)], ids=["before", "right after", "20 min after",
                                                                               "3 h after"])
@pytest.mark.parametrize("signin_first", [True, False], ids=["sign-ins first", "audit first"])
def test_a_role_given_from_an_attacker_address_ends_alike_whenever_the_address_is_proven(tmp_path, proven,
                                                                                          signin_first):
    # the "v4" case: the role alert ends the same (High, "Made from a known attacker address") whether the sign-in
    # checks proved the address before or after the audit check read the role, and in either order at the same time
    # (and its attacker key at the address's latest use)
    world = World(pair(1, t(10, 0), "eve@contoso.com", ip=EVIL), busy=True,
                  hostile=[(EVIL, t(*proven), "a stolen session")])
    one = check(world, tmp_path, signin_first=signin_first)
    alert = one.end["alerts"][f"diraudit|role_assignment|{ADMIN}|2026-11-03"]
    assert alert["fields"].get("Known attacker address", "").startswith(EVIL)


@pytest.mark.parametrize("proven", [(9, 0), (13, 0)], ids=["before", "after"])
def test_role_settings_from_an_attacker_address_end_alike(tmp_path, proven):
    world = World([setting(1, t(10, 0), ip=EVIL)], busy=True, hostile=[(EVIL, t(*proven), "a stolen session")])
    one = check(world, tmp_path)
    assert any((a["fields"].get("Known attacker address") or "").startswith(EVIL) for a in one.end["alerts"].values())


def test_a_role_alert_counts_the_attacker_address_its_maker_used_later_that_day(tmp_path):
    # "on its day, in any entry, whichever scan read it": the role at 10:00, the address in an unwatched entry at 13:00
    world = World(pair(1, t(10, 0), "eve@contoso.com", ip=OFFICE) + [unwatched(5, t(13, 0), who=ADMIN, ip=EVIL)],
                  busy=True, hostile=[(EVIL, t(9, 0), "a stolen session")])
    one = check(world, tmp_path)
    assert one.end["alerts"][f"diraudit|role_assignment|{ADMIN}|2026-11-03"]["score"] >= 85


def test_of_the_addresses_an_account_acted_from_in_a_day_the_last_ten_count(tmp_path):
    # DOCUMENTED LIMIT (docs/DETECTION.md, audit watch, "From where": "Of each account's day the 10 addresses it acted
    # from last are kept for that"): the attacker address used before eleven others and proven at 14:00 counts where
    # one scan read it with the role - not where scans every 15 minutes read the day. Pinned here: when the memory
    # changes, the sentence must too.
    others = [unwatched(20 + k, t(11, 0) + mins(10 * k), who=ADMIN, ip=f"198.51.100.{20 + k}") for k in range(11)]
    world = World(pair(1, t(10, 0), "eve@contoso.com", ip=OFFICE) + [unwatched(5, t(10, 30), who=ADMIN, ip=EVIL)]
                  + others, busy=True, hostile=[(EVIL, t(14, 0), "a stolen session")])
    end = world.end() + AFTER
    key = f"diraudit|role_assignment|{ADMIN}|2026-11-03"
    one = run(world, one_scan(world, end), tmp_path / "one")
    cut = run(world, every(world, 15, 3, end), tmp_path / "cut")
    assert one.end["alerts"][key]["fields"].get("Known attacker address", "").startswith(EVIL)
    assert not cut.end["alerts"][key]["fields"].get("Known attacker address")


# ---------------------------------------------------------------- RADAR closed and started again between scans
def mixed_world():
    return World(pair(1, t(10, 0), "eve@contoso.com") + [
        group_add(3, t(10, 20), "bob@contoso.com"), app_grant(4, t(10, 40), "Mail.Read"),
        invite(5, t(11, 0)), group_add(6, t(11, 10), "carol@contoso.com", gid=EXCLUDED)]
        + [deleted(10 + k, t(11, 20) + mins(10 * k), f"leaver{k}") for k in range(5)]
        + [setting(20, t(12, 30))] + pim_pair(21, t(12, 50), "dave@contoso.com"),
        busy=True, roles=[(t(6, 0), {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []})])


@pytest.mark.parametrize("cut", ["15min", "5min", "seeded"] if BIG else ["15min", "seeded"])
def test_restarts_between_scans_change_nothing(tmp_path, cut):
    world = mixed_world()
    end = world.end() + AFTER
    scans = {"15min": every(world, 15, 4, end), "5min": every(world, 5, 0, end), "seeded": seeded(world, 7, end=end)}[cut]
    one = run(world, one_scan(world, end), tmp_path / "one")
    kept = run(world, scans, tmp_path / "kept")
    restarted = run(world, scans, tmp_path / "restarted", restarts=set(range(len(scans))))
    assert differences(kept.end, restarted.end) == []
    assert differences(one.end, restarted.end) == []
    assert [s.announced for s in kept.scans] == [s.announced for s in restarted.scans]


# ------------------------------------------------------ a page limit: what one scan cannot read is read afterwards
@pytest.mark.parametrize("pages", [(3, 1), (4, 1), (3, 2)], ids=["3 pages, backlog 1", "4 pages, backlog 1",
                                                                 "3 pages, backlog 2"])
def test_a_backlog_read_in_portions_ends_as_one_unlimited_scan(tmp_path, pages):
    # RADAR off from 08:58 to 14:30 (every entry of mixed_world plus a busy tenant in between), then scans every 15
    # minutes; Graph lists 5 entries a page; max_pages and backlog_pages_per_run small: the END STATE equals one
    # unlimited scan's
    world = mixed_world()
    end = t(14, 30) + timedelta(hours=8)
    scans = [first_scan(world)] + [t(14, 30) + mins(15 * k) for k in range(33)]
    settings = {"max_pages": pages[0], "backlog_pages_per_run": pages[1]}   # (pages of 10: more than the overlap)
    one = run(world, one_scan(world, end), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut", settings=settings, page_size=10)
    owed = run(world, scans[:2], tmp_path / "owed", settings=settings, page_size=10)
    assert owed.state.get("audit_backlog")                     # (the first scan after the gap did leave a backlog)
    assert cut.state.get("audit_backlog") in (None, [])
    # (several scans read one day: what its alerts say is the day's; the mass deletion's keys are of every row it
    # counts, whichever portion read it)
    assert differences(one.end, cut.end) == []
    assert announcement_problems(one, cut) == []


# ------------------------------------------------------------- responses and the sign-in alerts they answer
@pytest.mark.parametrize("when", ["after the alert", "before the alert is delivered", "disabled then enabled"])
def test_responses_end_alike_whether_read_before_or_after_the_alert_they_answer(tmp_path, when):
    alert = signin_finding("signin|unfamiliar|eve", "eve@contoso.com", t(9, 20))
    entries = {
        "after the alert": [revoked(1, t(10, 0), "eve@contoso.com"), admin_reset(2, t(10, 5), "eve@contoso.com"),
                            account(3, t(10, 10), "eve@contoso.com")],
        "before the alert is delivered": [revoked(1, t(10, 0), "eve@contoso.com"),
                                          account(3, t(10, 10), "eve@contoso.com")],
        "disabled then enabled": [account(1, t(10, 0), "eve@contoso.com"),
                                  account(2, t(10, 30), "eve@contoso.com", "Enable account")],
    }[when]
    delivered = t(11, 30) if when == "before the alert is delivered" else t(9, 30)
    world = World(entries, busy=True, signins=[(delivered, [alert])])
    check(world, tmp_path, strict_feed=True)
