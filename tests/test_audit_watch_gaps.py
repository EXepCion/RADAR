"""What a review of the audit watch found missing: a dismissed alert that swallowed the next decision of the same
admin, PIM for Groups, a password change that earned a "password reset", counts that forgot earlier scans, a consent
memory keyed by an app's name, groups nested in exclusion groups, Conditional Access edits that switch protection
off, and audit entries that a page limit left unread."""
import json
import logging
import random
from datetime import datetime, timedelta, timezone

import pytest

from radar import entra, timefmt
from radar.alerts import AlertCenter
from radar.graph import GraphError, Page
from radar.plugin_api import Finding, PluginContext, PluginState, Severity
from radar.plugins import directory_audit as da
from radar.plugins.directory_audit import DirectoryAuditPlugin, classify_permissions, consent_findings, parse_consent
from radar.plugins.signin_threats.models import AccountChange
from radar.plugins.signin_threats.plugin import SignInThreatsPlugin
from radar.store import Store

ADMIN = "admin@contoso.com"
ROLE_GROUP = "aaaaaaaa-0000-4000-8000-000000000001"
OTHER_GROUP = "aaaaaaaa-0000-4000-8000-000000000002"
EXCLUDED = "aaaaaaaa-0000-4000-8000-000000000003"
NESTED = "aaaaaaaa-0000-4000-8000-000000000004"
GRAPH_SP = "aaaaaaaa-0000-4000-8000-000000000008"
SP_OLD = "aaaaaaaa-0000-4000-8000-0000000000a1"
SP_NEW = "aaaaaaaa-0000-4000-8000-0000000000a2"
GROUP_NAMES = {ROLE_GROUP: "Tier0 Admins", OTHER_GROUP: "App Owners", EXCLUDED: "MFA exceptions", NESTED: "Contractors"}


def user(upn, uid=None):
    return {"type": "User", "id": uid or f"id-{upn.split('@')[0]}", "userPrincipalName": upn, "modifiedProperties": []}


def role(name):
    return {"type": "Role", "id": f"role-{name}", "displayName": name,
            "modifiedProperties": [{"displayName": "Role.DisplayName", "newValue": f'"{name}"'}]}


def group(gid):
    return {"type": "Group", "id": gid, "displayName": GROUP_NAMES.get(gid, gid), "modifiedProperties": []}


def entry(i, activity, who=ADMIN, *, targets=(), category="RoleManagement", day="2026-11-03", minute=None, app=False,
          uid=None, at=None):
    by = {"app": {"displayName": who}} if app else {"user": {"userPrincipalName": who, "id": uid or f"id-{who.split('@')[0]}"}}
    when = (at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if at is not None
            else f"{day}T10:{(i % 60) if minute is None else minute:02d}:00Z")
    return {"id": f"e{i}", "activityDateTime": when, "activityDisplayName": activity, "category": category,
            "result": "success", "initiatedBy": by, "correlationId": f"c{i}", "targetResources": list(targets)}


ROLES = {"Global Administrator": "eeeeeeee-0000-4000-8000-0000000000e1",
         "Exchange Administrator": "eeeeeeee-0000-4000-8000-0000000000e2",
         "Privileged Authentication Administrator": "eeeeeeee-0000-4000-8000-0000000000e3",
         "Application Administrator": "eeeeeeee-0000-4000-8000-0000000000e4"}
CUSTOM_ROLE = "cccccccc-0000-4000-8000-0000000000e9"     # a role of the tenant's own: no template
UNIT = "/administrativeUnits/bbbbbbbb-0000-4000-8000-000000000001"
ROLE_LISTS = ("/v1.0/roleManagement/directory/roleAssignments", "/v1.0/roleManagement/directory/roleEligibilitySchedules")


def holding(role, scope="/", principal=ROLE_GROUP):
    return {"principalId": principal, "roleDefinitionId": ROLES.get(role, role), "directoryScopeId": scope}


class Graph:
    """Microsoft Graph as the audit watch asks it: the audit log, role-assignable groups and the roles they hold
    (``roles``: listing -> its rows, or the error reading it raises), policies, nested groups, service principals by
    name."""

    def __init__(self):
        self.batch: list[dict] = []
        self.asked: list[tuple[str, dict]] = []
        self.policies: list[dict] = []
        self.nested: dict[str, list[dict]] = {}
        self.sps: dict[str, list[dict]] = {}
        self.role_groups: dict[str, str] | Exception = {ROLE_GROUP: GROUP_NAMES[ROLE_GROUP]}
        self.definitions = {**ROLES, "Contoso Mailbox Auditors": CUSTOM_ROLE}
        self.roles: dict[str, object] = {ROLE_LISTS[0]: [holding("Exchange Administrator")], ROLE_LISTS[1]: []}

    def role_reads(self, listing="roleAssignments"):
        return len([p for p, _ in self.asked if p.endswith("/" + listing)])

    def get_all(self, path, params=None, max_pages=None):
        params = dict(params or {})
        self.asked.append((path, params))
        flt = params.get("$filter", "")
        if path == "/v1.0/groups":
            if isinstance(self.role_groups, Exception):
                raise self.role_groups
            yield from ({"id": gid, "displayName": name} for gid, name in self.role_groups.items())
        elif path == "/v1.0/roleManagement/directory/roleDefinitions":
            yield from ({"id": rid, "displayName": name, "templateId": None if rid == CUSTOM_ROLE else rid}
                        for name, rid in self.definitions.items())
        elif path in ROLE_LISTS:
            rows = self.roles[path]
            if isinstance(rows, Exception):
                raise rows
            yield from rows
        elif "/transitiveMembers" in path:
            yield from self.nested.get(path.split("/")[3], [])
        elif path == "/v1.0/servicePrincipals":
            yield from self.sps.get(flt.split("'")[1].replace("''", "'").lower(), [])
        elif "category eq" in flt:
            yield from self.batch

    def get(self, path, params=None):
        self.asked.append((path, dict(params or {})))
        if path == "/v1.0/identity/conditionalAccess/policies":
            return {"value": self.policies}
        if path.startswith("/v1.0/groups/"):
            return {"displayName": GROUP_NAMES.get(path.rsplit("/", 1)[-1], "a group")}
        if "authorizationPolicy" in path:
            return {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": []}}
        raise RuntimeError(path)


class Watch:
    """The audit watch with its state kept from one scan to the next, as in the app."""

    def __init__(self, tmp_path, graph=None, **settings):
        self.plugin, self.store, self.graph = DirectoryAuditPlugin(), Store(":memory:"), graph or Graph()
        self.settings = {**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False, **settings}
        self.rules = frozenset(r.id for r in DirectoryAuditPlugin.rules if r.default_enabled)
        self.dir = tmp_path / "directory_audit"
        self.dir.mkdir(parents=True, exist_ok=True)

    @property
    def state(self) -> PluginState:
        return PluginState(self.store, "directory_audit")

    def scan(self, *entries):
        self.graph.batch = list(entries)
        ctx = PluginContext(plugin_id="directory_audit", graph=self.graph, settings=self.settings,
                            enabled_rules=self.rules, state=self.state, data_dir=self.dir, log=logging.getLogger("test"))
        return self.plugin.run(ctx)


# ---------------------------------------------- F1: a dismissed audit alert and the next decision of the same admin
def given_ga(i, to, minute):
    return entry(i, "Add member to role", targets=[role("Global Administrator"), user(to)], minute=minute)


def test_a_dismissed_role_alert_comes_back_for_a_second_assignment_but_not_for_one_read_again(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = given_ga(1, "new.hire@contoso.com", 5)
    alert = next(a for a in ac.ingest("directory_audit", watch.scan(first)) if a.rule_id == "role_assignment")
    ac.dismiss([alert.id])
    assert ac.ingest("directory_audit", watch.scan(first)) == []                   # read again (the overlap): nothing
    assert ac.get(alert.id).status == "dismissed"
    second = given_ga(2, "evil@contoso.com", 40)                                    # later that day: another one
    popped = ac.ingest("directory_audit", watch.scan(first, second))
    back = ac.get(alert.id)
    assert [a.id for a in popped] == [alert.id] and back.status == "active" and not back.seen
    assert "evil@contoso.com" in back.fields["Came back for"] and "new.hire" not in back.fields["Came back for"]
    ac.dismiss([alert.id])
    assert ac.ingest("directory_audit", watch.scan(first, second)) == []           # what it holds brings nothing back
    assert ac.get(alert.id).status == "dismissed"


def test_a_snoozed_audit_alert_ends_its_snooze_for_a_new_decision(tmp_path):
    watch, ac = Watch(tmp_path), AlertCenter(Store(":memory:"))
    first = given_ga(1, "new.hire@contoso.com", 5)
    alert = next(a for a in ac.ingest("directory_audit", watch.scan(first)) if a.rule_id == "role_assignment")
    ac.snooze([alert.id], 7 * 24 * 60)
    assert ac.ingest("directory_audit", watch.scan(first)) == [] and ac.get(alert.id).status == "snoozed"
    popped = ac.ingest("directory_audit", watch.scan(first, given_ga(2, "evil@contoso.com", 40)))
    assert [a.id for a in popped] == [alert.id] and ac.get(alert.id).snooze_until is None


def test_a_sign_in_alert_does_not_come_back_for_more_of_the_same():
    ac = AlertCenter(Store(":memory:"))

    def seen(*ids):
        return Finding(key="k", title="Sign-in from a new country: alice@contoso.com", severity=Severity.MEDIUM, score=55,
                       rule_id="new_country", fields={"User": "alice@contoso.com"},
                       evidence=[{"Time": f"2026-11-03 10:0{n}", "Sign-in ID": n} for n in ids])

    alert = ac.ingest("signin_threats", [seen("1")])[0]
    ac.dismiss([alert.id])
    assert ac.ingest("signin_threats", [seen("1", "2")]) == [] and ac.get(alert.id).status == "dismissed"


def test_rows_stored_before_audit_entries_carried_their_id_count_as_held():
    ac = AlertCenter(Store(":memory:"))
    row = {"Time": "2026-11-03 10:05:00 UTC", "Activity": "Add member to role", "Category": "RoleManagement",
           "Initiated by": ADMIN, "Targets": "new.hire@contoso.com", "Correlation ID": "c1"}
    alert = ac.ingest("directory_audit", [Finding(key="k", title="t", severity=Severity.HIGH, score=80, evidence=[row])])[0]
    ac.dismiss([alert.id])
    again = Finding(key="k", title="t", severity=Severity.HIGH, score=80, evidence=[{**row, "Audit ID": "e1"}],
                    new_entries_reopen=True)
    assert ac.ingest("directory_audit", [again]) == [] and ac.get(alert.id).status == "dismissed"


# ---------------------------------------------------------------------------- F2: PIM for Groups
def pim(i, activity, member, gid=ROLE_GROUP, who=ADMIN, what="Member", app=False):
    """A PIM for Groups entry: Entra logs it with the words of a role ('... member to role in PIM ...'), in the
    category GroupManagement, the access ('Member' / 'Owner') as the role and the group as a target."""
    return entry(i, activity, who, app=app, category="GroupManagement",
                 targets=[{"type": "Role", "id": f"r-{what}", "displayName": what, "modifiedProperties": []},
                          user(member), group(gid)])


def core_add(i, member, gid=ROLE_GROUP, who="MS-PIM", app=True):
    return entry(i, "Add member to group", who, app=app, category="GroupManagement", targets=[user(member), group(gid)])


def test_membership_of_a_role_group_given_through_pim_is_a_privileged_group_alert(tmp_path):
    out = Watch(tmp_path).scan(
        pim(1, "Add eligible member to role in PIM requested (permanent)", "eve@contoso.com"),
        pim(2, "Add eligible member to role in PIM completed (permanent)", "eve@contoso.com"),
        pim(3, "Add member to role in PIM completed (timebound)", "mallory@contoso.com"),
        core_add(4, "mallory@contoso.com"),                       # the directory's own entry of it, made by PIM
        pim(5, "Add member to role in PIM completed (permanent)", "oscar@contoso.com", what="Owner"),
        core_add(6, "zed@contoso.com", who="Microsoft Approval Management"),   # an approval: a system actor
    )
    got = {f.fields.get("Member") or f.fields.get("Owner"): f for f in out if f.rule_id == "privileged_group"}
    assert set(got) == {"eve@contoso.com", "mallory@contoso.com", "oscar@contoso.com", "zed@contoso.com"}
    eve = got["eve@contoso.com"]
    assert eve.fields["Initiated by"] == ADMIN and len(eve.evidence) == 2 and "eligible" in eve.title.lower()
    assert (eve.score, got["mallory@contoso.com"].score, got["oscar@contoso.com"].score) == (50, 60, 55)
    assert got["mallory@contoso.com"].fields["Initiated by"] == ADMIN                 # one alert, by the admin
    assert not [f for f in out if f.rule_id == "role_assignment"]                     # not a "role" called Member


# ---------------------------------------------------------------- what a group that can hold admin roles holds
PIM_WAYS = (
    pim(1, "Add eligible member to role in PIM completed (permanent)", "eve@contoso.com"),                 # 50
    pim(2, "Add member to role in PIM completed (timebound)", "mallory@contoso.com"),                     # 60
    pim(3, "Add member to role in PIM completed (permanent)", "oscar@contoso.com", what="Owner"),         # 55
    pim(4, "Add eligible member to role in PIM completed (permanent)", "olga@contoso.com", what="Owner"),  # 45
)


def group_alerts(findings):
    return {f.fields.get("Member") or f.fields.get("Owner"): f for f in findings if f.rule_id == "privileged_group"}


def added(i, member):
    """A member added to the role group by an admin, directly."""
    return core_add(i, member, who=ADMIN, app=False)


def age(watch, hours=da.EXCLUSION_CACHE_HOURS + 1):
    """The copy of the role groups as if it had been read ``hours`` ago."""
    kept = watch.state.get("role_groups")
    watch.state.set("role_groups", {**kept, "at": (datetime.fromisoformat(kept["at"]) - timedelta(hours=hours)).isoformat()})


def test_each_way_into_a_role_group_is_rated_by_what_the_group_holds(tmp_path):
    rated = {}
    for name, active, eligible in (("top", [holding("Global Administrator")], []), ("none", [], [])):
        graph = Graph()
        graph.roles = {ROLE_LISTS[0]: active, ROLE_LISTS[1]: eligible}
        rated[name] = group_alerts(Watch(tmp_path / name, graph).scan(*PIM_WAYS))
    assert {who: f.score for who, f in rated["top"].items()} == {
        "eve@contoso.com": 75, "mallory@contoso.com": 85, "oscar@contoso.com": 80, "olga@contoso.com": 70}
    assert {who: f.score for who, f in rated["none"].items()} == {
        "eve@contoso.com": 25, "mallory@contoso.com": 35, "oscar@contoso.com": 30, "olga@contoso.com": 20}
    for f in [*rated["top"].values(), *rated["none"].values()]:
        assert f.score == sum(p for p, _ in f.factors) and f.severity == da.severity_for(f.score)
        assert "PIM for Groups" in f.factors[0][1] and "a role-assignable group" in f.factors[0][1]
        assert f.fields["Through"].startswith("PIM for Groups")
    assert rated["top"]["mallory@contoso.com"].fields["Roles of the group"] == "Global Administrator (active)"
    assert rated["none"]["olga@contoso.com"].fields["Roles of the group"] == "None - role-assignable only"
    assert "eligibility is activated" in rated["top"]["eve@contoso.com"].recommendation


def test_eligibilities_that_cannot_be_read_are_asked_for_once_per_copy(tmp_path, caplog):
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: GraphError(403, "Forbidden", "Insufficient privileges.")}
    watch = Watch(tmp_path, graph)
    with caplog.at_level(logging.DEBUG):
        first = group_alerts(watch.scan(added(1, "eve@contoso.com")))
        second = group_alerts(watch.scan(added(2, "mallory@contoso.com")))
    for f in (first["eve@contoso.com"], second["mallory@contoso.com"]):
        assert f.fields["Roles of the group"] == "No active role; eligible roles not readable" and f.score == 50
    # read once and kept with the copy: neither asked for nor logged again by the next scan - and never a warning
    assert graph.role_reads("roleEligibilitySchedules") == graph.role_reads() == 1
    assert len([p for p, _ in graph.asked if p == "/v1.0/groups"]) == 1
    told = [r for r in caplog.records if "eligib" in r.getMessage().lower()]
    assert len(told) == 1 and told[0].levelno <= logging.INFO
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    age(watch)                                                         # the copy's hours are over: all read again
    watch.scan(added(3, "oscar@contoso.com"))
    assert graph.role_reads("roleEligibilitySchedules") == graph.role_reads() == 2


def test_a_copy_of_the_groups_from_before_their_roles_were_read_is_read_again_at_once(tmp_path):
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = [holding("Global Administrator")]
    watch = Watch(tmp_path, graph)
    watch.state.set("role_groups", {"at": datetime.now(timezone.utc).isoformat(), "groups": {ROLE_GROUP: "Tier0 Admins"}})
    f = group_alerts(watch.scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert f.fields["Roles of the group"] == "Global Administrator (active)" and f.score == 85
    assert graph.role_reads() == 1 and watch.state.get("role_groups")["active"] == {
        ROLE_GROUP: [["Global Administrator", "/", ROLES["Global Administrator"]]]}           # (with its template id)


def test_an_old_copy_whose_groups_cannot_be_read_again_still_raises_the_alert(tmp_path):
    graph = Graph()
    graph.role_groups = GraphError(503, "ServiceUnavailable", "Try again later.")
    watch = Watch(tmp_path, graph)
    old = {"at": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(), "groups": {ROLE_GROUP: "Tier0 Admins"}}
    watch.state.set("role_groups", old)
    f = group_alerts(watch.scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert f.score == 60 and f.fields["Roles of the group"] == "Could not be read"      # as before, and said
    assert watch.state.get("role_groups") == old and graph.role_reads() == 0


def test_a_group_no_longer_listed_is_told_from_the_copy_that_listed_it(tmp_path):
    # an add to a group deleted before the copy was read again is still an add to a group that could hold admin roles:
    # rated from the last copy that listed it, said gone, its roles said as of when they were read
    graph = Graph()
    watch = Watch(tmp_path, graph)
    assert group_alerts(watch.scan(added(1, "eve@contoso.com")))
    graph.role_groups = {}                                       # deleted
    assert group_alerts(watch.scan(added(2, "mallory@contoso.com")))     # (the copy is kept for its hours)
    assert len([p for p, _ in graph.asked if p == "/v1.0/groups"]) == 1 and graph.role_reads() == 1
    age(watch)
    f = group_alerts(watch.scan(added(3, "oscar@contoso.com")))["oscar@contoso.com"]
    assert f.fields["Group"].endswith("(no longer exists)") and "when last read" in f.fields["Roles of the group"]
    assert "no longer exists" in f.summary and f.score == sum(p for p, _ in f.factors)


def test_roles_held_in_part_of_the_directory_and_the_tenants_own_roles(tmp_path):
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = [holding("Privileged Authentication Administrator", UNIT), holding(CUSTOM_ROLE),
                                  holding("Application Administrator", "/dddddddd-0000-4000-8000-000000000001")]
    f = group_alerts(Watch(tmp_path, graph).scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert f.fields["Roles of the group"] == (
        "Contoso Mailbox Auditors (active); Application Administrator (active, scoped); "
        "Privileged Authentication Administrator (active, in an administrative unit)")
    # a highly privileged role held in an administrative unit counts like any other role (as a role assignment does);
    # the roles are named in their field, the reason says why they count so
    assert f.score == 60 and f.factors[1] == (0, "No highly privileged role for the whole tenant among them: counted "
                                                 "like any other role")


def test_a_long_list_of_roles_is_cut_with_the_most_privileged_first(tmp_path):
    graph = Graph()
    many = {f"Contoso Role {i:02d}": f"cccccccc-0000-4000-8000-0000000001{i:02d}" for i in range(40)}
    graph.definitions.update(many)
    graph.roles = {ROLE_LISTS[0]: [holding(rid) for rid in many.values()],
                   ROLE_LISTS[1]: [holding("Global Administrator"), holding("Global Administrator")]}
    f = group_alerts(Watch(tmp_path, graph).scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    shown = f.fields["Roles of the group"]
    assert shown.startswith("Global Administrator (eligible); Contoso Role 00 (active); ") and shown.count("Global") == 1
    assert shown.endswith(" more)") and len(shown) <= 500 and f.score == 75


def test_activating_an_eligible_membership_stays_out(tmp_path):
    out = Watch(tmp_path).scan(
        pim(1, "Add member to role requested (PIM activation)", "eve@contoso.com", who="eve@contoso.com"),
        pim(2, "Add member to role completed (PIM activation)", "eve@contoso.com", who="eve@contoso.com"),
        core_add(3, "eve@contoso.com"))
    assert not [f for f in out if f.rule_id in ("privileged_group", "role_assignment")]


def test_pim_for_a_group_that_holds_no_admin_role_names_the_group(tmp_path):
    out = Watch(tmp_path).scan(pim(1, "Add eligible member to role in PIM completed (permanent)", "eve@contoso.com",
                                   gid=OTHER_GROUP))
    f = next(f for f in out if f.rule_id == "role_assignment")
    assert f.fields["Roles"] == "Member of App Owners (group)"
    assert not [f for f in out if f.rule_id == "privileged_group"]


def test_a_group_activation_is_read_with_the_role_activations_and_names_the_group():
    """(Entra logs the activation of a group membership as 'Add member to role completed (PIM activation)' too - the
    sign-in checks already read it; it named the access 'Member' instead of the group.)"""
    a = pim(1, "Add member to role completed (PIM activation)", "eve@contoso.com", who="eve@contoso.com")
    change = AccountChange.from_audit(a)
    assert change.kind == "role_activated" and change.detail == "Member of Tier0 Admins (group)"
    assert "activityDisplayName eq 'Add member to role completed (PIM activation)'" in SignInThreatsPlugin.ROLE_FILTER
    directory_role = entry(2, "Add member to role completed (PIM activation)", "eve@contoso.com",
                           targets=[role("Security Administrator"), user("eve@contoso.com")])
    assert AccountChange.from_audit(directory_role).detail == "Security Administrator"


# ------------------------------------------- the copy of the role groups: read again when it may not hold a change
def group_change(i, kind, at=None, member=None, minute=None):
    """A member added to the role group by an admin ("add"), or Global Administrator given to it ("give") or taken from
    it ("take")."""
    if kind == "add":
        return entry(i, "Add member to group", category="GroupManagement", targets=[user(member), group(ROLE_GROUP)],
                     at=at, minute=minute)
    return entry(i, "Add member to role" if kind == "give" else "Remove member from role", at=at, minute=minute,
                 targets=[role("Global Administrator"), group(ROLE_GROUP)])


class Clock:
    """The time the watch takes for now - set by the test (PluginContext.now)."""

    def __init__(self, monkeypatch, at):
        self.at = at
        monkeypatch.setattr(PluginContext, "now", lambda ctx: self.at)


def test_a_role_given_to_the_group_after_the_copy_was_read_is_not_called_no_role(tmp_path):
    # the copy (kept EXCLUSION_CACHE_HOURS) was read when the group held nothing; then Global Administrator is given to
    # the group - the scan reads that very entry - and a member is added: the copy is read again
    # (the role is given at 10:02, before the member is added at 10:03 - given after the add, it would not
    # count for it: the add is rated by the roles the group held when it was made)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    assert group_alerts(watch.scan(added(1, "olga@contoso.com")))["olga@contoso.com"].score == 35
    graph.roles[ROLE_LISTS[0]] = [holding("Global Administrator")]                       # what Graph says now
    given = group_change(2, "give", minute=2)
    f = group_alerts(watch.scan(given, added(3, "mallory@contoso.com")))["mallory@contoso.com"]
    assert (f.fields["Roles of the group"], f.score) == ("Global Administrator (active)", 85)
    assert graph.role_reads() == 2
    # ... once: read again, the entry that gave the role asks for no further copy
    watch.scan(given, added(4, "oscar@contoso.com"))
    assert graph.role_reads() == 2


def test_a_group_created_after_the_copy_was_read_is_looked_for_in_a_new_copy(tmp_path):
    graph = Graph()
    watch = Watch(tmp_path, graph)
    watch.scan(added(1, "olga@contoso.com"))
    new_group = "aaaaaaaa-0000-4000-8000-0000000000f1"
    created = entry(2, "Add group", category="GroupManagement",
                    targets=[{"type": "Group", "id": new_group, "displayName": "Tier0 Break Glass",
                              "modifiedProperties": [{"displayName": "IsAssignableToRole", "newValue": "[true]"}]}])
    graph.role_groups = {ROLE_GROUP: "Tier0 Admins", new_group: "Tier0 Break Glass"}
    add = entry(3, "Add member to group", category="GroupManagement", targets=[user("eve@contoso.com"), group(new_group)])
    assert "eve@contoso.com" in group_alerts(watch.scan(created, add))
    assert graph.role_reads() == 2
    # a group the copy does not name, and of which no creation was read since: no new copy for it
    other = entry(4, "Add member to group", category="GroupManagement", targets=[user("zed@contoso.com"),
                                                                                group(OTHER_GROUP)])
    assert not group_alerts(watch.scan(other)) and graph.role_reads() == 2


def test_roles_read_before_the_member_was_added_take_nothing_off_and_say_when_they_were_read(tmp_path, monkeypatch):
    # the copy cannot be read again (the service is down): what it says of a time before the change is no "none now"
    clock = Clock(monkeypatch, datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    assert group_alerts(watch.scan(group_change(1, "add", clock.at - timedelta(minutes=5), "olga@contoso.com")))[
        "olga@contoso.com"].score == 35                                                    # (read after it: none now)
    read = clock.at
    clock.at += timedelta(minutes=30)
    graph.role_groups = GraphError(503, "ServiceUnavailable", "Try again later.")
    f = group_alerts(watch.scan(group_change(2, "add", clock.at - timedelta(minutes=5), "mallory@contoso.com")))[
        "mallory@contoso.com"]
    assert f.score == 60 == sum(p for p, _ in f.factors)
    assert f.fields["Roles of the group"] == f"None when last read at {timefmt.stamp_year(read)}"
    assert timefmt.stamp_year(read) in f.factors[1][1] and "Nothing taken off" in f.factors[1][1]


@pytest.mark.parametrize("seed", range(40))
def test_no_role_is_taken_off_on_roles_read_before_the_member_was_added(tmp_path, monkeypatch, seed):
    """Global Administrator given to the group and taken again, members added, in any order and any number of scans -
    an entry read by the scan after it or a later one (Microsoft logs some late), some read again. A member's alert
    is rated by the roles the group held at the add as far as what RADAR read shows: those read after it, with a role
    given or taken in between (its entry read) taken back - 85 when they hold Global Administrator. It takes points off
    for "no role" only on roles read after the member was added, and when nothing RADAR read says the group held one
    then: a copy read before the add listed one, and none read since before the add listed none - or a role given to it
    or taken from it after the add, up to the reading, was read. Never below 60 on a copy older than the change, nor
    when the group held the role at the add."""
    rng = random.Random(seed)
    start = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    clock = Clock(monkeypatch, start)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: []}
    reads: list[tuple[datetime, bool]] = []  # when the roles were read, and whether the group held a role then
    listing = graph.get_all

    def get_all(path, params=None, max_pages=None):
        if path == ROLE_LISTS[0]:
            reads.append((clock.at, bool(graph.roles[ROLE_LISTS[0]])))
        return listing(path, params, max_pages)
    graph.get_all = get_all
    watch = Watch(tmp_path, graph)
    events, at = [], start
    for i in range(rng.randint(4, 14)):
        at += timedelta(minutes=rng.randint(1, 20))
        kind = rng.choice(["give", "take", "add", "add"])
        events.append((at, kind, group_change(i + 1, kind, at, f"user{i}@contoso.com")))
    scans = sorted({start + timedelta(minutes=rng.randint(1, int((at - start).total_seconds() // 60) + 30))
                    for _ in range(rng.randint(1, len(events)))} | {at + timedelta(minutes=1)})
    delivered = {}
    for when, kind, e in events:
        later = [s for s in scans if s >= when]
        delivered.setdefault(later[0] if rng.random() < 0.7 else rng.choice(later), []).append(e)
    added_at = {e["targetResources"][0]["userPrincipalName"]: when for when, kind, e in events if kind == "add"}
    read_before = []
    for s in scans:
        clock.at = s
        given = [kind for when, kind, _e in events if when <= s and kind != "add"]
        graph.roles[ROLE_LISTS[0]] = [holding("Global Administrator")] if given[-1:] == ["give"] else []
        batch = delivered.get(s, []) + [e for e in read_before if rng.random() < 0.3]          # (some read again)
        read_before += delivered.get(s, [])
        seen_ids = {e["id"] for e in read_before}
        for member, f in group_alerts(watch.scan(*rng.sample(batch, len(batch)))).items():
            read, held = reads[-1]
            when = added_at[member]
            assert f.score == sum(p for p, _ in f.factors)
            # (rated by the roles the group held at the add as the log read shows them - the copy read
            # after it, with each role given or taken in between, its entry read, taken back)
            undone = sorted((w, kind) for w, kind, e in events if kind != "add" and e["id"] in seen_ids and when < w <= read)
            if [kind for w, kind, _e in events if w <= when and kind != "add"][-1:] == ["give"]:
                assert f.score >= 60, (seed, member, f.score, f.factors)        # held it at the add: never below
            if read < when:
                assert f.score >= 60, (seed, member, f.score, f.factors)
            elif (undone[0][1] == "take") if undone and read >= when else held:
                assert f.score == 85, (seed, member, f.score, f.factors)
            else:
                # what RADAR read of the group: the copies (when, a role listed) and the role entries (when, given)
                known = [(r, h, "copy") for r, h in reads if r <= read] + [
                    (w, kind == "give", "entry") for w, kind, e in events
                    if kind != "add" and e["id"] in seen_ids and w <= read]
                before = [(w, h) for w, h, _what in known if w <= when]
                says = any(w > when and (h or what == "entry") for w, h, what in known) or (
                    bool(before) and max(before)[1])               # (held after the add, a change after it - or held last)
                if says:
                    assert f.score == 60, (seed, member, f.score, f.factors)
                elif not any(h for _w, h, _what in known):
                    assert f.score == 35, (seed, member, f.score, f.factors)    # nothing read says it ever held one
                else:
                    assert f.score in (35, 60), (seed, member, f.score, f.factors)


def test_a_role_read_refused_is_asked_for_again_after_hours_not_at_every_scan(tmp_path, caplog):
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = GraphError(403, "Forbidden", "Insufficient privileges to complete the operation.")
    watch = Watch(tmp_path, graph)
    with caplog.at_level(logging.WARNING, logger="test"):
        for i in range(1, 5):
            assert group_alerts(watch.scan(added(i, f"user{i}@contoso.com")))
    listings = len([p for p, _ in graph.asked if p == "/v1.0/groups"])
    warned = [r for r in caplog.records if "roles of the groups" in r.getMessage()]
    assert (listings, graph.role_reads(), len(warned)) == (1, 1, 1)
    failed = watch.state.get("role_groups_failed")
    failed["at"] = (datetime.fromisoformat(failed["at"]) - timedelta(hours=da.EXCLUSION_CACHE_HOURS)).isoformat()
    watch.state.set("role_groups_failed", failed)
    watch.scan(added(9, "user9@contoso.com"))
    assert graph.role_reads() == 2


def test_a_role_read_that_fails_for_a_passing_reason_is_tried_at_the_next_scan_then_after_a_pause(tmp_path, monkeypatch,
                                                                                                    caplog):
    clock = Clock(monkeypatch, datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc))
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = GraphError(503, "ServiceUnavailable", "Try again later.")
    watch = Watch(tmp_path, graph)
    with caplog.at_level(logging.WARNING, logger="test"):
        for i, minutes in enumerate((0, 5, 10, 25), start=1):          # tried, tried again, waits, tried after 15 min
            clock.at += timedelta(minutes=minutes)
            assert group_alerts(watch.scan(added(i, f"user{i}@contoso.com")))[f"user{i}@contoso.com"].score == 60
    warned = [r for r in caplog.records if "roles of the groups" in r.getMessage()]
    assert graph.role_reads() == 3 and len(warned) == 3                                # (said at each try)
    graph.roles[ROLE_LISTS[0]] = [holding("Global Administrator")]
    clock.at += timedelta(hours=1)
    assert group_alerts(watch.scan(added(9, "user9@contoso.com")))["user9@contoso.com"].score == 85
    assert watch.state.get("role_groups_failed") is None


NOW = datetime.now(timezone.utc).isoformat()
DAMAGED_COPIES = {
    "a role row that is no pair": {"at": NOW, "groups": {ROLE_GROUP: "Tier0 Admins"},
                                   "active": {ROLE_GROUP: ["Global Administrator"]}, "eligible": {}},
    "role rows that are no list": {"at": NOW, "groups": {ROLE_GROUP: "Tier0 Admins"}, "active": {ROLE_GROUP: 5},
                                   "eligible": {}},
    "eligibilities that are a list": {"at": NOW, "groups": {ROLE_GROUP: "Tier0 Admins"}, "active": {}, "eligible": []},
    "no groups": {"at": NOW, "active": {}, "eligible": {}},
    "no time": {"groups": {ROLE_GROUP: "Tier0 Admins"}, "active": {}, "eligible": {}},
    "a time that is none": {"at": "soon", "groups": {ROLE_GROUP: "Tier0 Admins"}, "active": {}, "eligible": {}},
    "a list": [],
}


@pytest.mark.parametrize("kept", DAMAGED_COPIES.values(), ids=DAMAGED_COPIES.keys())
def test_a_damaged_copy_of_the_role_groups_is_read_again(tmp_path, kept):
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = [holding("Global Administrator")]
    watch = Watch(tmp_path, graph)
    watch.state.set("role_groups", kept)
    f = group_alerts(watch.scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert f.fields["Roles of the group"] == "Global Administrator (active)" and graph.role_reads() == 1


def test_a_copy_dated_ahead_of_the_clock_is_read_again(tmp_path):
    # written while the PC's clock was ahead: "younger than its hours" for good - it is read again
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = [holding("Global Administrator")]
    watch = Watch(tmp_path, graph)
    ahead = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    watch.state.set("role_groups", {"at": ahead, "groups": {ROLE_GROUP: "Tier0 Admins"}, "active": {}, "eligible": {}})
    f = group_alerts(watch.scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert f.fields["Roles of the group"] == "Global Administrator (active)", f.fields["Roles of the group"]
    # ... and one that cannot be read again counts as read at a time not known: nothing is taken off for "no role"
    graph.role_groups = GraphError(503, "ServiceUnavailable", "Try again later.")
    watch = Watch(tmp_path / "b", graph)
    watch.state.set("role_groups", {"at": ahead, "groups": {ROLE_GROUP: "Tier0 Admins"}, "active": {}, "eligible": {}})
    f = group_alerts(watch.scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert f.score == 60 and f.fields["Roles of the group"] == "None when last read"


def test_the_points_add_up_to_the_score_for_known_automation_and_a_group_without_roles(tmp_path):
    # eligible member 50 - 25 - 30 and eligible owner 45 - 25 - 30 are below 0: what is taken off is cut to what is left
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: []}
    out = group_alerts(Watch(tmp_path, graph, automation_initiators=[ADMIN]).scan(*PIM_WAYS))
    assert {who: (f.score, sum(p for p, _ in f.factors)) for who, f in out.items()} == {
        "eve@contoso.com": (0, 0), "mallory@contoso.com": (5, 5), "oscar@contoso.com": (0, 0), "olga@contoso.com": (0, 0)}
    assert out["olga@contoso.com"].factors[1:] == [
        (-25, "Role-assignable only: a member holds no admin role until one is assigned to the group"),
        (-20, f"Known automation of the tenant ({ADMIN}) (cut from -30 to -20: no more was left to take off)")]


def test_the_advice_follows_the_way_in_and_what_the_group_holds(tmp_path):
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: [holding("Global Administrator")]}
    got = group_alerts(Watch(tmp_path, graph).scan(added(1, "eve@contoso.com"), *PIM_WAYS[2:]))
    eve = got["eve@contoso.com"]                    # a member, of a group only eligible for its role: no "at once"
    assert eve.factors[1][0] == 15 and eve.fields["Roles of the group"] == "Global Administrator (eligible)"
    assert "at once" not in eve.recommendation and "can activate them" in eve.recommendation
    for owner in ("oscar@contoso.com", "olga@contoso.com"):                     # an owner is no "new member"
        advice = got[owner].recommendation
        assert "new member" not in advice and "the owner decides who its members are" in advice, advice


def test_eligibilities_that_failed_for_a_passing_reason_are_asked_for_again(tmp_path):
    # a refusal (403, no Entra ID P2) is kept with the copy; a 503 is not known: read again at the next scan
    class FlakyEligibilities(Graph):
        def __init__(self):
            super().__init__()
            self.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: [holding("Global Administrator")]}
            self.failed = False

        def get_all(self, path, params=None, max_pages=None):
            if path == ROLE_LISTS[1] and not self.failed:
                self.failed = True
                raise GraphError(503, "ServiceUnavailable", "Try again later.")
            yield from super().get_all(path, params, max_pages)

    graph = FlakyEligibilities()
    watch = Watch(tmp_path, graph)
    assert group_alerts(watch.scan(added(1, "eve@contoso.com")))["eve@contoso.com"].score == 50   # (as not readable)
    f = group_alerts(watch.scan(added(2, "mallory@contoso.com")))["mallory@contoso.com"]
    assert f.score == 75, (f.score, f.fields["Roles of the group"])


def test_what_the_group_holds_is_said_once(tmp_path):
    f = group_alerts(Watch(tmp_path).scan(added(1, "anna@contoso.com")))["anna@contoso.com"]
    repeated = [text for _p, text in f.factors if text and text in f.summary and not text.startswith(f.fields["Member"])]
    assert not repeated, f"summary: {f.summary!r}; also a reason: {repeated}"
    assert "Exchange Administrator" in f.fields["Roles of the group"] and "Exchange Administrator" not in f.summary


def test_a_change_read_again_is_not_rated_anew_by_a_newer_copy(tmp_path):
    graph = Graph()
    watch, ac = Watch(tmp_path, graph), AlertCenter(Store(":memory:"))
    eve = added(1, "eve@contoso.com")
    alert = next(a for a in ac.ingest("directory_audit", watch.scan(eve)) if a.rule_id == "privileged_group")
    assert alert.score == 60
    ac.dismiss([alert.id])
    graph.roles[ROLE_LISTS[0]] = [holding("Global Administrator")]                    # given to the group later ...
    age(watch)
    again = watch.scan(eve, added(2, "mallory@contoso.com"))                           # ... the overlap reads eve again
    assert set(group_alerts(again)) == {"mallory@contoso.com"} and group_alerts(again)["mallory@contoso.com"].score == 85
    assert [a.title for a in ac.ingest("directory_audit", again)] == [group_alerts(again)["mallory@contoso.com"].title]
    assert ac.get(alert.id).status == "dismissed"


# ------------------------------------------------- the roles as Graph lists them: where and from when they are held
def test_a_role_given_for_an_applications_own_scope_is_no_role_for_the_whole_tenant(tmp_path):
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = [{"principalId": ROLE_GROUP, "roleDefinitionId": ROLES["Global Administrator"],
                                   "appScopeId": "dddddddd-0000-4000-8000-000000000001"}]
    f = group_alerts(Watch(tmp_path, graph).scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert (f.fields["Roles of the group"], f.score) == ("Global Administrator (active, scoped)", 60)
    # (read where Graph sends it - not asked for: Graph refuses the listing for it, test_role_listing_as_graph_accepts)
    assert "appScopeId" not in next(params["$select"] for path, params in graph.asked if path == ROLE_LISTS[0])


def test_a_role_given_for_the_tenant_wide_app_scope_is_held_for_the_whole_tenant(tmp_path):
    # (Graph: appScopeId "/" is the tenant-wide app scope)
    graph = Graph()
    graph.roles[ROLE_LISTS[0]] = [{"principalId": ROLE_GROUP, "roleDefinitionId": ROLES["Global Administrator"],
                                   "directoryScopeId": None, "appScopeId": "/"}]
    f = group_alerts(Watch(tmp_path, graph).scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert (f.fields["Roles of the group"], f.score) == ("Global Administrator (active)", 85)


def eligibility(role, **schedule):
    return {**holding(role), "status": schedule.pop("status", "Provisioned"),
            "scheduleInfo": {"startDateTime": schedule.get("start"),
                             "expiration": {"type": "afterDateTime" if schedule.get("end") else "noExpiration",
                                            "endDateTime": schedule.get("end")}}}


def test_an_eligibility_not_in_force_now_is_not_counted(tmp_path):
    now = datetime.now(timezone.utc)
    soon, past = (now + timedelta(days=30)).isoformat(), (now - timedelta(days=1)).isoformat()
    for name, rows in (("begins next month", [eligibility("Global Administrator", start=soon)]),
                       ("ended yesterday", [eligibility("Global Administrator", end=past)]),
                       ("waits for its approval", [eligibility("Global Administrator", status="PendingApproval")])):
        graph = Graph()
        graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: rows}
        f = group_alerts(Watch(tmp_path / name, graph).scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
        assert f.fields["Roles of the group"] == "None - role-assignable only", name
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: [eligibility("Global Administrator", start=past, end=soon)]}
    f = group_alerts(Watch(tmp_path / "now", graph).scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
    assert f.fields["Roles of the group"] == "Global Administrator (eligible)" and f.score == 75
    assert {"scheduleInfo", "status"} <= set(next(params["$select"] for path, params in graph.asked
                                                  if path == ROLE_LISTS[1]).split(","))


def test_a_role_is_known_by_its_template_id_whatever_the_tenant_calls_it(tmp_path):
    ga, exchange = "62e90394-69f5-4237-9190-012177145e10", "29232cdf-9323-42fd-ade2-1d097af3e4de"  # (Microsoft's ids)

    class Named(Graph):
        def get_all(self, path, params=None, max_pages=None):
            if path == "/v1.0/roleManagement/directory/roleDefinitions":
                self.asked.append((path, dict(params or {})))
                yield {"id": ga, "displayName": "Contoso Tenant Admins", "templateId": ga}
                yield {"id": "cccccccc-0000-4000-8000-0000000000f2", "displayName": "Global Administrator",
                       "templateId": exchange}
                return
            yield from super().get_all(path, params, max_pages)

    for role_id, score in ((ga, 85), ("cccccccc-0000-4000-8000-0000000000f2", 60)):
        graph = Named()
        graph.roles[ROLE_LISTS[0]] = [holding(role_id)]
        f = group_alerts(Watch(tmp_path / role_id, graph).scan(added(1, "eve@contoso.com")))["eve@contoso.com"]
        assert f.score == score, (role_id, f.fields["Roles of the group"], f.factors)


# ------------------------------------------------------------- F4: a password the account changed itself
def test_a_password_the_account_changed_itself_is_no_response(tmp_path):
    out = Watch(tmp_path).scan(
        entry(1, "Change user password", "eve@contoso.com", uid="id-eve", category="UserManagement",
              targets=[user("eve@contoso.com", "id-eve")]),
        entry(2, "Change user password", "ConnectSyncProvisioning_DC1", app=True, category="UserManagement",
              targets=[user("cy@contoso.com")]),
        entry(3, "Change user password", ADMIN, category="UserManagement", targets=[user("dan@contoso.com")]),
        entry(4, "Reset password (self-service)", "bea@contoso.com", category="UserManagement",
              targets=[user("bea@contoso.com")]))
    assert {f.subjects[0] for f in out if f.signal == "password_reset"} == {"cy@contoso.com", "dan@contoso.com",
                                                                             "bea@contoso.com"}


# ------------------------------------------------------- F5 / F6: counts over more than one scan
def key_read(i):
    return entry(i, "Read BitLocker key", "helpdesk@contoso.com", category="KeyManagement",
                 targets=[{"type": "Device", "id": f"dev{i}", "displayName": f"PC-{i}"}])


def test_device_secrets_are_counted_per_person_and_week_across_scans(tmp_path):
    watch = Watch(tmp_path)
    reads = [key_read(i) for i in range(12)]

    def bulk(out):
        f = next(f for f in out if f.rule_id == "sensitive_reads")
        return f.score, [r for _, r in f.factors if "device secrets" in r]

    assert bulk(watch.scan(*reads[:4])) == (20, [])
    assert bulk(watch.scan(*reads[2:8])) == (45, ["8 device secrets read by the same person in one week"])
    assert bulk(watch.scan(*reads[6:12])) == (45, ["12 device secrets read by the same person in one week"])
    assert bulk(watch.scan(*reads[10:12]))[1] == ["12 device secrets read by the same person in one week"]


def deleted(i, name):
    return entry(i, "Delete user", category="UserManagement",
                 targets=[{"type": "User", "id": f"u-{name}", "displayName": name, "userPrincipalName": f"{name}@contoso.com"}])


def test_deletions_are_counted_per_actor_and_day_across_scans(tmp_path):
    watch = Watch(tmp_path)
    gone = [deleted(i, f"user{i}") for i in range(12)]
    assert not [f for f in watch.scan(*gone[:4]) if f.rule_id == "mass_deletion"]
    second = next(f for f in watch.scan(*gone[2:8]) if f.rule_id == "mass_deletion")
    assert "8 users" in second.title and len(second.evidence) == 8
    third = next(f for f in watch.scan(*gone[6:12]) if f.rule_id == "mass_deletion")
    assert "12 users" in third.title and third.score == 50
    again = next(f for f in watch.scan(*gone[10:12]) if f.rule_id == "mass_deletion")
    assert "12 users" in again.title                                                    # read again: not twice


# ------------------------------------------------------- F7: the consent memory goes by the application, not its name
def grant(i, sp, name, permission="Mail.Read", day="2026-11-03"):
    props = [("AppRole.Value", permission), ("ServicePrincipal.ObjectID", sp), ("ServicePrincipal.DisplayName", name)]
    return entry(i, "Add app role assignment to service principal", category="ApplicationManagement", day=day,
                 targets=[{"id": GRAPH_SP, "type": "ServicePrincipal", "displayName": "Microsoft Graph",
                           "modifiedProperties": [{"displayName": k, "newValue": f'"{v}"'} for k, v in props]}])


def test_an_app_named_like_one_that_holds_a_permission_is_judged_as_new():
    granted: dict[str, str] = {}
    first = consent_findings([parse_consent(grant(1, SP_OLD, "Contoso CRM", day="2026-10-20"))], [], False, granted)
    assert not first[0].signal
    again = consent_findings([parse_consent(grant(2, SP_OLD, "Contoso CRM", day="2026-11-03"))], [], False, granted)
    assert again[0].signal == "app_consent"                                             # the same app: a re-grant
    lookalike = consent_findings([parse_consent(grant(3, SP_NEW, "Contoso CRM", day="2026-11-10"))], [], False, granted)
    assert not lookalike[0].signal and lookalike[0].score == 55
    assert not any("re-grant" in r for _, r in lookalike[0].factors)


def test_the_name_kept_by_an_earlier_version_is_moved_to_the_app_that_has_it_now(tmp_path):
    watch = Watch(tmp_path)
    watch.state.set("consent_granted", {"contoso crm|application|mail.read": "2026-10-01T09:00:00+00:00"})
    watch.graph.sps = {"contoso crm": [{"id": SP_OLD, "displayName": "Contoso CRM"}]}
    out = [f for f in watch.scan(grant(1, SP_OLD, "Contoso CRM")) if f.rule_id == "consent_grant"]
    assert out[0].signal == "app_consent"                                         # no sudden alert after the update
    assert list(watch.state.get("consent_granted")) == [f"id:{SP_OLD}|application|mail.read"]
    later = [f for f in watch.scan(grant(2, SP_NEW, "Contoso CRM", day="2026-11-04")) if f.rule_id == "consent_grant"]
    assert not later[0].signal                                                    # a look-alike made later: new


# ------------------------------------------------------- F8: groups inside an exclusion group
MFA_POLICY = {"id": "p1", "displayName": "Require MFA", "state": "enabled", "grantControls": {"builtInControls": ["mfa"]},
              "conditions": {"users": {"includeUsers": ["All"], "excludeGroups": [EXCLUDED]}}}


def test_a_group_inside_an_exclusion_group_is_watched_too(tmp_path):
    watch = Watch(tmp_path)
    watch.graph.policies = [MFA_POLICY]
    watch.graph.nested = {EXCLUDED: [{"@odata.type": "#microsoft.graph.group", "id": NESTED, "displayName": "Contractors"}]}
    groups = entra.ca_exclusion_groups(watch.graph)
    assert groups[NESTED]["via"] == "MFA exceptions" and groups[NESTED]["mfa"] and "via" not in groups[EXCLUDED]
    f = next(f for f in watch.scan(core_add(1, "eve@contoso.com", gid=NESTED, who=ADMIN, app=False))
             if f.rule_id == "mfa_exclusion_change")
    assert f.score == 80 and "inside MFA exceptions" in f.factors[0][1]


def test_an_exclusion_group_kept_without_whether_it_bypasses_mfa_is_read_again(tmp_path):
    # every version kept "mfa" with each group: one kept without it is damaged - read as "no", the add would be rated
    # as one to a group that MFA still covers (60). The list is let go and read again: 80
    watch = Watch(tmp_path)
    watch.graph.policies = [MFA_POLICY]
    watch.state.set("ca_exclusion_groups", {"at": datetime.now(timezone.utc).isoformat(), "nested": True,
                                            "groups": {EXCLUDED: {"name": "MFA exceptions", "policies": ["Require MFA"]}}})
    f = next(f for f in watch.scan(core_add(1, "eve@contoso.com", gid=EXCLUDED, who=ADMIN, app=False))
             if f.rule_id == "mfa_exclusion_change")
    assert f.score == 80 and watch.state.get("ca_exclusion_groups")["groups"][EXCLUDED]["mfa"] is True


# ------------------------------------------------------- F9: what a Conditional Access edit switched off
POLICY = {"id": "pol1", "displayName": "Require MFA", "state": "enabled",
          "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": [], "excludeGroups": ["g-breakglass"]},
                         "applications": {"includeApplications": ["All"], "excludeApplications": []}},
          "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}}


def ca_update(new, old=POLICY):
    text = lambda v: v if isinstance(v, str) else json.dumps(v)  # noqa: E731
    return entry(1, "Update conditional access policy", category="Policy", targets=[
        {"type": "Policy", "id": "pol1", "displayName": "Require MFA",
         "modifiedProperties": [{"displayName": "ConditionalAccessPolicy", "oldValue": text(old), "newValue": text(new)}]}])


def changed(**parts):
    policy = json.loads(json.dumps(POLICY))
    for path, value in parts.items():
        *where, last = path.split("__")
        node = policy
        for step in where:
            node = node[step]
        node[last] = value
    return policy


def test_a_conditional_access_edit_says_what_it_switched_off():
    score = lambda a: da.score_audit("conditional_access", a, [])  # noqa: E731
    assert score(ca_update(changed(displayName="Require MFA (all)")))[0] == 55            # harmless: as before
    off, factors = score(ca_update(changed(state="disabled")))
    assert off == 80 and any("switched off" in r for _, r in factors)
    report, factors = score(ca_update(changed(state="enabledForReportingButNotEnforced")))
    assert report == 80 and any("report-only" in r for _, r in factors)
    excluded, factors = score(ca_update(changed(conditions__users__excludeUsers=["id-eve"])))
    assert excluded == 65 and any("excludeUsers" in r for _, r in factors)
    weaker, factors = score(ca_update(changed(grantControls__builtInControls=[])))
    assert weaker == 75 and any("mfa" in r.lower() for _, r in factors)
    assert score(ca_update('{"id":"pol1","state":"disab'))[0] == 55                      # cut short: as before
    assert score(ca_update(changed(state="disabled"), old=None))[0] == 55                 # nothing to compare with


# ------------------------------------------------------- F10: permissions over PIM itself
def test_permissions_that_manage_pim_control_the_tenant():
    for permission in ("RoleAssignmentSchedule.ReadWrite.Directory", "RoleEligibilitySchedule.ReadWrite.Directory",
                       "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
                       "PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup", "PrivilegedAccess.ReadWrite.AzureADGroup"):
        assert classify_permissions("application", {permission})[0] == 75, permission


# ------------------------------------------------------- F12: what a page limit left unread
class PagedGraph(Graph):
    """Graph lists the audit log newest first; the page limit stops the first read before its oldest entries."""

    def __init__(self):
        super().__init__()
        self.older: list[dict] = []
        self.cut = True

    def get_pages(self, path, params=None, max_pages=None):
        params = dict(params or {})
        self.asked.append((path, params))
        flt = params.get("$filter", "")
        if "category eq" not in flt:
            return
        if "activityDateTime le" in flt:
            yield Page(self.older)
            return
        first, last = Page(self.batch[:2]), Page(self.batch[2:])
        last.cut = self.cut
        yield first
        yield last


def test_audit_entries_a_page_limit_left_unread_are_read_by_the_next_scan(tmp_path):
    now = datetime.now(timezone.utc)
    graph = PagedGraph()
    watch = Watch(tmp_path, graph)
    graph.batch = [entry(10 + i, "Update named location", at=now - timedelta(minutes=10 * i)) for i in range(4)]
    graph.older = [entry(20, "Add member to role", at=now - timedelta(hours=3),
                         targets=[role("Global Administrator"), user("evil@contoso.com")])]
    first = watch.scan(*graph.batch)
    assert not [f for f in first if f.rule_id == "role_assignment"]
    owed = watch.state.get("audit_backlog")
    assert len(owed) == 1 and datetime.fromisoformat(owed[0][1]) == datetime.fromisoformat(
        graph.batch[-1]["activityDateTime"].replace("Z", "+00:00")) + timedelta(seconds=1)
    graph.cut = False
    second = watch.scan(*graph.batch)
    assert [f.fields["Done to"] for f in second if f.rule_id == "role_assignment"] == ["evil@contoso.com"]
    assert any("activityDateTime le" in p.get("$filter", "") for _, p in graph.asked)
    assert not watch.state.get("audit_backlog")                                   # nothing owed any more
