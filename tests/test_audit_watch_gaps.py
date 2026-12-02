"""What a review of the audit watch found missing: a dismissed alert that swallowed the next decision of the same
admin, PIM for Groups, a password change that earned a "password reset", counts that forgot earlier scans, a consent
memory keyed by an app's name, groups nested in exclusion groups, Conditional Access edits that switch protection
off, and audit entries that a page limit left unread."""
import json
import logging
from datetime import datetime, timedelta, timezone

from radar import entra
from radar.alerts import AlertCenter
from radar.graph import Page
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


class Graph:
    """Microsoft Graph as the audit watch asks it: the audit log, role-assignable groups, policies, nested groups,
    service principals by name."""

    def __init__(self):
        self.batch: list[dict] = []
        self.asked: list[tuple[str, dict]] = []
        self.policies: list[dict] = []
        self.nested: dict[str, list[dict]] = {}
        self.sps: dict[str, list[dict]] = {}

    def get_all(self, path, params=None, max_pages=None):
        params = dict(params or {})
        self.asked.append((path, params))
        flt = params.get("$filter", "")
        if path == "/v1.0/groups":
            yield {"id": ROLE_GROUP, "displayName": GROUP_NAMES[ROLE_GROUP]}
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
