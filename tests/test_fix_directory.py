"""Fixes of the 1.0.15 review, group "directory, scoring, links": the account directory survives a Conditional Access
read it may not make (n14), an unreadable break-glass group is told and read again (n16), a user-consent setting that
could not be read is no fact (n34), Microsoft's system actors are known by who owns the application - not by a name
any application can carry (n13), the colleague count is the one at the time of the sign-in (n12), and an address
found in what the tenant or a sign-in wrote is copied, never opened with one click (n33).

Made-up data only: contoso.com, documentation addresses, made-up GUIDs and AS numbers."""
import logging
import threading
from datetime import timedelta
from types import SimpleNamespace

from conftest import T0, make_signin

from radar import entra, linkify
from radar.app import App
from radar.config import ConfigManager
from radar.graph import GraphError
from radar.plugin_api import PluginContext, PluginState, Severity
from radar.plugin_manager import PluginManager
from radar.plugins.directory_audit import DirectoryAuditPlugin
from radar.plugins.signin_threats import SignInThreatsPlugin, rules
from radar.plugins.signin_threats import plugin as plugin_mod
from radar.plugins.signin_threats.accounts import read_missing, sync_directory
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from radar.ui.richtext import LinkHandler

from test_account_context import POLICIES, FakeGraph
from test_consent import consent


def _manager(tmp_path):
    cfg = ConfigManager(tmp_path / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: None, user_dir=tmp_path / "none",
                       stop_event=threading.Event())
    pm.discover()
    return cfg, pm


def _reads_from(monkeypatch, graph):
    """The account reads of the signin_threats plugin go to ``graph`` (the whole read and the read of what it lacks)."""
    monkeypatch.setattr(plugin_mod, "sync_directory", lambda g, now, groups: sync_directory(graph, now, groups))
    monkeypatch.setattr(plugin_mod, "read_missing", lambda g, directory: read_missing(graph, directory))


# ------------------------------------------------------------------ n14: no Conditional Access read, no directory
class ReportsReaderGraph(FakeGraph):
    """Everything readable but the Conditional Access policies (Graph answers 403, as for a Reports Reader)."""

    def get(self, path, params=None):
        if path == "/v1.0/identity/conditionalAccess/policies":
            raise GraphError(403, "AccessDenied", "You cannot perform the requested operation, required scopes are missing.")
        return super().get(path, params)


def test_the_accounts_are_kept_when_the_conditional_access_policies_may_not_be_read(tmp_path, monkeypatch):
    _cfg, pm = _manager(tmp_path)
    graph, syncs = ReportsReaderGraph(), []
    monkeypatch.setattr(plugin_mod, "sync_directory",
                        lambda g, now, groups: syncs.append(now) or sync_directory(graph, now, groups))
    p = SignInThreatsPlugin()
    contexts = [pm.build_context("signin_threats") for _ in range(6)]
    copies = [p._accounts(c, T0 + timedelta(minutes=10 * i)) for i, c in enumerate(contexts)]
    d = copies[-1]

    # the optional read failed: the accounts, their roles and their state are kept all the same
    assert d.accounts and d.synced_at == T0, "the directory just read was thrown away for an optional read"
    assert d.get("u-admin").roles == ["Global Administrator"]
    assert d.get("u-direct").enabled is False
    # ... and read once, not again with every scan
    assert len(syncs) == 1
    # nothing is said about MFA exclusions that could not be read
    assert not d.mfa_excluded() and not d.policies
    # a permission not given is no failure to tell with every scan (the connection check calls the read optional)
    assert not any(c.failing for c in contexts) and not p.refresh_error()


class FlakyGraph(FakeGraph):
    """The Conditional Access policies fail (503) while ``ca_down``; everything fails while ``down``. Counts the reads
    of every user (the biggest read of a directory sync) and of the policies."""

    def __init__(self):
        super().__init__()
        self.ca_down, self.down, self.user_reads, self.policy_reads = True, False, 0, 0

    def get(self, path, params=None):
        if path == "/v1.0/identity/conditionalAccess/policies":
            self.policy_reads += 1
            if self.ca_down or self.down:
                raise GraphError(503, "serviceUnavailable", "The service is temporarily unavailable.")
        return super().get(path, params)

    def get_all(self, path, params=None, max_pages=None):
        if self.down:
            raise GraphError(503, "serviceUnavailable", "The service is temporarily unavailable.")
        self.user_reads += path == "/v1.0/users"
        yield from super().get_all(path, params, max_pages)


def _no_full_stop_in_the_reason(note):
    return not note.rstrip(")").endswith(".") and ".;" not in note and ".:" not in note


def test_a_conditional_access_read_that_failed_otherwise_is_told_and_read_again(tmp_path, monkeypatch):
    _cfg, pm = _manager(tmp_path)
    graph = FlakyGraph()
    _reads_from(monkeypatch, graph)

    first, p = pm.build_context("signin_threats"), SignInThreatsPlugin()
    d = p._accounts(first, T0)
    assert d.get("u-admin").roles == ["Global Administrator"] and not d.mfa_excluded()  # the accounts are kept
    # failing once is no news: logged, read again by the next scan - not told as a check that "keeps failing", and not
    # held back as a scan that could not judge everything (its sign-ins are judged as usual)
    assert not first.failing and not first.incomplete
    assert "Conditional Access" in p.refresh_error()  # (a Refresh click asked for it: said at once)

    # the next scan - after a restart of RADAR as well - reads it again, and only it; failing again, it is told
    second, p = pm.build_context("signin_threats"), SignInThreatsPlugin()
    p._accounts(second, T0 + timedelta(minutes=10))
    notes = [n for n in second.failing if "Conditional Access" in n]
    assert notes and notes[0].split(" (")[0] == "the Conditional Access policies"  # (the same thing every time)
    assert _no_full_stop_in_the_reason(notes[0]), notes[0]
    assert (graph.user_reads, graph.policy_reads) == (1, 2), "the whole directory is read again for one part of it"

    # Microsoft not answering at all: the copy is used, and what it lacks is still said (the reminder stays)
    graph.down = True
    third = pm.build_context("signin_threats")
    p._accounts(third, T0 + timedelta(minutes=20))
    assert [n for n in third.failing if "Conditional Access" in n]

    graph.ca_down = graph.down = False
    fourth = pm.build_context("signin_threats")
    d = p._accounts(fourth, T0 + timedelta(minutes=30))
    assert d.get("u-scanner").mfa_excluded and d.policies and not fourth.failing  # put into the copy
    assert graph.user_reads == 1
    kept = p._accounts(pm.build_context("signin_threats"), T0 + timedelta(minutes=40))  # (the copy as saved)
    assert kept.get("u-scanner").mfa_excluded and kept.synced_at == T0
    assert graph.policy_reads == 4  # (all read: nothing again before its time)


def test_what_the_account_read_lacks_the_first_time_is_said_in_the_log(tmp_path, monkeypatch, caplog):
    # (not told as a check that keeps failing yet - but not passed over in silence either)
    _cfg, pm = _manager(tmp_path)
    _reads_from(monkeypatch, FlakyGraph())
    ctx = pm.build_context("signin_threats")
    with caplog.at_level(logging.WARNING, logger="radar.plugin.signin_threats"):
        SignInThreatsPlugin()._accounts(ctx, T0)
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Accounts: not read - ")]
    assert len(said) == 1 and said[0].startswith("Accounts: not read - the Conditional Access policies ("), said
    assert said[0].endswith("; the next scan reads it again") and not ctx.failing


def test_one_failed_read_is_not_told_as_a_check_that_keeps_failing(tmp_path, monkeypatch):
    """(The app tells ``ctx.failing`` as "a check keeps failing ... It did not get through in the last scans".)"""
    _cfg, pm = _manager(tmp_path)
    graph = FlakyGraph()
    _reads_from(monkeypatch, graph)
    p = SignInThreatsPlugin()
    once = pm.build_context("signin_threats")
    p._accounts(once, T0)               # Microsoft answers the Conditional Access read with 503 once
    graph.ca_down = False
    after = pm.build_context("signin_threats")
    d = p._accounts(after, T0 + timedelta(minutes=10))  # ... and then it works
    assert not once.failing and not after.failing, "one failure is told as a check that keeps failing"
    assert not once.incomplete  # (nor does it hold the scan's sign-ins back)
    assert d.get("u-scanner").mfa_excluded


GONE = "0b5e0e7e-0000-4000-8000-000000000404"  # a group excluded from MFA that no longer exists


class GoneGroupGraph(FakeGraph):
    """The all-user MFA policy excludes a group that is gone (Graph 404) before the one that is there."""

    def get(self, path, params=None):
        if path == "/v1.0/identity/conditionalAccess/policies":
            users = {**POLICIES[0]["conditions"]["users"], "excludeGroups": [GONE, "g-nomfa"]}
            return {"value": [{**POLICIES[0], "conditions": {"users": users}}, *POLICIES[1:]]}
        if GONE in path:
            raise GraphError(404, "Request_ResourceNotFound", f"Resource '{GONE}' does not exist.")
        return super().get(path, params)

    def get_all(self, path, params=None, max_pages=None):
        if GONE in path:
            raise GraphError(404, "Request_ResourceNotFound", f"Resource '{GONE}' does not exist.")
        yield from super().get_all(path, params, max_pages)


def test_one_unreadable_excluded_group_does_not_cost_the_other_exclusions(tmp_path, monkeypatch):
    ex = entra.mfa_exclusions(GoneGroupGraph())
    assert {"u-scanner", "u-joan", "u-direct"} <= set(ex["users"]), "one group that is gone cost every exclusion"
    assert ex["phishing_resistant_users"] == ["u-admin"] and list(ex["unread_groups"]) == [GONE]

    _cfg, pm = _manager(tmp_path)
    _reads_from(monkeypatch, GoneGroupGraph())
    ctx = pm.build_context("signin_threats")
    d = SignInThreatsPlugin()._accounts(ctx, T0)
    assert d.get("u-scanner").mfa_excluded and d.get("u-direct").mfa_excluded
    # a group that does not exist does not come back by itself: said at once, and plainly
    assert [n.split(" (")[0] for n in ctx.failing] == [f"the group {GONE} excluded from MFA"]
    assert "does not exist" in ctx.failing[0] and _no_full_stop_in_the_reason(ctx.failing[0]), ctx.failing


class Counting:
    """Counts the reads of every user in the tenant (the biggest read of a directory sync)."""

    def __init__(self, graph):
        self.graph, self.user_reads = graph, 0

    def get(self, path, params=None):
        return self.graph.get(path, params)

    def get_all(self, path, params=None, max_pages=None):
        self.user_reads += path == "/v1.0/users"
        yield from self.graph.get_all(path, params, max_pages)


class TypoGroupGraph(FakeGraph):
    """A tenant whose settings name a break-glass group that does not exist (a typo): Graph answers 404."""

    def get_all(self, path, params=None, max_pages=None):
        if GROUP in path:
            raise GraphError(404, "Request_ResourceNotFound", f"Resource '{GROUP}' does not exist.")
        yield from super().get_all(path, params, max_pages)


def _hour_of_scans(tmp_path, monkeypatch, graph, groups=()):
    """Six scans, ten minutes apart (default_interval_minutes): how often every user was read, and the scans."""
    cfg, pm = _manager(tmp_path)
    if groups:
        cfg.set("plugins", "signin_threats", "settings", "breakglass_groups", value=list(groups))
    counting = Counting(graph)
    _reads_from(monkeypatch, counting)
    p, scans = SignInThreatsPlugin(), [pm.build_context("signin_threats") for _ in range(6)]
    for i, ctx in enumerate(scans):
        p._accounts(ctx, T0 + timedelta(minutes=10 * i))
    return counting.user_reads, scans


def test_a_deleted_group_still_excluded_from_mfa_costs_no_full_directory_read_per_scan(tmp_path, monkeypatch):
    reads, scans = _hour_of_scans(tmp_path, monkeypatch, GoneGroupGraph())
    assert reads == 1, f"the whole directory was read {reads} times in one hour - with every scan"
    assert all([n.split(" (")[0] for n in c.failing] == [f"the group {GONE} excluded from MFA"] for c in scans)


def test_a_mistyped_break_glass_group_costs_no_full_directory_read_per_scan(tmp_path, monkeypatch):
    reads, scans = _hour_of_scans(tmp_path, monkeypatch, TypoGroupGraph(), groups=[GROUP])
    assert reads == 1, f"the whole directory was read {reads} times in one hour - with every scan"
    assert all(len(c.failing) == 1 and c.failing[0].startswith(f"the break-glass group {GROUP} (it does not exist")
               for c in scans), [c.failing for c in scans]


# ------------------------------------------------------------------ n16: a break-glass group that cannot be read
GROUP = "7d1c2b3a-0000-4000-8000-00000000bead"
BG_USER = "5f4e3d2c-1111-4222-8333-000000000b61"


class BreakGlassGraph:
    """A tenant with one emergency account in GROUP; reading the group's members fails (503) until ``fail`` is off."""

    def __init__(self):
        self.fail, self.asked_group, self.user_reads = True, 0, 0

    def get(self, path, params=None):
        if path == "/v1.0/identity/conditionalAccess/policies":
            return {"value": []}
        raise AssertionError(path)

    def get_all(self, path, params=None, max_pages=None):
        if path == f"/v1.0/groups/{GROUP}/transitiveMembers":
            self.asked_group += 1
            if self.fail:
                raise GraphError(503, "serviceUnavailable", "The service is temporarily unavailable.")
            yield {"@odata.type": "#microsoft.graph.user", "id": BG_USER}
            return
        if path == "/v1.0/users":
            self.user_reads += 1
            yield {"id": BG_USER, "userPrincipalName": "emergency-01@contoso.com", "displayName": "Emergency 01",
                   "accountEnabled": True}
            return
        yield from ()


def test_an_unreadable_break_glass_group_is_told_and_read_again_at_the_next_scan(tmp_path, monkeypatch):
    cfg, pm = _manager(tmp_path)
    cfg.set("plugins", "signin_threats", "settings", "breakglass_groups", value=[GROUP])
    graph = BreakGlassGraph()
    _reads_from(monkeypatch, graph)
    p = SignInThreatsPlugin()

    first = pm.build_context("signin_threats")
    d = p._accounts(first, T0)
    assert not d.get(BG_USER).breakglass  # (not known: the group could not be read)
    assert not first.failing and not first.incomplete  # (failing once: logged, read again by the next scan)

    second = pm.build_context("signin_threats")
    p._accounts(second, T0 + timedelta(minutes=10))
    assert graph.asked_group == 2, "the group is not read again at the next scan (the copy took it as read)"
    # failing again: the user is told - the "a check keeps failing" reminder, gone again once it works
    assert any(GROUP in note for note in second.failing), \
        f"a configured break-glass group could not be read and nobody is told: {second.failing}"
    # (what the problem is - the words before the reason - is the same whatever went wrong: one reminder, not a new
    # one with every error text)
    assert [n.split(" (")[0] for n in second.failing] == [f"the break-glass group {GROUP}"]
    assert _no_full_stop_in_the_reason(second.failing[0]), second.failing

    graph.fail = False
    third = pm.build_context("signin_threats")
    d = p._accounts(third, T0 + timedelta(minutes=20))
    assert d.get(BG_USER).breakglass and not [n for n in third.failing if GROUP in n]
    assert graph.user_reads == 1  # (only the group was read again, and put into the copy)


def test_a_sign_in_of_the_member_is_a_break_glass_alert_once_the_group_is_read(tmp_path, monkeypatch, history):
    """(The proof's end: with the group read at the next scan, the member's sign-in is what DETECTION.md promises.)"""
    cfg, pm = _manager(tmp_path)
    cfg.set("plugins", "signin_threats", "settings", "breakglass_groups", value=[GROUP])
    graph = BreakGlassGraph()
    _reads_from(monkeypatch, graph)
    p = SignInThreatsPlugin()
    p._accounts(pm.build_context("signin_threats"), T0)          # the group could not be read
    graph.fail = False                                             # the next scan reads it
    c = pm.build_context("signin_threats")
    later = p._accounts(c, T0 + timedelta(minutes=10))
    s = make_signin(120, user_id=BG_USER, upn="emergency-01@contoso.com", ip="198.51.100.80")
    history.add([s])
    found = rules.account_state(RuleContext.build([s], history, dict(c.settings), T0 + timedelta(hours=3),
                                                  accounts=later))
    assert [f for f in found if f.severity == Severity.HIGH], "a sign-in of a break-glass account raised no alert"


# ------------------------------------------------------------------ n34: the user-consent setting not readable
def _meeting_notes_consent(tmp_path, policy):
    """A non-admin's consent to an app asking only to sign the user in; ``policy``: the authorization policy, or the
    error reading it raises."""
    events = [consent(1, "bob@contoso.com", "Meeting Notes", "User.Read openid profile", admin=False, sp="sp-notes")]

    class Graph:
        def get_all(self, path, params=None, max_pages=None):
            yield from events

        def get(self, path, params=None):
            if "authorizationPolicy" in path:
                if isinstance(policy, Exception):
                    raise policy
                return policy
            raise RuntimeError(path)

    pm = PluginManager(ConfigManager(tmp_path / "config.json"), Store(":memory:"), graph_factory=Graph,
                       user_dir=tmp_path / "none", stop_event=threading.Event())
    pm.discover()
    return next(f for f in pm.run("directory_audit")
                if f.rule_id == "consent_grant" and f.fields.get("App") == "Meeting Notes")


def test_a_consent_setting_that_could_not_be_read_is_not_stated_as_disabled(tmp_path):
    def texts(f):
        return " | ".join(t for _p, t in f.factors)

    # control: read, and user consent is switched off - a user's consent is then a High alert, rightly
    off = _meeting_notes_consent(tmp_path / "off", {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": []}})
    assert off.severity == Severity.HIGH and "user consent is disabled" in texts(off)

    unknown = _meeting_notes_consent(tmp_path / "unknown", GraphError(
        403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation."))
    assert "disabled" not in texts(unknown), f"a setting RADAR could not read is stated as a fact: {unknown.factors}"
    assert unknown.severity < Severity.HIGH, f"a harmless consent is a High alert on a guess: {unknown.score}"
    assert "could not" in texts(unknown).lower(), "the alert does not say that the setting is not known"


# ------------------------------------------------------------------ n13: Microsoft's system actors by owner tenant
TENANT = "0c0ffee0-0000-4000-8000-00000000c0de"          # this (made-up) tenant
MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"       # Microsoft's services tenant (Microsoft Learn)
ROLE_GROUP = "aaaaaaaa-0000-4000-8000-0000000000f1"


def _by_app(name, sp=None, app_id=None):
    app = {"displayName": name}
    if sp or app_id:
        app.update(appId=app_id, servicePrincipalId=sp, servicePrincipalName=None)
    return {"app": app, "user": None}


def _made_global_admin(i, by, upn="helpdesk.temp@contoso.com"):
    return {"id": f"a{i}", "activityDateTime": f"2026-11-03T10:{i:02d}:00Z", "activityDisplayName": "Add member to role",
            "category": "RoleManagement", "result": "success", "correlationId": f"c{i}", "initiatedBy": by,
            "targetResources": [{"id": f"t{i}", "type": "User", "userPrincipalName": upn,
                                 "modifiedProperties": [{"displayName": "Role.DisplayName",
                                                         "newValue": '"Global Administrator"'}]}]}


def _added_to_role_group(i, by, upn="helpdesk.temp@contoso.com"):
    return {"id": f"g{i}", "activityDateTime": f"2026-11-03T11:{i:02d}:00Z", "activityDisplayName": "Add member to group",
            "category": "GroupManagement", "result": "success", "correlationId": f"cg{i}", "initiatedBy": by,
            "targetResources": [{"id": f"u{i}", "type": "User", "userPrincipalName": upn, "modifiedProperties": []},
                                {"id": ROLE_GROUP, "type": "Group", "displayName": "Tier0 Admins",
                                 "modifiedProperties": []}]}


GLOBAL_ADMIN = "aaaaaaaa-0000-4000-8000-0000000000f2"   # (a made-up id of the role)


class AuditGraph:
    """The audit log, one group that can hold admin roles - Global Administrator is assigned to it, its eligibilities
    are not readable (as for the Azure CLI's sign-in) -, and the service principals of the tenant: ``owners`` maps a
    service principal id (or an app id) to the tenant that owns the application - or to the error reading it raises
    (an id not in it: Graph 404, no such service principal). ``roles``: the error reading the role assignments raises
    (None: they are read)."""

    def __init__(self, owners, roles: Exception | None = None):
        self.owners, self.batch, self.asked, self.roles, self.role_reads = owners, [], [], roles, 0

    def get_all(self, path, params=None, max_pages=None):
        flt = dict(params or {}).get("$filter", "")
        if path == "/v1.0/auditLogs/directoryAudits" and "category eq" in flt:
            yield from self.batch
        elif path == "/v1.0/groups" and "isAssignableToRole" in flt:
            yield {"id": ROLE_GROUP, "displayName": "Tier0 Admins"}
        elif path == "/v1.0/roleManagement/directory/roleDefinitions":
            yield {"id": GLOBAL_ADMIN, "displayName": "Global Administrator", "templateId": GLOBAL_ADMIN}
        elif path == "/v1.0/roleManagement/directory/roleAssignments":
            self.role_reads += 1
            if self.roles:
                raise self.roles
            yield {"principalId": ROLE_GROUP, "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"}
        elif path == "/v1.0/roleManagement/directory/roleEligibilitySchedules":
            raise GraphError(403, "Forbidden", "Insufficient privileges to complete the operation.")

    def get(self, path, params=None):
        if path == "/v1.0/identity/conditionalAccess/policies":
            return {"value": []}
        if path.startswith("/v1.0/servicePrincipals"):
            self.asked.append(path)
            key = path.split("'")[1] if "(appId=" in path else path.rsplit("/", 1)[-1]
            owner = self.owners.get(key)
            if isinstance(owner, Exception):
                raise owner
            if owner is None:
                raise GraphError(404, "Request_ResourceNotFound", f"Resource '{key}' does not exist.")
            return {"id": key, "appOwnerOrganizationId": owner, "servicePrincipalType": "Application"}
        raise GraphError(404, "Request_ResourceNotFound", path)


class Watch:
    """The audit watch with its state kept from one scan to the next, as in the app."""

    def __init__(self, tmp_path, graph):
        self.plugin, self.store, self.graph = DirectoryAuditPlugin(), Store(":memory:"), graph
        self.settings = {**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False}
        self.rules = frozenset(r.id for r in DirectoryAuditPlugin.rules if r.default_enabled)
        self.dir = tmp_path / "directory_audit"
        self.dir.mkdir(parents=True, exist_ok=True)

    def scan(self, *entries):
        self.graph.batch = list(entries)
        ctx = PluginContext(plugin_id="directory_audit", graph=self.graph, settings=self.settings,
                            enabled_rules=self.rules, state=PluginState(self.store, "directory_audit"),
                            data_dir=self.dir, log=logging.getLogger("test"))
        return self.plugin.run(ctx)


def _roles(findings):
    return [f for f in findings if f.rule_id == "role_assignment" and "Global Administrator" in f.title]


SP_PIM = "eeeeeeee-1111-4111-8111-0000000000a1"      # Microsoft's PIM in this tenant
SP_SYNC = "eeeeeeee-1111-4111-8111-0000000000a2"     # the tenant's own app "Intune Device Sync"
SP_NAMED = "eeeeeeee-1111-4111-8111-0000000000a3"    # the tenant's own app, named "MS-PIM"
SP_UNREAD = "eeeeeeee-1111-4111-8111-0000000000a4"   # its owner cannot be read now (throttled)
SP_GONE = "eeeeeeee-1111-4111-8111-0000000000a5"     # no longer there (deleted after use)
SP_EXO = "eeeeeeee-1111-4111-8111-0000000000a6"      # an application of Microsoft's that is not on the system list


def test_an_app_of_the_tenant_named_like_a_microsoft_service_is_judged(tmp_path):
    graph = AuditGraph({SP_PIM: MICROSOFT, SP_SYNC: TENANT, SP_EXO: MICROSOFT})
    watch = Watch(tmp_path, graph)
    # controls: Microsoft's own PIM carrying out an assignment, and a system actor that names no application at all
    assert not _roles(watch.scan(_made_global_admin(1, _by_app("MS-PIM", SP_PIM))))
    assert not _roles(watch.scan(_made_global_admin(2, _by_app("Microsoft Approval Management"))))
    # ... and an application of Microsoft's that is no mere system actor is judged as before (Microsoft's Assist API
    # giving its support engineers a role is such a one: the support-case check needs to see it)
    assert _roles(watch.scan(_made_global_admin(6, _by_app("Office 365 Exchange Online", SP_EXO))))

    found = _roles(watch.scan(_made_global_admin(3, _by_app("Intune Device Sync", SP_SYNC, "eeeeeeee-2222-4222-8222-0000000000a2"))))
    assert found and found[0].severity == Severity.HIGH, \
        "a Global Administrator made by the tenant's own app is dropped because the app's name starts with 'Intune'"
    # the owner of an application never changes: read once, not with every entry or scan
    watch.scan(_made_global_admin(4, _by_app("Intune Device Sync", SP_SYNC)), _made_global_admin(5, _by_app("MS-PIM", SP_PIM)))
    assert len([p for p in graph.asked if SP_SYNC in p]) <= 1 and len([p for p in graph.asked if SP_PIM in p]) <= 1


def test_an_app_of_the_tenant_called_exactly_ms_pim_is_judged(tmp_path):
    watch = Watch(tmp_path, AuditGraph({SP_NAMED: TENANT}))
    found = _roles(watch.scan(_made_global_admin(1, _by_app("MS-PIM", SP_NAMED))))
    assert found and found[0].severity == Severity.HIGH, "a display name any application can carry hides its entries"


def test_an_app_whose_owner_cannot_be_read_is_not_hidden(tmp_path):
    graph = AuditGraph({SP_UNREAD: GraphError(429, "TooManyRequests", "Too many requests.")})
    watch = Watch(tmp_path, graph)
    throttled = _roles(watch.scan(_made_global_admin(1, _by_app("Microsoft Intune Sync", SP_UNREAD))))
    deleted = _roles(watch.scan(_made_global_admin(2, _by_app("Device Registration Service", SP_GONE))))
    assert throttled, "an entry is hidden because the owner of its application could not be read"
    assert deleted, "an entry is hidden because its application is gone (deleted after use)"


def test_an_app_of_the_tenant_named_like_pim_adding_to_a_role_group_is_judged(tmp_path):
    """(The same cause one step earlier: PIM's own "Add member to group" is left out of the role-group check - by
    the name "MS-PIM".)"""
    watch = Watch(tmp_path, AuditGraph({SP_PIM: MICROSOFT, SP_NAMED: TENANT}))
    assert not [f for f in watch.scan(_added_to_role_group(1, _by_app("MS-PIM", SP_PIM)))   # control: PIM itself
                if f.rule_id == "privileged_group"]
    found = [f for f in watch.scan(_added_to_role_group(2, _by_app("MS-PIM", SP_NAMED))) if f.rule_id == "privileged_group"]
    assert found, "a member added to a group that holds admin roles by an app that only NAMES itself MS-PIM is dropped"
    assert found[0].fields["Roles of the group"] == "Global Administrator (active); eligible roles not readable"
    assert found[0].score == 85 and found[0].severity == Severity.HIGH


def test_roles_of_a_role_group_that_cannot_be_read_leave_the_alert_as_it_was(tmp_path):
    graph = AuditGraph({}, roles=GraphError(429, "TooManyRequests", "Too many requests."))
    watch = Watch(tmp_path, graph)
    found = [f for f in watch.scan(_added_to_role_group(1, _by_user("helpdesk.admin@contoso.com")))
             if f.rule_id == "privileged_group"]
    assert len(found) == 1 and found[0].score == 60 and found[0].severity == Severity.MEDIUM, \
        "a group whose roles cannot be read is rated other than before"
    assert found[0].fields["Roles of the group"] == "Could not be read"
    assert "could not be read" in found[0].summary
    assert (0, "Not rated by what the group holds: its roles could not be read") in found[0].factors
    # a passing failure (throttled): the next scan with a group change asks again - and reads them
    graph.roles = None
    again = [f for f in watch.scan(_added_to_role_group(2, _by_user("helpdesk.admin@contoso.com")))
             if f.rule_id == "privileged_group"]
    assert graph.role_reads == 2 and again[0].score == 85


def _group_update(i, by):
    return {"id": f"x{i}", "activityDateTime": f"2026-11-03T12:{i // 60:02d}:{i % 60:02d}Z",
            "activityDisplayName": "Update group", "category": "GroupManagement", "result": "success",
            "correlationId": f"cx{i}", "initiatedBy": by,
            "targetResources": [{"id": f"grp{i}", "type": "Group", "displayName": f"Team {i}", "modifiedProperties": []}]}


def test_an_owner_that_cannot_be_read_is_asked_for_once_a_scan(tmp_path):
    """(A busy Microsoft service whose service principal cannot be read: one request a scan, not one per entry - each
    retried with Graph's pauses when throttled.)"""
    graph = AuditGraph({})  # SP_GONE is not there: Graph answers 404 for it
    watch = Watch(tmp_path, graph)
    by = _by_app("Microsoft Substrate Management", SP_GONE)
    watch.scan(*[_group_update(i, by) for i in range(300)])
    assert len([p for p in graph.asked if SP_GONE in p]) == 1, "one request to Graph per entry of one application"
    watch.scan(*[_group_update(i, by) for i in range(300, 310)])  # not kept: the next scan asks once more
    assert len([p for p in graph.asked if SP_GONE in p]) == 2


def _by_user(upn):
    return {"user": {"id": "aaaaaaaa-0000-4000-8000-0000000000c1", "userPrincipalName": upn, "ipAddress": "203.0.113.40",
                     "displayName": None}, "app": None}


def test_an_account_named_like_a_system_actor_is_judged(tmp_path):
    """Whoever creates an account chooses its name - "connectsyncprovisioning_*" matches a user principal name too."""
    watch = Watch(tmp_path, AuditGraph({}))
    assert _roles(watch.scan(_made_global_admin(1, _by_user("helpdesk.admin@contoso.com"))))  # control
    found = _roles(watch.scan(_made_global_admin(2, _by_user("connectsyncprovisioning_server1_0001@contoso.com"))))
    assert found, "a Global Administrator made by an account whose UPN starts with 'ConnectSyncProvisioning_' is dropped"
    found = _roles(watch.scan(_made_global_admin(3, _by_user("ms-pim@contoso.com"))))
    assert found


def _pim_with(user):
    """MS-PIM - Microsoft's application - as Microsoft logs it: with a user object next to it that names no one."""
    return {"app": {"displayName": "MS-PIM", "appId": None, "servicePrincipalId": SP_PIM, "servicePrincipalName": None},
            "user": user}


def test_ms_pim_with_a_user_object_that_names_no_sign_in_name_is_still_left_out(tmp_path):
    watch = Watch(tmp_path, AuditGraph({SP_PIM: MICROSOFT}))
    for i, user in enumerate(({"id": "aaaaaaaa-0000-4000-8000-0000000000d1", "userPrincipalName": None,
                               "displayName": None, "ipAddress": None},
                              {"id": None, "userPrincipalName": None, "displayName": "MS-PIM", "ipAddress": None}), 1):
        # the system filter: PIM carrying out a role assignment it logged itself, with the admin who made it
        assert not _roles(watch.scan(_made_global_admin(i, _pim_with(user)))), user
        # the role-group check: PIM's own "Add member to group"
        assert not [f for f in watch.scan(_added_to_role_group(i, _pim_with(user))) if f.rule_id == "privileged_group"], user


def test_an_entry_that_names_a_users_sign_in_name_is_that_users(tmp_path):
    """A sign-in name on the list is judged on both paths - also with Microsoft's PIM application in the same entry:
    the entry names who acted (as everywhere else in the audit watch)."""
    watch = Watch(tmp_path, AuditGraph({SP_PIM: MICROSOFT}))
    assert _roles(watch.scan(_made_global_admin(1, _by_user("ms-pim@contoso.com"))))
    assert [f for f in watch.scan(_added_to_role_group(2, _by_user("ms-pim@contoso.com"))) if f.rule_id == "privileged_group"]
    both = _pim_with({"id": "aaaaaaaa-0000-4000-8000-0000000000d2", "userPrincipalName": "helpdesk.admin@contoso.com",
                      "displayName": "Helpdesk Admin", "ipAddress": "203.0.113.41"})
    assert _roles(watch.scan(_made_global_admin(3, both)))


def test_system_actors_that_name_no_application_id_are_still_left_out(tmp_path):
    """Microsoft logs some of its services by name only - no application id, no user (Cloud Sync, the verified domain
    change): those are still recognised by the name, also with an empty user next to them."""
    watch = Watch(tmp_path, AuditGraph({}))
    empty_user = {"id": None, "userPrincipalName": None, "displayName": None, "ipAddress": None}
    for i, name in enumerate(("Azure AD Cloud Sync", "Microsoft Azure AD verified domain change",
                              "Microsoft Azure AD Internal - JIT Provisioning"), 1):
        assert not _roles(watch.scan(_made_global_admin(i, _by_app(name)))), name
        bare = {"app": {"displayName": name, "appId": None, "servicePrincipalId": None, "servicePrincipalName": None},
                "user": empty_user}
        assert not _roles(watch.scan(_made_global_admin(10 + i, bare))), name


# ------------------------------------------------------------------ n12: colleagues on the network at that time
N = 64999  # the attacker's network: an ordinary provider nobody here had used


def _backlog(history):
    base = []
    for who, uid in (("victim", "uV"), ("bob", "uB"), ("carol", "uC"), ("dave", "uD")):
        for k in range(8):  # weeks of their own use at home
            base.append(make_signin(-60 * 24 * (k + 2), user_id=uid, upn=f"{who}@contoso.com", ip=f"198.51.100.{10 + k}",
                                    asn=64500, country="CA", device_id=f"dev-{uid}", os="Windows 10", browser="Edge 120"))
    history.add(base)
    new = [
        # 10:00 the attacker signs in as the victim from N - nobody in the tenant has used N yet
        make_signin(0, user_id="uV", upn="victim@contoso.com", ip="203.0.113.66", asn=N, country="FR", city="Paris",
                    lat=48.85, lon=2.35, os="Windows 10", browser="Chrome 119"),
        # 12:00 - 13:00 then as three colleagues, from the same network
        *[make_signin(120 + 30 * i, user_id=uid, upn=f"{who}@contoso.com", ip=f"203.0.113.{70 + i}", asn=N,
                      country="FR", city="Paris", lat=48.85, lon=2.35, os="Windows 10", browser="Chrome 119")
          for i, (who, uid) in enumerate((("bob", "uB"), ("carol", "uC"), ("dave", "uD")))],
        # 18:00 the victim again from N; Entra rates this one medium risk
        make_signin(480, user_id="uV", upn="victim@contoso.com", ip="203.0.113.67", asn=N, country="FR", city="Paris",
                    lat=48.85, lon=2.35, os="Windows 10", browser="Chrome 119", risk_during="medium"),
    ]
    history.add(new, unjudged=True)
    return history.pending()[1]


def test_the_colleague_count_is_the_one_at_the_time_of_the_sign_in(history):
    new = _backlog(history)
    now = T0 + timedelta(hours=10)
    assert history.asn_user_count(N, new[0].created, "uV") == 0  # at 10:00 nobody else had used N

    def victims_new_country(rc):
        return next(f for f in rules.new_country(rc) if f.key.startswith("country|uV|FR"))

    def net_line(f):
        return [(p, t) for p, t in f.factors if f"AS{N}" in t and ("colleagues" in t or "never seen" in t)]

    alone = victims_new_country(RuleContext.build(new, history, {}, now))  # new_country asks first
    rc = RuleContext.build(new, history, {}, now)
    rules.risky_signin(rc)  # the first check of a scan (RULES order) assesses the 18:00 sign-in first
    in_a_scan = victims_new_country(rc)
    assert net_line(alone) and "never seen" in net_line(alone)[0][1]
    assert net_line(in_a_scan) == net_line(alone) and in_a_scan.score == alone.score, \
        f"the 10:00 sign-in is judged with colleagues who used the network only after it: {net_line(in_a_scan)}"


# ------------------------------------------------------------------ n33: addresses in what others wrote
def _clicks():
    """What a click and the right-click menu of a link do, as in a detail window - without a window: the browser is
    a list, the clipboard a string."""
    opened, clipboard = [], []
    app = SimpleNamespace(open_link=opened.append)
    app.entity_action = lambda entity, action, **kw: App.entity_action(app, entity, action, **kw)
    widget = SimpleNamespace(clipboard_clear=clipboard.clear, clipboard_append=clipboard.append)
    links = LinkHandler(app, widget, SimpleNamespace(show=lambda *a, **k: None))
    return links, opened, clipboard


def test_an_address_in_what_the_tenant_or_a_sign_in_wrote_is_copied_not_opened():
    links, opened, clipboard = _clicks()
    # control: a link RADAR builds itself still opens with one click (the IP address' reputation page)
    ip = linkify.find_entities("203.0.113.50", "IP address")[0]
    links.default(ip)
    assert opened == ["https://www.abuseipdb.com/check/203.0.113.50"]
    opened.clear()

    samples = {  # (field, text): chosen by whoever wrote the client's name - or set the reply address
        ("User agent", "Mozilla/5.0 (Windows NT 10.0) (+https://login.microsoftonline.com.verify-session.example/s)"):
            "https://login.microsoftonline.com.verify-session.example/s",
        ("Reply address", "https://aka-ms.example/consent"): "https://aka-ms.example/consent",
        ("", "Not encrypted (http://) to another machine: http://198.51.100.7/callback"): "http://198.51.100.7/callback",
    }
    for (field, text), address in samples.items():
        urls = [e for e in linkify.find_entities(text, field) if e.kind == "url"]
        assert [e.value for e in urls] == [address]  # still found whole: a click on it copies it
        clipboard.clear()
        links.default(urls[0])                                   # the click
        for _label, item in links.entity_items(urls[0]):         # and everything the right-click menu offers
            item()
        assert not opened, f"{field or 'a factor'}: one click opens an address someone else chose: {opened}"
        assert clipboard == [address], f"{field or 'a factor'}: the address cannot be copied"


def test_a_web_address_in_a_name_keeps_the_names_entra_link():
    """An application or a device can be named with a web address in it: the name is still the name - its link opens
    the object in Entra, and the address in it is opened by nobody."""
    samples = {
        ("App", "Contoso Sync https://aka-ms.example/consent, Fabrikam Portal"):
            [("app", "Contoso Sync https://aka-ms.example/consent"), ("app", "Fabrikam Portal")],
        ("Device", "LT-0042 http://203.0.113.9/update"): [("device", "LT-0042 http://203.0.113.9/update")],
    }
    for (field, text), names in samples.items():
        found = linkify.find_entities(text, field)
        assert [(e.kind, e.value) for e in found] == names, f"{field}: the address took the name's link away: {found}"
        for e in found:
            assert linkify.actions(e)[0][1] == e.kind  # (the click: the object in Entra)
            assert not [a for _l, a in linkify.actions(e) if "example" in linkify.static_url(e, a)]
