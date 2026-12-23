"""Directory audit watch: what is filtered out (PIM lifecycle, system actors, automation) and what is scored - and its
number settings, none of which ends a scan."""
import json
import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from radar.config import ConfigManager
from radar.plugin_api import PluginContext, PluginState, Severity
from radar.plugin_manager import PluginManager
from radar.plugins import directory_audit as da
from radar.plugins.directory_audit import DirectoryAuditPlugin
from radar.plugins.signin_threats.setting import MOST
from radar.store import Store

from test_audit_watch_gaps import ADMIN, Graph as AuditGraph, Watch, added, deleted, entry, user


def audit(i, activity, who, role="", app=False, target_upn="", day="2026-11-03"):
    by = {"app": {"displayName": who}} if app else {"user": {"userPrincipalName": who}}
    props = [{"displayName": "Role.DisplayName", "newValue": f'"{role}"'}] if role else []
    return {"id": f"a{i}", "activityDateTime": f"{day}T10:{i % 60:02d}:00Z", "activityDisplayName": activity,
            "category": "RoleManagement", "result": "success", "initiatedBy": by, "correlationId": f"c{i}",
            "targetResources": [{"id": f"t{i}", "userPrincipalName": target_upn, "modifiedProperties": props}]}


EVENTS = [
    audit(1, "Add member to role requested (PIM activation)", "admin1@contoso.com"),
    audit(2, "Add member to role completed (PIM activation)", "admin1@contoso.com"),
    audit(3, "Add member to role", "MS-PIM", role="Intune Administrator", app=True),
    audit(4, "Remove member from role (PIM activation expired)", "MS-PIM", app=True),
    audit(5, "Update service principal", "AAD App Management", app=True),
    audit(6, "Add member to role", "admin2@contoso.com", role="Global Administrator"),
    audit(7, "Add eligible member to role in PIM completed (permanent)", "admin2@contoso.com", role="User Administrator"),
    audit(8, "Update application – Certificates and secrets management ", "Ops Automation", app=True),
    audit(9, "Consent to application", "admin3@contoso.com"),
    audit(10, "Add delegated permission grant", "admin3@contoso.com"),
    audit(11, "Invite external user", "jane.doe@contoso.com", target_upn="jane.doe7_gmail.com#EXT#@contoso.onmicrosoft.com"),
    audit(12, "Invite external user", "jane.doe@contoso.com", target_upn="bob_fabrikam.com#EXT#@contoso.onmicrosoft.com"),
]


class Graph:
    def __init__(self, fail_category_filter=False):
        self.filters = []
        self.fail = fail_category_filter

    def get_all(self, path, params=None, max_pages=None):
        from radar.graph import GraphError

        self.filters.append(params["$filter"])
        if self.fail and "category eq" in params["$filter"]:
            raise GraphError(400, "BadRequest", "unsupported filter")
        yield from EVENTS


def run(tmp_path, graph):
    cfg = ConfigManager(tmp_path / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: graph, user_dir=tmp_path / "none",
                       stop_event=threading.Event())
    pm.discover()
    cfg.set("plugins", "directory_audit", "settings", "automation_initiators", value=["Ops Automation"])
    return {f.key.split("|")[1] if f.key.startswith("diraudit") else f.key: f for f in pm.run("directory_audit")}


def test_pim_lifecycle_and_system_actors_are_ignored(tmp_path):
    out = run(tmp_path, Graph())
    role = out["role_assignment"]  # only admin2's day group remains
    assert role.fields["Initiated by"] == "admin2@contoso.com"
    assert "MS-PIM" not in " ".join(f.fields.get("Initiated by", "") for f in out.values())
    assert role.severity == Severity.HIGH and role.score == 80
    assert any("Highly privileged role: Global Administrator" in r for _, r in role.factors)


def test_automation_and_grouping(tmp_path):
    out = run(tmp_path, Graph())
    creds = out["app_credentials"]
    assert creds.severity == Severity.INFO and any("Known automation" in r for _, r in creds.factors)
    assert "consent_grant" not in out  # consent events without permissions grant nothing (see test_consent.py)


def test_guest_invites_scored(tmp_path):
    out = run(tmp_path, Graph())
    guests = {f.fields["Guest"]: f for f in out.values() if f.rule_id == "guest_invites"}
    assert guests["jane.doe7@gmail.com"].score == 65 and guests["jane.doe7@gmail.com"].severity == Severity.MEDIUM
    assert guests["bob@fabrikam.com"].severity == Severity.INFO


def test_category_filter_and_fallback(tmp_path):
    g = Graph()
    run(tmp_path, g)
    assert "category eq 'RoleManagement'" in g.filters[0]
    g2 = Graph(fail_category_filter=True)
    out = run(tmp_path / "b", g2)
    assert "category" in g2.filters[0] and "category" not in g2.filters[1] and out
    # (once, at the first run: the "Enable account" events of the last 30 days - see _enables_from_before)
    assert len(g2.filters) == 4 and g2.filters[2].endswith("(activityDisplayName eq 'Enable account')")
    assert "activityDisplayName eq 'Reset password (by admin)'" in g2.filters[3]  # ... and the password resets


def test_score_audit_unit():
    from radar.plugins.directory_audit import score_audit
    sc, _ = score_audit("conditional_access", audit(1, "Delete conditional access policy", "x@y"), [])
    assert sc == 70
    assert score_audit("conditional_access", audit(2, "Update user", "x@y"), []) is None
    assert DirectoryAuditPlugin.rules[0].id == "role_assignment"


# ------------------------------------------------------------- Microsoft 365 support cases
ASSIST_SP = "00000000-0000-4000-8000-000000000006"
SUPPORT_TENANT = "b4c546a4-7dac-46a6-a7dd-ed822a11efd3"


def case_opened(i, by="chris@contoso.com", day="2026-10-31", minute=23):
    return {"id": f"case{i}", "activityDateTime": f"{day}T10:{minute:02d}:00Z", "result": "success",
            "activityDisplayName": "Add a partner to cross-tenant access setting", "category": "CrossTenantAccessSettings",
            "initiatedBy": {"user": {"userPrincipalName": by}}, "correlationId": "x",
            "additionalDetails": [{"key": "User-Agent", "value": "O365AdminPortal"}],
            "targetResources": [{"type": "Policy", "displayName": "CrossTenantAccessPolicy", "modifiedProperties": [
                {"displayName": "tenantId", "newValue": f'"{SUPPORT_TENANT}"'},
                {"displayName": "isServiceProvider", "newValue": "true"}]}]}


def engineer_added(i, sp=ASSIST_SP, day="2026-10-31", tenant=SUPPORT_TENANT):
    return {"id": f"eng{i}", "activityDateTime": f"{day}T10:23:4{i}Z", "result": "success",
            "activityDisplayName": "Add member to role", "category": "RoleManagement", "correlationId": "y",
            "initiatedBy": {"app": {"displayName": "AssistAPI", "servicePrincipalId": sp}},
            "additionalDetails": [{"key": "Principal Tenant ID", "value": tenant}],
            "targetResources": [{"type": "Group", "id": f"g{i}", "modifiedProperties": [
                {"displayName": "Role.DisplayName", "newValue": '"Microsoft 365 Support Engineer"'},
                {"displayName": "Role.TemplateId", "newValue": '"00cf5c54-4693-4f59-a0ac-ab79ef0a974d"'}]}]}


class SupportGraph:
    def __init__(self, events):
        self.events = events

    def get_all(self, path, params=None, max_pages=None):
        yield from self.events

    def get(self, path, params=None):
        if path == "/v1.0/servicePrincipals":
            return {"value": [{"id": ASSIST_SP}]}
        raise RuntimeError(path)


def support_run(tmp_path, *batches):
    cfg = ConfigManager(tmp_path / "config.json")
    graph = SupportGraph([])
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: graph, user_dir=tmp_path / "none",
                       stop_event=threading.Event())
    pm.discover()
    out = []
    for events in batches:
        graph.events = events
        out = pm.run("directory_audit")
    return {f.key.split("|")[0] + ("|" + f.key.split("|")[2] if f.key.startswith("diraudit") else ""): f for f in out}


def test_support_engineer_access_after_admin_opened_a_case_is_info(tmp_path):
    out = support_run(tmp_path, [engineer_added(2), engineer_added(6), case_opened(1)])  # API order: newest first
    role = out["diraudit|AssistAPI"]
    assert role.severity == Severity.INFO and role.score == 0
    assert any("support case chris@contoso.com opened on" in r for _, r in role.factors)
    record = out["supportcase"]
    assert record.signal == "support_case" and "chris@contoso.com" in record.title


def test_case_from_an_earlier_run_still_counts(tmp_path):
    out = support_run(tmp_path, [case_opened(1)], [engineer_added(2, day="2026-11-03")])
    assert out["diraudit|AssistAPI"].severity == Severity.INFO


def test_support_access_without_a_case_or_from_an_impostor(tmp_path):
    no_case = support_run(tmp_path, [engineer_added(2)])["diraudit|AssistAPI"]
    assert no_case.severity == Severity.LOW and no_case.score == 30
    assert any("no support case was opened" in r for _, r in no_case.factors)
    fake = support_run(tmp_path / "f", [case_opened(1), engineer_added(3, sp="evil-sp")])["diraudit|AssistAPI"]
    assert fake.severity == Severity.HIGH and any("NOT Microsoft's Assist API" in r for _, r in fake.factors)


def test_an_assist_api_lookup_kept_without_its_id_is_let_go_and_looked_up_again(tmp_path, caplog):
    # the lookup kept for a day without "id" (a part missing, not damaged): taken as "none found", the genuine
    # engineer's assignment would be rated as one by an application that is not Microsoft's - the lookup is let go
    # instead, said once, and made again; the scan does not end on it
    state = PluginState(Store(":memory:"), "directory_audit")
    state.set("assist_sp", {"at": datetime.now(timezone.utc).isoformat()})
    ctx = PluginContext(plugin_id="directory_audit", graph=SupportGraph([engineer_added(2), case_opened(1)]),
                        settings={**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False},
                        enabled_rules=frozenset(r.id for r in DirectoryAuditPlugin.rules if r.default_enabled),
                        state=state, data_dir=tmp_path, log=logging.getLogger("test"))
    with caplog.at_level(logging.WARNING, logger="test"):
        found = DirectoryAuditPlugin().run(ctx)
    role = next(f for f in found if f.key.startswith("diraudit|role_assignment|AssistAPI"))
    assert role.score == 0 and not any("NOT Microsoft's" in r for _, r in role.factors), role.factors
    assert state.get("assist_sp")["id"] == ASSIST_SP
    assert [r.getMessage() for r in caplog.records if "assist_sp" in r.getMessage()] == [
        "What the scans before kept as assist_sp cannot be read; it is let go"]


def test_password_resets_and_enabled_accounts_are_context_signals(tmp_path, monkeypatch):
    """A new password given WITHOUT needing the old one (admin reset, self-service reset, changed on-premises) is
    recorded as remediation context. A plain self-service change is not: whoever knows the password can do that."""
    import test_directory_audit as me

    events = [
        audit(20, "Reset password (by admin)", "helpdesk@contoso.com", target_upn="eve@contoso.com"),
        audit(21, "Reset password (self-service)", "bea@contoso.com", target_upn="bea@contoso.com"),
        audit(22, "Change user password", "ConnectSyncProvisioning_DC1", app=True, target_upn="cy@contoso.com"),
        audit(23, "Change password (self-service)", "dan@contoso.com", target_upn="dan@contoso.com"),
        audit(24, "Enable account", "helpdesk@contoso.com", target_upn="eve@contoso.com"),
        dict(audit(25, "Reset password (by admin)", "helpdesk@contoso.com", target_upn="fay@contoso.com"), result="failure"),
    ]
    monkeypatch.setattr(me, "EVENTS", events)
    out = run(tmp_path, Graph())
    resets = {f.subjects[0]: f for f in out.values() if f.signal == "password_reset"}
    assert set(resets) == {"eve@contoso.com", "bea@contoso.com", "cy@contoso.com"}  # not dan (plain change), not fay (failed)
    assert resets["eve@contoso.com"].fields == {"Account": "eve@contoso.com", "Initiated by": "helpdesk@contoso.com", "How": "reset by an admin"}
    assert resets["cy@contoso.com"].fields["How"] == "changed on-premises, synced to Entra"
    assert all(f.severity == Severity.INFO and f.score == 0 for f in resets.values())
    enabled = [f for f in out.values() if f.signal == "account_enabled"]
    assert [f.subjects for f in enabled] == [["eve@contoso.com"]]


# ------------------------------------------------------------- the number settings: none of them ends a scan
NUMBERS = ("initial_lookback_hours", "overlap_minutes", "max_pages", "backlog_pages_per_run")
# (what the version before failed on, for every one of them - true, a number below 0 or a whole number of 400 digits
# it read: they keep that meaning, see test_audit_settings_as_before)
ODD = {"text": "abc", "null": None, "infinity": json.loads("1e400"), "nan": float("nan"), "a list": [5]}


def odd_scans(watch, caplog, scans=3):
    """Six accounts deleted (from five on: many), read by ``scans`` scans; what the log said of the settings."""
    now = datetime.now(timezone.utc)
    watch.state.set("audit_backlog", [[(now - timedelta(hours=2)).isoformat(), (now - timedelta(hours=1)).isoformat()]])
    gone = [deleted(i, f"user{i}") for i in range(6)]
    with caplog.at_level(logging.WARNING, logger="test"):
        for _ in range(scans):
            out = watch.scan(*gone)
    return out, [r.getMessage() for r in caplog.records if r.getMessage().startswith("Directory audit watch: the setting")]


@pytest.mark.parametrize("value", ODD.values(), ids=ODD.keys())
def test_a_number_setting_that_is_no_usable_number_counts_as_its_default_and_is_said_once(tmp_path, monkeypatch, caplog,
                                                                                         value):
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    watch = Watch(tmp_path, **dict.fromkeys(NUMBERS, value), mass_deletion=dict.fromkeys(da.MASS_DELETION, value))
    out, said = odd_scans(watch, caplog)
    off = value is None  # (null for a kind of deletion: not watched - see the test below)
    assert bool([f for f in out if f.rule_id == "mass_deletion"]) is not off      # (the default: from 5 accounts on)
    assert sorted(m.split()[5] for m in said) == sorted(
        [*NUMBERS, *([] if off else [f"mass_deletion.{k}" for k in da.MASS_DELETION])])


@pytest.mark.parametrize("value", [False, None, "", 0], ids=["false", "null", "empty text", "0"])
def test_a_kind_of_deletion_set_to_false_null_or_nothing_is_not_watched_and_no_warning_says_so(tmp_path, monkeypatch,
                                                                                             caplog, value):
    # (as 0 - and as the version before read them: "or 0")
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    out, said = odd_scans(Watch(tmp_path, mass_deletion={"users": value, "groups": 10}), caplog)
    assert not [f for f in out if f.rule_id == "mass_deletion"] and said == []


def test_deletion_counts_in_another_shape_count_as_their_defaults(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    out, said = odd_scans(Watch(tmp_path, mass_deletion="abc"), caplog)
    assert [f for f in out if f.rule_id == "mass_deletion"] and len(said) == 1 and "mass_deletion is 'abc'" in said[0]


def test_a_time_longer_than_any_date_is_read_as_the_longest_and_text_that_is_a_number_as_that_number(tmp_path, monkeypatch,
                                                                                                     caplog):
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    watch = Watch(tmp_path, initial_lookback_hours=1e300, overlap_minutes=1e300, mass_deletion={"users": "7"})
    out, said = odd_scans(watch, caplog, scans=2)
    assert not [f for f in out if f.rule_id == "mass_deletion"] and said == []   # (6 accounts: fewer than 7)


def test_a_time_longer_than_50_years_counts_as_50_years(monkeypatch):
    # (as the sign-in check counts a time setting - and the release notes say)
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    ctx = SimpleNamespace(settings={"initial_lookback_hours": 60 * 365 * 24}, log=logging.getLogger("test"))
    took = da.setting_minutes(ctx, "initial_lookback_hours", 24, per=60)
    assert took == timedelta(days=50 * 365), f"60 years counted as {took.days:,} days"


class PagesGraph(AuditGraph):
    """The audit log as the watch reads it, with the page limit each reading of it was given (the scan's own reading,
    and what it reads afterwards of a gap - its filter has an end, "le")."""

    def __init__(self):
        super().__init__()
        self.scan_limits, self.gap_limits = [], []

    def get_all(self, path, params=None, max_pages=None):
        if path == "/v1.0/auditLogs/directoryAudits" and (params or {}).get("$top") == "999":
            (self.gap_limits if "activityDateTime le" in params["$filter"] else self.scan_limits).append(max_pages)
        yield from super().get_all(path, params, max_pages)


def page_limits(tmp_path, caplog, **settings):
    """The page limits a scan read with, with a gap owed from before; what the log said of the settings."""
    graph = PagesGraph()
    watch = Watch(tmp_path, graph, **settings)
    now = datetime.now(timezone.utc)
    watch.state.set("audit_backlog", [[(now - timedelta(hours=2)).isoformat(), (now - timedelta(hours=1)).isoformat()]])
    with caplog.at_level(logging.WARNING, logger="test"):
        watch.scan(deleted(1, "user1"))
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Directory audit watch: the setting")]
    return graph.scan_limits[0], set(graph.gap_limits), said


def test_max_pages_0_reads_without_a_page_limit(tmp_path, monkeypatch, caplog):
    # (GraphClient.get_pages: 0 is no limit) - the scan's own reading; a fixed 20 pages for the live map's feed follows
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    assert page_limits(tmp_path, caplog, max_pages=0) == (0, {50}, [])


def test_backlog_pages_per_run_0_reads_one_page_of_a_gap_a_scan(tmp_path, monkeypatch, caplog):
    # (as the sign-in checks do: what is owed is always read on)
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    assert page_limits(tmp_path, caplog, backlog_pages_per_run=0) == (200, {1}, [])


@pytest.mark.parametrize("value", [float("nan"), "x", "2.5", None, json.loads("1e400")],
                         ids=["nan", "text", "text of a fraction", "null", "infinity"])
def test_a_page_setting_the_version_before_could_not_read_counts_as_its_default_and_is_said(tmp_path, monkeypatch, caplog,
                                                                                            value):
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    limits, gaps, said = page_limits(tmp_path, caplog, max_pages=value, backlog_pages_per_run=value)
    assert (limits, gaps) == (200, {50}) and sorted(m.split()[5] for m in said) == ["backlog_pages_per_run", "max_pages"]


@pytest.mark.parametrize("value, limit, gap", [(2.5, 2, 2), (True, 1, 1), (False, 0, 1), (-1, -1, 1), ("6", 6, 6),
                                               (int("9" * 400), MOST, MOST)],
                         ids=["fraction", "true", "false", "negative", "text of a number", "400 digits"])
def test_a_page_setting_the_version_before_could_read_keeps_its_meaning_and_is_not_said(tmp_path, monkeypatch, caplog,
                                                                                        value, limit, gap):
    # int(value), as then: a fraction is its whole part, true 1 - and below 0 one page, as Graph has always taken it
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    assert page_limits(tmp_path, caplog, max_pages=value, backlog_pages_per_run=value) == (limit, {gap}, [])


def _user_deletions(n):
    return [{"id": f"d{i}", "activityDisplayName": "Delete user", "activityDateTime": f"2026-11-03T10:{i:02d}:00Z",
             "category": "UserManagement", "result": "success",
             "initiatedBy": {"user": {"userPrincipalName": "admin@contoso.com"}},
             "targetResources": [{"type": "User", "id": f"u{i}", "userPrincipalName": f"u{i}@contoso.com"}]}
            for i in range(n)]


# (what the version before made of these: int(True) = 1, int(2.5) = 2 - one deletion, two deletions were an alert)
@pytest.mark.parametrize("limit, gone", [(True, 1), (2.5, 2)])
def test_a_mass_deletion_count_the_version_before_could_read_keeps_its_meaning(limit, gone):
    ctx = SimpleNamespace(settings={"mass_deletion": {"users": limit}}, log=logging.getLogger("test"))
    found = da.mass_deletion_findings({("admin@contoso.com", "2026-11-03"): _user_deletions(gone)},
                                      da.deletion_limits(ctx), [], {})
    assert len(found) == 1, da.deletion_limits(ctx)


def test_one_object_deleted_is_counted_as_one():
    ctx = SimpleNamespace(settings={"mass_deletion": {"users": 1}}, log=logging.getLogger("test"))
    f = da.mass_deletion_findings({("admin@contoso.com", "2026-11-03"): _user_deletions(1)},
                                  da.deletion_limits(ctx), [], {})[0]
    assert "(1 user)" in f.title and "deleted 1 user on" in f.summary, (f.title, f.summary)


def test_a_mass_deletion_of_several_kinds_is_rated_by_the_kind_furthest_over_its_count():
    # 15 accounts (3 times their count of 5: 70) and 10 groups (their count: 50) - rated 70, + 10 for several kinds
    gone = [entry(i, "Delete user", targets=[user(f"u{i}@contoso.com")]) for i in range(15)] + [
        entry(100 + i, "Delete group", targets=[{"type": "Group", "id": f"g{i}", "displayName": f"Team {i}"}])
        for i in range(10)]
    found = da.mass_deletion_findings({(ADMIN, "2026-11-03"): gone}, dict(da.MASS_DELETION), [])
    assert [f.score for f in found] == [80], [f.factors for f in found]


class PageGraph:
    """Records (from, max_pages) of each reading of the audit log; lists nothing."""

    def __init__(self):
        self.asked = []

    def get_pages(self, path, params=None, max_pages=None):
        flt = (params or {}).get("$filter", "")
        if "category eq" in flt:
            self.asked.append((re.search(r"ge (\S+)", flt).group(1), max_pages))
        return iter([])

    def get_all(self, path, params=None, max_pages=None):
        return iter([])

    def get(self, path, params=None):
        return {"value": []}


# what the version before read from these values: int() / float() of them
@pytest.mark.parametrize("key, value, first_read", [
    # (read from the default overlap on: an hour and a half before the bookmark)
    ("max_pages", 2.5, ("2026-12-01T09:30:00Z", 2)),          # int(2.5): two pages
    ("max_pages", True, ("2026-12-01T09:30:00Z", 1)),         # int(True): one page
    ("max_pages", False, ("2026-12-01T09:30:00Z", 0)),        # int(False): no page limit
    ("overlap_minutes", True, ("2026-12-01T10:59:00Z", 200)),  # one minute
    ("overlap_minutes", False, ("2026-12-01T11:00:00Z", 200)),  # no overlap
    ("overlap_minutes", -5, ("2026-12-01T11:05:00Z", 200)),    # five minutes after the bookmark
    ("initial_lookback_hours", False, ("2026-12-01T12:00:00Z", 200)),  # (first scan) nothing back
])
def test_an_audit_number_setting_the_version_before_could_read_keeps_its_meaning(tmp_path, monkeypatch, key, value,
                                                                                 first_read):
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(PluginContext, "now", lambda self: now)
    graph, store = PageGraph(), Store(":memory:")
    state = PluginState(store, "directory_audit")
    if key != "initial_lookback_hours":
        state.set("checkpoint", (now - timedelta(hours=1)).isoformat())
    ctx = PluginContext(plugin_id="directory_audit", graph=graph, enabled_rules=frozenset(),
                        settings={**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False, key: value},
                        state=state, data_dir=tmp_path, log=logging.getLogger("test"))
    DirectoryAuditPlugin().run(ctx)
    assert graph.asked[0] == first_read, graph.asked


@pytest.mark.parametrize("value", [1e12, 1e300])
def test_an_overlap_longer_than_any_date_counts_as_50_years_before_the_bookmark(tmp_path, monkeypatch, caplog, value):
    # the release before failed on it at every scan (the time it reckoned was no date: OverflowError) - read as the
    # longest time a setting says (as the first look back and the sign-in check's times), not as the default; no
    # warning: a number of minutes is what the setting is
    from radar.plugins.signin_threats.models import graph_time

    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(PluginContext, "now", lambda self: now)
    graph, state = PageGraph(), PluginState(Store(":memory:"), "directory_audit")
    state.set("checkpoint", (now - timedelta(hours=1)).isoformat())
    ctx = PluginContext(plugin_id="directory_audit", graph=graph, enabled_rules=frozenset(),
                        settings={**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False,
                                  "overlap_minutes": value},
                        state=state, data_dir=tmp_path, log=logging.getLogger("test"))
    assert da.setting_minutes(ctx, "overlap_minutes", 30) == da.LONGEST == timedelta(days=50 * 365)
    with caplog.at_level(logging.WARNING, logger="test"):
        DirectoryAuditPlugin().run(ctx)
    assert graph.asked[0] == (graph_time(now - timedelta(hours=1) - da.LONGEST), 200), graph.asked
    assert [r.getMessage() for r in caplog.records] == []


def test_a_fraction_of_minutes_is_a_usable_setting(tmp_path, caplog, monkeypatch):
    # 22.5 minutes of overlap, 1.5 hours to look back at first: values the version before read - no warning
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    with caplog.at_level(logging.WARNING):
        watch = Watch(tmp_path, overlap_minutes=22.5, initial_lookback_hours=1.5)
        watch.scan(added(1, "eve@contoso.com"))
        watch.scan(added(2, "bob@contoso.com"))             # (the overlap is read from the second scan on)
    assert not [r for r in caplog.records if "setting" in r.getMessage()], [r.getMessage() for r in caplog.records]


def test_every_number_setting_of_the_watch_is_read_so():
    numbers = {k for k, v in DirectoryAuditPlugin.default_settings.items()
               if isinstance(v, (int, float)) and not isinstance(v, bool)}
    assert numbers == set(NUMBERS) and DirectoryAuditPlugin.default_settings["mass_deletion"] == da.MASS_DELETION


# ---- the lists of names in the watch's settings (ignore_initiators, automation_initiators, system_initiators)
def _day_of_changes():
    from test_audit_watch_gaps import ADMIN, entry, role, user
    return ADMIN, [entry(1, "Add member to role", targets=[role("Global Administrator"), user("eve@contoso.com")]),
                   entry(2, "Add owner to application", minute=8, targets=[
                       {"type": "Application", "id": "a1", "displayName": "Payroll"}, user("eve@contoso.com")])]


def _told(tmp_path, name, **settings):
    _who, changes = _day_of_changes()
    return sorted((f.key, f.score) for f in Watch(tmp_path / name, **settings).scan(*changes))


@pytest.mark.parametrize("key, value", [("ignore_initiators", 5), ("ignore_initiators", True),
                                        ("automation_initiators", 1.5), ("automation_initiators", {"x": 1}),
                                        ("system_initiators", False), ("system_initiators", 7)])
def test_a_list_of_names_of_the_wrong_kind_counts_as_its_default_and_is_said_once(tmp_path, monkeypatch, caplog,
                                                                                   key, value):
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    as_default = _told(tmp_path, "default")
    caplog.set_level(logging.WARNING)
    watch = Watch(tmp_path / "odd", **{key: value})
    _who, changes = _day_of_changes()
    if isinstance(value, dict):  # (a mapping is a list by its names: {"x": 1} names "x")
        assert sorted((f.key, f.score) for f in watch.scan(*changes)) == as_default
        return
    assert sorted((f.key, f.score) for f in watch.scan(*changes)) == as_default
    watch.scan(*changes)
    assert len([r for r in caplog.records if key in r.getMessage()]) == 1


def test_a_list_of_names_with_null_in_it_or_given_as_null_counts_so(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    as_default = _told(tmp_path, "default")
    assert _told(tmp_path, "null", system_initiators=None, ignore_initiators=None) == as_default
    caplog.set_level(logging.WARNING)
    assert _told(tmp_path, "entries", automation_initiators=[None, 5, ["x"]]) == as_default
    assert len([r for r in caplog.records if "automation_initiators" in r.getMessage()]) == 2   # null, ['x']: left out


def test_a_text_where_a_list_of_names_is_meant_counts_as_its_default_and_is_said(tmp_path, monkeypatch, caplog):
    # read letter by letter before, the "*" of "svc-*@contoso.com" ignored every actor - silently
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    caplog.set_level(logging.WARNING)
    as_default = _told(tmp_path, "default")
    assert as_default and _told(tmp_path, "text", ignore_initiators="svc-*@contoso.com") == as_default
    assert [r for r in caplog.records if "ignore_initiators" in r.getMessage()]


def test_a_list_of_names_in_a_shape_that_was_read_before_means_what_it_meant(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(da, "_SETTINGS_SAID", set())
    caplog.set_level(logging.WARNING)
    who, _changes = _day_of_changes()
    pattern = who.split("@")[0] + "@*"
    assert _told(tmp_path, "list", ignore_initiators=[pattern]) == []
    assert _told(tmp_path, "names", ignore_initiators={pattern: "the admin's own work"}) == []   # by its names
    assert _told(tmp_path, "empty", ignore_initiators="") == _told(tmp_path, "none", ignore_initiators=[])
    assert not caplog.records
