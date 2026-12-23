"""The rule privileged_group ("Member added to a group that can hold admin roles"): what RADAR knows of the group's roles
when the member was added - the copies of the groups read before and after, the role entries read -, a group deleted
before the copy was read again, the changes logged before the update, and what the scans keep in any shape. An add is
never rated below the base unless what RADAR read says the group held no role when it was made. A test that needs the
release before's code (tests/earlier_version.py) is skipped without git. (Example data only.)"""
import itertools
import logging
import random
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from radar import entra, timefmt
from radar.alerts import AlertCenter
from radar.graph import GraphError
from radar.plugin_api import PluginContext
from radar.plugins import directory_audit as da
from radar.store import Store

from earlier_version import earlier_version  # noqa: F401  (the release before, run side by side)
from test_audit_watch_gaps import (ADMIN, EXCLUDED, ROLE_GROUP, ROLE_LISTS, Clock, Graph, Watch, added, core_add, entry,
                                   group, group_alerts, group_change, holding, role, user)

UTC = timezone.utc
T9 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
GROUPS = "/v1.0/groups"
DEFINITIONS = "/v1.0/roleManagement/directory/roleDefinitions"


def add(i, member, at, gid=ROLE_GROUP, activity="Add member to group"):
    """A member (owner) added to a group directly, by an admin."""
    return entry(i, activity, category="GroupManagement", targets=[user(member), group(gid)], at=at)


def pim_at(i, activity, member, at, gid=ROLE_GROUP, what="Member"):
    """A PIM for Groups entry, at a time."""
    return entry(i, activity, category="GroupManagement", at=at,
                 targets=[{"type": "Role", "id": f"r-{what}", "displayName": what, "modifiedProperties": []},
                          user(member), group(gid)])


def role_to_group(i, at, give=True, name="Global Administrator", gid=ROLE_GROUP):
    return entry(i, "Add member to role" if give else "Remove member from role", at=at,
                 targets=[role(name), group(gid)])


def setting(i, at, who=ADMIN):
    """A change of a role's PIM settings (a change of its rules)."""
    e = entry(i, "Update role setting in PIM", who, targets=[role("Global Administrator")], at=at)
    e["resultReason"] = "Setting changes in this session: Approval requirement disabled."
    return e


# =============================================================================================== B: the rating
def test_a_role_taken_from_the_group_after_the_member_was_added_does_not_rate_the_add_below_the_base(tmp_path,
                                                                                                    monkeypatch):
    """The copy (read 09:00) says the group holds Global Administrator; at 09:10 mallory is added, at 09:12 the role is
    taken from the group (the scan reads that very entry, dated after the add); the copy read again at 09:20 lists no
    role. Mallory held Global Administrator for two minutes: nothing is taken off for "no role" (60, the base)."""
    clock = Clock(monkeypatch, T9)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    assert group_alerts(watch.scan(add(1, "olga@contoso.com", T9 - timedelta(minutes=5))))["olga@contoso.com"].score == 85
    clock.at = T9 + timedelta(minutes=20)
    graph.roles[ROLE_LISTS[0]] = []                                                # (taken at 09:12)
    f = group_alerts(watch.scan(role_to_group(2, T9 + timedelta(minutes=12), give=False),
                                add(3, "mallory@contoso.com", T9 + timedelta(minutes=10))))["mallory@contoso.com"]
    assert f.score >= 60, (f.score, f.factors, f.fields["Roles of the group"])


def test_a_member_added_to_a_group_deleted_before_the_scan_is_still_told(tmp_path, monkeypatch):
    """The copy (read 09:00, kept 6 h) lists the role-assignable group. 09:10 eve is added to it, 09:12 the group is
    deleted; the scan at 09:20 reads both, and the copy read again no longer lists the group. An account added and the
    group deleted within a scan interval is still told of - rated from the copy that listed the group, said gone."""
    clock = Clock(monkeypatch, T9)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    assert group_alerts(watch.scan(add(1, "olga@contoso.com", T9 - timedelta(minutes=5))))
    clock.at = T9 + timedelta(minutes=20)
    graph.role_groups, graph.roles[ROLE_LISTS[0]] = {}, []                          # (deleted at 09:12)
    deleted = entry(3, "Delete group", category="GroupManagement", targets=[group(ROLE_GROUP)],
                    at=T9 + timedelta(minutes=12))
    out = watch.scan(deleted, add(2, "eve@contoso.com", T9 + timedelta(minutes=10)))
    assert "eve@contoso.com" in group_alerts(out), sorted(f.key for f in out)
    f = group_alerts(out)["eve@contoso.com"]
    assert f.fields["Group"].endswith("(no longer exists)") and "no longer exists" in f.summary
    assert f.fields["Roles of the group"].startswith("Global Administrator (active) when last read at")
    assert f.score >= 60 and f.score == sum(p for p, _ in f.factors)


# the same scans, run with either version's code (in the release before's own process)
DELETED_GROUP = r'''
import logging
from datetime import datetime, timedelta, timezone
from radar.plugin_api import PluginContext, PluginState
from radar.plugins.directory_audit import DirectoryAuditPlugin
from radar.store import Store

GID = "aaaaaaaa-0000-4000-8000-000000000001"
CLOCK = [datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)]
PluginContext.now = lambda self: CLOCK[0]
LISTED = {GID: "Tier0 Admins"}


class G:
    batch = []

    def get_all(self, path, params=None, max_pages=None):
        if path == "/v1.0/groups":
            yield from ({"id": k, "displayName": v} for k, v in LISTED.items())
        elif "category eq" in (params or {}).get("$filter", ""):
            yield from self.batch

    def get(self, path, params=None):
        return {"value": [], "defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": []}}


def add(i, member, minutes):
    at = (datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"id": f"e{i}", "activityDateTime": at, "activityDisplayName": "Add member to group",
            "category": "GroupManagement", "result": "success", "correlationId": f"c{i}",
            "initiatedBy": {"user": {"userPrincipalName": "admin@contoso.com", "id": "id-admin"}},
            "targetResources": [{"type": "User", "id": f"id-{member}", "userPrincipalName": member},
                                {"type": "Group", "id": GID, "displayName": "Tier0 Admins"}]}


plugin, store, graph = DirectoryAuditPlugin(), Store(":memory:"), G()
rules = frozenset(r.id for r in DirectoryAuditPlugin.rules if r.default_enabled)


def scan(*entries):
    graph.batch = list(entries)
    ctx = PluginContext(plugin_id="directory_audit", graph=graph, enabled_rules=rules, data_dir=DATA,
                        settings={**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False},
                        state=PluginState(store, "directory_audit"), log=logging.getLogger("t"))
    return {f.fields.get("Member"): f.score for f in plugin.run(ctx) if f.rule_id == "privileged_group"}


scan(add(1, "olga@contoso.com", -5))
CLOCK[0] += timedelta(minutes=20)
LISTED.clear()
RESULT = scan(add(2, "eve@contoso.com", 10))
'''


def test_a_member_added_to_a_group_deleted_before_the_scan_is_told_as_the_release_before_told_it(
        earlier_version, tmp_path, monkeypatch):
    """The same scans, against the release before's own code: both raise it, rated the same (60)."""
    data = tmp_path / "d"
    data.mkdir()
    got = earlier_version(f"DATA = __import__('pathlib').Path({str(data)!r})\n" + DELETED_GROUP
                          + "\nprint(json.dumps(RESULT))\n", tmp_path / "unused.db")
    assert got == {"eve@contoso.com": 60}                                   # (the release before)
    from radar.plugin_api import PluginContext
    monkeypatch.setattr(PluginContext, "now", PluginContext.now)  # (the script sets its own clock: undone after)
    names = {"DATA": data}
    exec(DELETED_GROUP, names)  # noqa: S102  (this version)
    assert names["RESULT"] == got


# =============================================================================================== D: at the update
@pytest.mark.parametrize("order", ["newest first (as Graph lists)", "oldest first"])
def test_a_further_pim_setting_change_of_a_day_told_before_stays_on_the_old_alert_in_either_order(tmp_path,
                                                                                                    monkeypatch, order):
    """The release before left its bookmark at 10:20 after telling of admin's PIM settings change of 10:20 (filed under
    diraudit|role_assignment|admin|day). The first scan of this version reads it again (the overlap) and admin's next
    change of 10:24: both stay on the alert the user decided about - whichever order Graph lists them in (it lists the
    newest first)."""
    line = datetime(2026, 12, 1, 10, 20, tzinfo=UTC)
    Clock(monkeypatch, line + timedelta(minutes=10))
    watch = Watch(tmp_path)
    watch.state.set("checkpoint", line.isoformat())                        # as the release before left it
    told, new = setting(1, line), setting(2, line + timedelta(minutes=4))
    batch = [new, told] if order.startswith("newest") else [told, new]
    keys = sorted(f.key for f in watch.scan(*batch) if f.rule_id in ("role_settings", "role_assignment"))
    assert not [k for k in keys if k.startswith("diraudit|role_settings|")], keys


def test_a_dismissed_pim_group_alert_does_not_come_back_for_the_second_entry_of_the_same_assignment(tmp_path,
                                                                                                    monkeypatch):
    """PIM for Groups logs one assignment as "requested" and "completed" (one alert: privgroup|pim|group|member|
    eligible|day). The release before read the requested entry (its bookmark), raised 50, the user dismissed it. The
    completed entry, a minute later, is read by the first scan of this version together with the requested one: the
    change is rated as the release before rated it, and the dismissed alert stays dismissed."""
    line = datetime(2026, 12, 1, 10, 20, tzinfo=UTC)
    Clock(monkeypatch, line + timedelta(minutes=10))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch, ac = Watch(tmp_path, graph), AlertCenter(Store(":memory:"))
    watch.state.set("checkpoint", line.isoformat())
    requested = pim_at(1, "Add eligible member to role in PIM requested (permanent)", "eve@contoso.com", line)
    first = [a for a in ac.ingest("directory_audit", watch.scan(requested)) if a.rule_id == "privileged_group"]
    assert [a.score for a in first] == [50]                                 # (as the release before rated it)
    ac.dismiss([first[0].id])
    completed = pim_at(2, "Add eligible member to role in PIM completed (permanent)", "eve@contoso.com",
                       line + timedelta(minutes=1))
    popped = [(a.key, a.score) for a in ac.ingest("directory_audit", watch.scan(completed, requested))
              if a.rule_id == "privileged_group"]
    assert popped == [] and ac.get(first[0].id).status == "dismissed", (popped, ac.get(first[0].id).status)


def test_an_entry_logged_before_the_update_keeps_the_rating_and_says_what_is_true_of_it(tmp_path, monkeypatch):
    """An entry dated at or before the release before's bookmark - also one that version never read: Microsoft
    delivers some entries late, and the first scan's overlap reads them; the two cannot be told apart - is rated as the
    release before rated such changes (60), and its reason says just that: not that it was raised before."""
    line = datetime(2026, 12, 1, 10, 20, tzinfo=UTC)
    Clock(monkeypatch, line + timedelta(minutes=10))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    watch.state.set("checkpoint", line.isoformat())          # the release before's last scan read up to 10:20 ...
    late = add(1, "eve@contoso.com", line - timedelta(minutes=3))   # ... this 10:17 entry was delivered after it
    f = group_alerts(watch.scan(late))["eve@contoso.com"]
    texts = [t for _p, t in f.factors]
    assert f.score == 60 and da.RATED_BEFORE in texts, (f.score, f.factors)
    assert not any("first raised" in t or "told before" in t for t in texts), texts
    assert f.fields["Roles of the group"] == "Global Administrator (active)"            # (shown, not counted)


# =============================================================================================== C: kept state
def test_a_told_change_kept_in_a_damaged_shape_does_not_end_the_scan(tmp_path):
    """group_told {key: {"entries": <a number>}}: it counts as not kept - the scan does not fail on it (a scan that
    failed would never move its bookmark, and read the same entry again and fail again)."""
    watch = Watch(tmp_path)
    for damaged in (5, True, 1.5):
        watch.state.set("group_told", {"privgroup|e1": {"at": "2026-11-03T10:01:00+00:00", "entries": damaged}})
        watch.scan(entry(1, "Add member to group", category="GroupManagement",
                         targets=[user("eve@contoso.com"), group(ROLE_GROUP)]))


_NEWS_ROLE = {"read": "2026-11-03T10:00:00+00:00", "at": "2026-11-03T10:00:30+00:00", "groups": [ROLE_GROUP]}


@pytest.mark.parametrize("kept", [None, 5, "x", [1, 2], {"roles": 5, "created": [1]}, {"roles": {"a": 5}},
                                  {"roles": {"a": "soon"}, "created": {"g": "2026-13-01"}},
                                  # (the role an entry named, kept with it - damaged)
                                  {"roles": {"a": {**_NEWS_ROLE, "role": 5}}},
                                  {"roles": {"a": {**_NEWS_ROLE, "role": ["Global Administrator"], "eligible": "yes"}}},
                                  {"roles": {"a": {**_NEWS_ROLE, "role": [1, None]}}}])
def test_damaged_role_group_news_and_failure_records_do_not_raise(tmp_path, kept):
    """role_group_news, role_groups_failed, told_line and group_told, of any shape: none ends a scan - each counts as
    not kept (and is written back clean)."""
    watch = Watch(tmp_path)
    for key in ("role_group_news", "role_groups_failed", "told_line"):
        watch.state.set(key, kept)
    watch.state.set("group_told", kept if not isinstance(kept, dict) else {"k": kept})
    watch.scan(add(1, "eve@contoso.com", datetime(2026, 11, 3, 10, 1, tzinfo=UTC)), setting(2, datetime(2026, 11, 3, 10, 2, tzinfo=UTC)))
    for key in ("role_group_news", "role_groups_failed", "told_line", "group_told"):
        assert watch.state.get(key) is None or isinstance(watch.state.get(key), dict), (key, watch.state.get(key))


def test_a_settings_change_of_a_day_told_before_stays_on_the_old_alert_when_the_told_one_is_not_read_again(
        tmp_path, monkeypatch):
    """The release before told of admin's settings change of 08:00 (diraudit|role_assignment|admin|day) and read on
    to 10:20 (its bookmark). Admin's next change, 11:00, the same day - the 08:00 entry is not in the first scan's
    overlap: it stays with that day's role-assignment alert, by its day alone."""
    line = datetime(2026, 12, 1, 10, 20, tzinfo=UTC)
    Clock(monkeypatch, line + timedelta(minutes=50))
    watch = Watch(tmp_path)
    watch.state.set("checkpoint", line.isoformat())
    keys = sorted(f.key for f in watch.scan(setting(2, line + timedelta(minutes=40))) if f.rule_id.startswith("role_"))
    assert not [k for k in keys if k.startswith("diraudit|role_settings|")], keys


# ======================================================================================== A: what the alert says
def test_a_copy_known_to_be_out_of_date_is_not_said_to_be_what_the_group_holds_now(tmp_path, monkeypatch):
    """Copy of 09:00: Global Administrator. 09:10 the role is taken from the group, 09:12 eve is added; the scan reads
    both, the copy cannot be read again (503). The roles the alert names are said as of when they were read - not as
    what the group holds now."""
    clock = Clock(monkeypatch, T9)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    watch.scan(add(1, "olga@contoso.com", T9 - timedelta(minutes=5)))
    clock.at = T9 + timedelta(minutes=20)
    graph.role_groups = GraphError(503, "ServiceUnavailable", "Try again later.")
    f = group_alerts(watch.scan(role_to_group(2, T9 + timedelta(minutes=10), give=False),
                                add(3, "eve@contoso.com", T9 + timedelta(minutes=12))))["eve@contoso.com"]
    assert timefmt.stamp_year(T9) in f.fields["Roles of the group"], (f.score, f.fields["Roles of the group"], f.summary)


def test_the_same_role_held_and_eligible_is_not_counted_as_one_more(tmp_path):
    """Global Administrator held and also eligible, for the whole tenant, is one role: no "eligible for 1 more"."""
    ga = ["Global Administrator", "/", "62e90394-69f5-4237-9190-012177145e10"]
    _factor, field, said, _holds = da.group_roles_rating({"active": [ga], "eligible": [ga], "at": T9}, T9)
    assert "1 more" not in said, (field, said)


# ================================================================ B: a randomised day with a clock
G2 = "aaaaaaaa-0000-4000-8000-0000000000f1"
GA = "eeeeeeee-0000-4000-8000-0000000000e1"
BASES = {"member": 60, "owner": 55, "eligible": 50}
LISTINGS = (GROUPS, DEFINITIONS, *ROLE_LISTS)


class TimedGraph(Graph):
    """Graph on a clock: the audit log as delivered by then - only the times the filter lets through, newest first -,
    the groups and their roles as they are then (replayed from the events), each role listing failing at random."""

    def __init__(self, clock, rng, events, fail, static=None):
        super().__init__()
        self.clock, self.rng, self.events, self.fail, self.static = clock, rng, events, fail, static
        self.log, self.read_ids, self.calls = [], set(), Counter()

    def truth(self, t):
        st = {"exists": {ROLE_GROUP: True, G2: False}, "active": {ROLE_GROUP: set(), G2: set()},
              "eligible": {ROLE_GROUP: set(), G2: set()}}
        if self.static is not None:
            st["active"][ROLE_GROUP] = set(self.static)
        for when, kind, gid, _m, _e in self.events:
            if when > t:
                break
            if kind in ("give", "take"):
                getattr(st["active"][gid], "add" if kind == "give" else "discard")(GA)
            elif kind in ("give_elig", "take_elig"):
                getattr(st["eligible"][gid], "add" if kind == "give_elig" else "discard")(GA)
            elif kind == "create":
                st["exists"][gid] = True
        return st

    def get_all(self, path, params=None, max_pages=None):
        params = dict(params or {})
        flt, now = params.get("$filter", ""), self.clock.at
        if "category eq" in flt:
            ge, le = re.search(r"activityDateTime ge (\S+)", flt), re.search(r"activityDateTime le (\S+)", flt)
            rows = sorted((e for d, e in self.log if d <= now and (not ge or e["activityDateTime"] >= ge.group(1))
                           and (not le or e["activityDateTime"] <= le.group(1))),
                          key=lambda e: e["activityDateTime"], reverse=True)
            self.read_ids.update(e["id"] for e in rows)
            yield from rows
            return
        if path not in LISTINGS:
            yield from super().get_all(path, params, max_pages)
            return
        self.calls[path] += 1
        self.asked.append((path, params))
        if self.rng.random() < self.fail:
            raise GraphError(503, "ServiceUnavailable", "Try again later.")
        st = self.truth(now)
        if path == GROUPS:
            yield from ({"id": g, "displayName": g[-4:]} for g, there in st["exists"].items() if there)
        elif path == DEFINITIONS:
            yield {"id": GA, "displayName": "Global Administrator", "templateId": GA}
        else:
            for g, held in st["active" if path == ROLE_LISTS[0] else "eligible"].items():
                yield from ({"principalId": g, "roleDefinitionId": r, "directoryScopeId": "/"} for r in held)


def simulate(seed, tmp_path, monkeypatch, fail=0.15, kinds=None, static=None):
    """A day of group changes, delivered late at random (some beyond the overlap), scans at random times. Returns
    (what went wrong, role-listing requests per scan, the alerts by member)."""
    rng = random.Random(seed)
    start = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    clock = Clock(monkeypatch, start)
    kinds = kinds or ["give", "take", "give_elig", "take_elig", "add", "add", "owner", "pim", "create", "add2"]
    events, adds, t, created = [], {}, start, False
    for i in range(1, rng.randint(6, 25) + 1):
        t += timedelta(minutes=rng.randint(1, 30), seconds=rng.randint(0, 59))
        kind = rng.choice(kinds)
        kind = "add" if (kind == "create" and created) or (kind == "add2" and not created) else kind
        created = created or kind == "create"
        gid, m = (G2 if kind in ("create", "add2") else ROLE_GROUP), f"user{i}@contoso.com"
        if kind in ("give", "take", "give_elig", "take_elig"):
            name = {"give": "Add member to role", "take": "Remove member from role",
                    "give_elig": "Add eligible member to role in PIM completed (permanent)",
                    "take_elig": "Remove eligible member from role in PIM completed (permanent)"}[kind]
            es = [entry(i, name, at=t, targets=[role("Global Administrator"), group(gid)])]
        elif kind == "create":
            es = [entry(i, "Add group", category="GroupManagement", at=t, targets=[
                {"type": "Group", "id": G2, "displayName": "f1",
                 "modifiedProperties": [{"displayName": "IsAssignableToRole", "newValue": "[true]"}]}])]
        elif kind == "pim":
            es = [pim_at(i * 100 + k, f"Add eligible member to role in PIM {w} (permanent)", m, t + timedelta(seconds=k))
                  for k, w in enumerate(("requested", "completed"))]
            adds[m] = (t, "eligible", gid)
        else:
            es = [add(i, m, t, gid, "Add owner to group" if kind == "owner" else "Add member to group")]
            adds[m] = (t, "owner" if kind == "owner" else "member", gid)
        events.append((t, kind, gid, m, es))
    graph = TimedGraph(clock, rng, events, fail, static)
    for when, _kind, _gid, _m, es in events:
        for e in es:
            r = rng.random()
            late = rng.uniform(0.2, 5) if r < .75 else rng.uniform(5, 40) if r < .95 else rng.uniform(40, 120)
            graph.log.append((when + timedelta(minutes=late), e))
    watch = Watch(tmp_path / f"s{seed}", graph)
    problems, alerts, per_scan = [], {}, []
    s = start + timedelta(minutes=rng.randint(1, 15))
    while s <= t + timedelta(hours=2):
        clock.at = s
        asked = sum(graph.calls.values())
        out = watch.scan()
        per_scan.append(sum(graph.calls.values()) - asked)
        copy = watch.state.get("role_groups") or {}
        read = da.parse_time(copy["at"]) if copy.get("at") else None
        for f in (f for f in out if f.rule_id == "privileged_group"):
            m = f.fields.get("Member") or f.fields.get("Owner")
            at, way, gid = adds[m]
            alerts.setdefault(m, []).append((f.score, f.fields["Roles of the group"]))
            field = f.fields["Roles of the group"]
            if f.score != sum(p for p, _ in f.factors) or not 0 <= f.score <= 100:
                problems.append(("points do not add up", seed, m, f.factors))
            if GA in graph.truth(at)["active"][gid] and f.score < BASES[way]:
                # (a role taken from the group after the add, of which RADAR has read nothing yet: nothing it read
                # says the group held one at the add)
                taken = any(k == "take" and g == gid and at < w <= (read or s) and not any(
                    e["id"] in graph.read_ids for e in es_) for w, k, g, _m, es_ in events)
                problems.append(("below the base, group held GA at the add" + (" (not read)" if taken else ""),
                                 seed, m, f.score, field))
            if field.startswith(("None - role", "No active role")) and (read is None or read < at):
                problems.append(("'none now' on roles read before the add", seed, m, field))
            if read is not None and "Global Administrator (active)" in field and \
                    GA not in graph.truth(read)["active"][gid] and not any(
                    k == "take" and g == gid and w <= s for w, k, g, _m, _e in events):
                problems.append(("field names a role not held when read", seed, m, field))
            # ("... when this change was made" - the roles taken back to the add - is not "now" either)
            if field.startswith("None") and "when last read" not in field and "when this change was made" not in field \
                    and read is not None and (
                    graph.truth(read)["active"][gid] or graph.truth(read)["eligible"][gid]):
                problems.append(("field says none, held when read", seed, m, field))
        s += timedelta(minutes=rng.randint(3, 40))
    for m, (at, way, gid) in adds.items():
        ids = [e["id"] for _w, _k, _g, mm, es in events if mm == m for e in es]
        if m not in alerts and any(i in graph.read_ids for i in ids) and fail == 0:
            problems.append(("read, never told", seed, m, way))
    return problems, per_scan, alerts


@pytest.mark.parametrize("seed", range(60))
def test_randomised_group_changes_on_a_clock(tmp_path, monkeypatch, seed):
    """Roles given / taken / made eligible to the group, a new group, members, owners and PIM eligibilities added,
    entries delivered late (some beyond the overlap), scans at random times with the 30-minute overlap, every role
    listing failing at random (15 %). Points add up; "none now" only on roles read after the add; never below the
    base when the group held Global Administrator at the add - unless nothing RADAR read says so (a role taken
    between the add and the reading, its entry not read yet: left out here); at most the four listings per scan."""
    problems, per_scan, _alerts = simulate(seed, tmp_path, monkeypatch)
    assert [p for p in problems if "(not read)" not in p[0]] == []
    assert max(per_scan) <= 4


@pytest.mark.parametrize("static", [[GA], []], ids=["holds GA", "holds none"])
@pytest.mark.parametrize("seed", range(15))
def test_the_same_entries_in_any_split_of_scans_give_the_same_rating(tmp_path, monkeypatch, seed, static):
    """Roles that do not change, Graph that does not fail: every add is rated the same however the scans fall."""
    _problems, _per_scan, alerts = simulate(seed, tmp_path, monkeypatch, fail=0.0, static=static,
                                            kinds=["add", "add", "owner", "pim"])
    want = {"Global Administrator (active)"} if static else {"None - role-assignable only"}
    for m, told in alerts.items():
        assert {field for _s, field in told} == want and len({s for s, _f in told}) == 1, (m, told)


# ===================================================================== request counts
@pytest.mark.parametrize("what", ["member of the role group", "member of a new ordinary group", "member of an ordinary group"])
def test_role_listing_requests_in_a_day_of_constant_group_changes(tmp_path, monkeypatch, what):
    """A scan every 15 minutes (the default), each reading one new add made since the scan before. A member
    added to a role-assignable group after the copy was read - or to a group whose "Add group" entry does not say
    IsAssignableToRole false - reads the copy again: four listings (groups, role definitions, assignments,
    eligibilities - more with paging) at every scan, 384 a day; the release before listed the groups at most every 6 hours (4)."""
    start = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    clock = Clock(monkeypatch, start)
    graph = TimedGraph(clock, random.Random(0), [], 0.0, static=[GA])
    watch = Watch(tmp_path, graph)
    for n in range(96):
        clock.at = start + timedelta(minutes=15 * (n + 1))
        at = clock.at - timedelta(minutes=5)
        if what == "member of the role group":
            es = [add(n + 1, f"u{n}@contoso.com", at)]
        else:
            gid = f"bbbbbbbb-0000-4000-8000-{n:012d}" if what.startswith("member of a new") else "bbbbbbbb-0000-4000-8000-0"
            es = [add(1000 + n, f"u{n}@contoso.com", at, gid)]
            if what.startswith("member of a new"):
                es.append(entry(2000 + n, "Add group", category="GroupManagement", at=at - timedelta(seconds=30),
                                targets=[{"type": "Group", "id": gid, "displayName": f"Team {n}", "modifiedProperties": [
                                    {"displayName": "DisplayName", "newValue": f'["Team {n}"]'}]}]))
        graph.log += [(at, e) for e in es]
        watch.scan()
    calls = sum(graph.calls[p] for p in LISTINGS)
    assert calls == {"member of the role group": 384, "member of a new ordinary group": 384,
                     "member of an ordinary group": 16}[what], dict(graph.calls)


# ================================================================================== D: what holds
def test_an_entry_in_the_release_befores_owed_gap_is_rated_by_the_roles_and_a_fresh_install_tells_nothing_before(
        tmp_path, monkeypatch):
    line = datetime(2026, 12, 1, 10, 20, tzinfo=UTC)
    Clock(monkeypatch, line + timedelta(minutes=10))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path / "gap", graph)
    watch.state.set("checkpoint", line.isoformat())
    watch.state.set("audit_backlog", [[(line - timedelta(hours=2)).isoformat(), (line - timedelta(hours=1)).isoformat()]])
    inside = add(1, "eve@contoso.com", line - timedelta(minutes=90))
    told = add(2, "olga@contoso.com", line - timedelta(minutes=10))
    got = group_alerts(watch.scan(inside, told))
    assert (got["eve@contoso.com"].score, got["olga@contoso.com"].score) == (85, 60)
    fresh = Watch(tmp_path / "fresh", graph)
    assert group_alerts(fresh.scan(told))["olga@contoso.com"].score == 85
    assert fresh.state.get("told_line") == {"line": None, "gaps": []}


@pytest.mark.parametrize("overlap, asked_at", [
    (None, [0, 15, 30, 60, 105]),                       # (the default, 90 minutes: asked again after 45 at the latest)
    (30, [0, 15, 30, 45, 60, 75, 90, 105]),             # (half of 30 is 15: a scan every 15 minutes asks each time)
])
def test_without_a_copy_of_the_groups_a_failed_read_is_asked_again_within_half_the_overlap(tmp_path, monkeypatch,
                                                                                          overlap, asked_at):
    # with no copy to tell an add by, a pause longer than half the overlap would let an add pass unread for good -
    # the scans that read it again are over before RADAR asks again. Up to half of it, the pause doubles
    clock = Clock(monkeypatch, T9)
    graph = Graph()
    graph.role_groups = GraphError(503, "ServiceUnavailable", "Try again later.")
    watch = Watch(tmp_path, graph, **({} if overlap is None else {"overlap_minutes": overlap}))
    asked = []
    for n in range(8):
        clock.at = T9 + timedelta(minutes=15 * n)
        before = len([p for p, _ in graph.asked if p == GROUPS])
        watch.scan(add(n + 1, f"user{n}@contoso.com", clock.at - timedelta(minutes=1)))
        if len([p for p, _ in graph.asked if p == GROUPS]) > before:
            asked.append(15 * n)
    assert asked == asked_at



# ================================================================ E: what the scans kept, damaged - never the end of a scan
GONE = "aaaaaaaa-0000-4000-8000-0000000000d1"


def test_a_role_change_kept_with_a_time_that_is_no_time_is_let_go(tmp_path):
    """role_group_news: the time an entry was logged ("at") is read as a time at every scan - one kept that is none
    counts as not known, it does not end every scan."""
    watch = Watch(tmp_path)
    read = datetime.now(UTC).isoformat()
    watch.state.set("role_group_news", {"roles": {"e1": {"read": read, "at": "not a time", "groups": [ROLE_GROUP]}},
                                        "created": {}})
    watch.scan()
    assert watch.state.get("role_group_news")["roles"]["e1"]["at"] is None


@pytest.mark.parametrize("rating", [
    {},                                                                                   # (no part of it)
    {"factor": [60, "x"], "field": "a", "said": "b"},                                     # ("holds" missing)
    {"factor": [60, "x"], "field": "a", "said": "b", "holds": None},                      # (the roles it was rated by)
    {"factor": [60, "x"], "field": "a", "said": "b", "holds": None, "held": {}},         # (its roles' parts missing)
], ids=["empty", "no holds", "no roles", "roles without their parts"])
def test_a_told_group_change_whose_rating_misses_a_part_counts_as_not_rated(tmp_path, rating):
    watch = Watch(tmp_path)
    watch.state.set("group_told", {"privgroup|e9": {"at": "2026-11-03T10:01:00+00:00", "entries": [],
                                                    "rating": rating}})
    watch.scan()                                                         # (nothing read: the kept state is read all the same)
    assert "rating" not in watch.state.get("group_told")["privgroup|e9"]


def test_a_gone_group_kept_with_a_time_that_is_no_time_is_let_go(tmp_path):
    watch = Watch(tmp_path)
    watch.state.set("role_groups_seen", {"held": {}, "none": {}, "gone": {GONE: {
        "name": "Former Tier0", "at": "soon", "since": datetime.now(UTC).isoformat(), "active": [], "eligible": None}}})
    watch.scan(add(1, "eve@contoso.com", None, gid=GONE))
    assert watch.state.get("role_groups_seen")["gone"][GONE]["at"] is None                    # (not known)


def test_a_gone_group_kept_without_its_roles_counts_as_roles_not_read_and_does_not_end_the_scan(tmp_path):
    # role_groups_seen.gone[group] without "active" / "eligible" (a part missing, not damaged): the record is written
    # back whole - its roles not read (None) - and the add is told, rated by nothing the group held
    watch = Watch(tmp_path)
    watch.state.set("role_groups_seen", {"held": {}, "none": {}, "gone": {GONE: {
        "name": "Former Tier0", "at": (datetime.now(UTC) - timedelta(hours=5)).isoformat(),
        "since": (datetime.now(UTC) - timedelta(hours=1)).isoformat()}}})
    found = group_alerts(watch.scan(add(1, "eve@contoso.com", datetime.now(UTC) - timedelta(minutes=10), gid=GONE)))
    assert "its roles could not be read" in " ".join(why for _p, why in found["eve@contoso.com"].factors)
    gone = watch.state.get("role_groups_seen")["gone"][GONE]
    assert gone["active"] is None and gone["eligible"] is None


def test_a_role_change_kept_without_its_groups_counts_for_no_group_and_does_not_end_the_scan(tmp_path):
    # role_group_news.roles[entry] without "groups" (a part missing, not damaged): written back with none - the change
    # says nothing of any group's roles
    watch = Watch(tmp_path)
    read = datetime.now(UTC) - timedelta(hours=1)
    watch.state.set("role_group_news", {"roles": {"x1": {"read": read.isoformat(),
                                                         "at": (read - timedelta(hours=1)).isoformat(), "give": True}},
                                        "created": {}})
    found = group_alerts(watch.scan(add(2, "eve@contoso.com", datetime.now(UTC) - timedelta(minutes=10))))
    assert "eve@contoso.com" in found
    assert watch.state.get("role_group_news")["roles"]["x1"]["groups"] == []


def test_a_told_line_kept_in_another_shape_counts_as_none(tmp_path):
    """told_line ({"line": a time, "gaps": [...]}) that cannot be read is reset to "no line" - taken again from the
    bookmark it would be wrong, the bookmark has moved since (DirectoryAuditPlugin._told_before)."""
    watch = Watch(tmp_path)
    watch.state.set("checkpoint", "2026-11-03T10:00:00+00:00")
    watch.state.set("told_line", {"line": "not a time", "gaps": []})
    watch.scan()
    assert watch.state.get("told_line") == {"line": None, "gaps": []}
    watch.state.set("told_line", ["2026-11-03T10:00:00+00:00"])
    watch.scan()
    assert watch.state.get("told_line") == {"line": None, "gaps": []}


@pytest.mark.parametrize("key, value", [
    ("checkpoint", "not a time"),
    ("checkpoint", "0001-01-01T00:00:00+00:00"),                         # (the overlap before it is no date)
    ("support_cases", [{"id": "c1", "by": "zed@contoso.com", "at": "not a time"}]),
    ("audit_backlog", [["not a time", "2026-11-03T10:00:00+00:00"]]),
    ("role_groups_seen", {"held": {"g1": "not a time"}, "none": {}, "gone": {}}),
    ("role_groups_seen", {"held": {}, "none": {}, "later": {"g1": ["not a time"]}, "gone": {}}),
    ("consent_granted", {"app|delegated|mail.read": 5}),
    ("deletions", {"admin@contoso.com|2026-11-03": {"rows": [{"Time": 5, "Activity": "Delete user"}]}}),
    ("ca_exclusion_groups", {"at": "2026-11-03T10:00:00+00:00", "groups": {"g1": {"name": "X", "policies": "p1"}}}),
])
def test_a_kept_part_that_cannot_be_used_as_what_it_is_is_let_go_and_does_not_stop_the_scan(tmp_path, key, value):
    watch = Watch(tmp_path)
    watch.scan(added(1, "eve@contoso.com"))
    watch.state.set(key, value)
    assert "bob@contoso.com" in group_alerts(watch.scan(added(2, "bob@contoso.com")))


# ================================================================ F: what the copies of the groups said, in any order
def _copy(t, held):
    role_row = [["Global Administrator", "/", "62e90394-69f5-4237-9190-012177145e10"]]
    return {"at": t, "groups": {ROLE_GROUP: "Tier0 Admins"}, "active": {ROLE_GROUP: role_row} if held else {},
            "eligible": {}}


def _seen(copies):
    seen = {"held": {}, "none": {}}
    for c in copies:
        da.observe_copy(seen, c)
    return seen["held"].get(ROLE_GROUP), seen["none"].get(ROLE_GROUP)


def test_what_the_copies_say_of_a_group_is_the_same_whatever_order_they_are_taken_in():
    """10:00 none, 11:00 a role, 12:00 none - taken in any order (a copy read while the clock was ahead, then the clock
    put back): held at 11:00, none since 12:00."""
    copies = [_copy(T9 + timedelta(hours=1 + h), held) for h, held in ((0, False), (1, True), (2, False))]
    assert {_seen(order) for order in itertools.permutations(copies)} == {(T9 + timedelta(hours=2),
                                                                           T9 + timedelta(hours=3))}


def test_what_many_copies_say_of_a_group_is_the_same_whatever_order_they_are_taken_in():
    rng = random.Random(11)
    for _ in range(40):
        copies = [_copy(T9 + timedelta(minutes=rng.randrange(600)), rng.random() < 0.3)
                  for _ in range(rng.randrange(2, 10))]
        in_order = _seen(sorted(copies, key=lambda c: c["at"]))
        assert all(_seen(rng.sample(copies, len(copies))) == in_order for _ in range(10)), copies


def test_more_copies_listing_no_role_than_are_kept_leave_none_not_known_or_as_in_time_order():
    """Of the copies after the latest that listed a role, the first SEEN_LATER_KEPT + 1 times are kept: taken out of
    order beyond that, "none" is either what time order makes it, or not known (nothing is then taken off)."""
    assert da.SEEN_LATER_KEPT == 10
    nones = [_copy(T9 + timedelta(minutes=10 * n), False) for n in range(1, 16)]
    held = _copy(T9 + timedelta(minutes=125), True)                     # after the 12th copy listing none
    in_order = _seen(sorted([*nones, held], key=lambda c: c["at"]))
    assert in_order == (held["at"], T9 + timedelta(minutes=130))
    assert _seen([*nones, held]) in (in_order, (held["at"], None))
    assert _seen([*nones[:11], held, *nones[11:]]) == in_order        # (11 after it: all of them kept)


def test_a_role_taken_from_the_group_after_the_add_is_kept_whatever_else_one_scan_read(tmp_path, monkeypatch):
    """A first scan (or one after days off) reads, newest first: Global Administrator taken from the role group at
    10:05, eve added to it at 10:00, and 500 roles given to other groups before that. Of the role changes read, the
    newest 500 are kept - of what one scan read, the newest logged: the take is known, and the copy read after it that
    lists no role takes nothing off (60)."""
    Clock(monkeypatch, datetime(2026, 12, 1, 10, 20, tzinfo=UTC))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: []}                 # (the copy is read after the take)
    others = [entry(100 + n, "Add member to role", f"ops{n % 7}@contoso.com",
                    targets=[role("Reader"), group(f"bbbbbbbb-0000-4000-8000-{n:012d}")],
                    at=datetime(2026, 12, 1, 9, 59, tzinfo=UTC) - timedelta(seconds=5 * n)) for n in range(500)]
    taken = entry(2, "Remove member from role", at=datetime(2026, 12, 1, 10, 5, tzinfo=UTC),
                  targets=[role("Global Administrator"), group(ROLE_GROUP)])
    added_then = add(1, "eve@contoso.com", datetime(2026, 12, 1, 10, 0, tzinfo=UTC))
    f = group_alerts(Watch(tmp_path, graph).scan(taken, added_then, *others))["eve@contoso.com"]
    assert f.score >= 60, (f.score, f.factors)


def test_a_group_created_last_is_kept_whatever_else_one_scan_read(tmp_path):
    """Of the groups created that one scan read, the newest 500 are kept - the newest logged."""
    watch = Watch(tmp_path)
    created = [entry(n, "Add group", category="GroupManagement", at=T9 - timedelta(seconds=5 * n),
                     targets=[{"type": "Group", "id": f"cccccccc-0000-4000-8000-{n:012d}", "displayName": f"G{n}",
                               "modifiedProperties": []}]) for n in range(501)]
    ctx = PluginContext(plugin_id="directory_audit", graph=watch.graph, settings=watch.settings,
                        enabled_rules=watch.rules, state=watch.state, data_dir=watch.dir, log=logging.getLogger("test"))
    news = da.DirectoryAuditPlugin._group_news(ctx, created, T9 + timedelta(minutes=5))
    assert "cccccccc-0000-4000-8000-000000000000" in news["created"] and len(news["created"]) == 500
    assert "cccccccc-0000-4000-8000-000000000500" not in news["created"]


# ================================================================ G: what a copy says, as the alert tells it
def test_a_role_group_add_is_told_where_mfa_exclusion_groups_are_watched_too(tmp_path):
    watch = Watch(tmp_path)
    watch.graph.policies = [{"id": "p1", "displayName": "Require MFA", "state": "enabled",
                             "grantControls": {"builtInControls": ["mfa"]},
                             "conditions": {"users": {"includeUsers": ["All"], "excludeGroups": [EXCLUDED]}}}]
    found = watch.scan(added(1, "eve@contoso.com"), core_add(2, "zed@contoso.com", gid=EXCLUDED, who=ADMIN, app=False))
    assert set(group_alerts(found)) == {"eve@contoso.com"}
    assert [f.rule_id for f in found if f.rule_id == "mfa_exclusion_change"] == ["mfa_exclusion_change"]


def test_a_copy_that_listed_no_role_before_the_add_takes_the_points_off_again(tmp_path, monkeypatch):
    """Global Administrator is taken from the group without an entry RADAR reads (a time-bound role that ran out); each
    add has the copy read again: a copy read before the add that listed none, after the last that listed one, takes
    the points off (35); with only a copy before the add that listed one, nothing is taken off (60)."""
    clock = Clock(monkeypatch, T9)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)

    def add_now(i, member):
        return group_alerts(watch.scan(group_change(i, "add", clock.at - timedelta(minutes=5), member)))[member]

    assert add_now(1, "anna@contoso.com").score == 85                   # read after the add: Global Administrator
    graph.roles[ROLE_LISTS[0]] = []
    clock.at = T9 + timedelta(hours=1)
    bob = add_now(2, "bob@contoso.com")
    assert bob.score == 60 and "before this change" in bob.factors[1][1], bob.factors
    clock.at = T9 + timedelta(hours=2)
    carl = add_now(3, "carl@contoso.com")
    assert carl.score == 35, carl.factors
    assert graph.role_reads() == 3


def test_a_late_add_read_after_a_copy_listed_a_role_takes_nothing_off(tmp_path, monkeypatch):
    """The copy read after the add listed a role, the next lists none: an add delivered late is not rated
    "role-assignable only"."""
    clock = Clock(monkeypatch, T9)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    late = group_change(9, "add", T9 - timedelta(minutes=30), "eve@contoso.com")       # delivered two scans later
    watch.scan(group_change(1, "add", T9 - timedelta(minutes=2), "anna@contoso.com"))  # copy at 09:00: a role
    graph.roles[ROLE_LISTS[0]] = []
    clock.at = T9 + timedelta(hours=1)
    watch.scan(group_change(2, "add", clock.at - timedelta(minutes=2), "bob@contoso.com"))  # copy at 10:00: none
    clock.at = T9 + timedelta(hours=1, minutes=10)
    eve = group_alerts(watch.scan(late))["eve@contoso.com"]
    assert eve.score == 60 and "after this change" in eve.factors[1][1], eve.factors


def test_the_advice_of_a_change_told_again_is_of_the_roles_it_was_rated_by(tmp_path, monkeypatch):
    """PIM for Groups: "requested" read at 09:05 while the group holds Global Administrator (85, "they apply to the new
    member at once"). The role is taken from the group at 09:10; "completed" (09:12) is read at 09:20 with the copy read
    again (no role now). The change is told as first rated - and what to do is said of the roles it was rated by: the
    group was never only eligible for anything."""
    clock = Clock(monkeypatch, T9 + timedelta(minutes=5))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    requested = pim_at(1, "Add member to role in PIM requested (permanent)", "eve@contoso.com", T9)
    first = group_alerts(watch.scan(requested))["eve@contoso.com"]
    assert first.score == 85
    clock.at = T9 + timedelta(minutes=20)
    graph.roles[ROLE_LISTS[0]] = []
    taken = entry(3, "Remove member from role", at=T9 + timedelta(minutes=10),
                  targets=[role("Global Administrator"), group(ROLE_GROUP)])
    completed = pim_at(2, "Add member to role in PIM completed (permanent)", "eve@contoso.com",
                       T9 + timedelta(minutes=12))
    f = group_alerts(watch.scan(completed, taken))["eve@contoso.com"]
    assert "only eligible" not in f.recommendation and f.recommendation == first.recommendation, f.recommendation



@pytest.mark.parametrize("n, whole", [(26, True), (27, False)])
def test_the_roles_of_a_group_are_shown_in_up_to_five_hundred_characters(n, whole):
    # 26 roles of 17 characters each, "; " between them: 492 characters - all shown; 27: 511 - cut, the rest counted
    rows = [[f"Role {i:03d}", "/", f"t{i}"] for i in range(n)]
    _factor, field, _said, _holds = da.group_roles_rating({"active": rows, "eligible": [], "at": T9}, T9)
    names = "; ".join(f"Role {i:03d} (active)" for i in range(n))
    assert (field == names) is whole and len(field) <= 500 and field.endswith("Role 025 (active)" if whole else "more)")


# ================================================================ H: reading the groups' roles - failures and pauses
@pytest.mark.parametrize("failing", [GROUPS, ROLE_LISTS[0], ROLE_LISTS[1]])
def test_a_read_of_the_role_groups_that_failed_for_a_passing_reason_is_kept_as_failed(tmp_path, failing):
    """A passing failure of the groups, their roles or their eligibilities is kept: RADAR waits between tries."""
    class Flaky(Graph):
        def get_all(self, path, params=None, max_pages=None):
            if path == failing:
                raise GraphError(503, "ServiceUnavailable", "Try again later.")
            yield from super().get_all(path, params, max_pages)

    watch = Watch(tmp_path, Flaky())
    watch.scan(added(1, "eve@contoso.com"))
    failed = watch.state.get("role_groups_failed")
    assert failed is not None and failed["streak"] == 1 and failed["refused"] is False


@pytest.mark.parametrize("status, reads", [(400, [1, 1, 2]), (403, [1, 1, 2]), (503, [2, 3, 3])])
def test_eligibilities_refused_are_asked_for_again_after_six_hours_and_a_passing_failure_at_the_next_scan(
        tmp_path, monkeypatch, status, reads):
    """Eligible roles of the groups refused (400: no Entra ID P2 licence, 403: no permission - most installations): not
    readable, kept so, and not asked for again while the copy is kept (EXCLUSION_CACHE_HOURS: 6 hours). A passing
    failure (503): asked for again at the next scan - then after 15 minutes, 30 ... (The adds are logged before the
    copy was read - delivered late: they do not have it read again.)"""
    clock = Clock(monkeypatch, T9)
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [], ROLE_LISTS[1]: GraphError(status, "Refused", "Not now.")}
    watch = Watch(tmp_path, graph)
    watch.scan(add(1, "eve@contoso.com", T9 - timedelta(minutes=5)))
    asked = []
    for n, minutes in enumerate((10, 6 * 60 - 1, 6 * 60), start=2):
        clock.at = T9 + timedelta(minutes=minutes)
        watch.scan(add(n, f"user{n}@contoso.com", T9 - timedelta(minutes=5 - n)))
        asked.append(graph.role_reads("roleEligibilitySchedules"))
    assert asked == reads


def test_a_failed_role_read_waits_fifteen_minutes_after_the_second_failure_then_doubles_up_to_six_hours(tmp_path):
    watch = Watch(tmp_path)
    ctx = PluginContext(plugin_id="directory_audit", graph=watch.graph, settings=watch.settings,
                        enabled_rules=watch.rules, state=watch.state, data_dir=watch.dir, log=logging.getLogger("test"))

    def paused(streak, minutes_ago, refused=False, usable=True):
        watch.state.set("role_groups_failed", {"at": (T9 - timedelta(minutes=minutes_ago)).isoformat(),
                                               "streak": streak, "refused": refused})
        return da.DirectoryAuditPlugin._role_read_paused(ctx, T9, usable)

    assert not paused(1, 0)                                              # a first failure: tried at the next scan
    assert paused(2, 14) and not paused(2, 15)
    assert paused(3, 29) and not paused(3, 30)
    assert paused(40, 6 * 60 - 1) and not paused(40, 6 * 60)           # never longer than EXCLUSION_CACHE_HOURS
    assert paused(1, 6 * 60 - 1, refused=True) and not paused(1, 6 * 60, refused=True)
    assert paused(40, 44, usable=False) and not paused(40, 45, usable=False)   # half the overlap (90 minutes)
    watch.settings["overlap_minutes"] = 30
    assert paused(40, 14, usable=False) and not paused(40, 15, usable=False)   # half of 30 minutes set


@pytest.mark.parametrize("status", ["Canceled", "Cancelled", "Denied", "Failed", "Revoked", "PendingApproval",
                                    "PendingProvisioning", "PendingAdminDecision", "PendingScheduledCreation",
                                    "PendingRevocation"])
def test_an_eligibility_not_in_force_by_its_status(status):
    assert entra.in_force({"status": status}, None) is False
    assert entra.in_force({"status": "Provisioned"}, None) is True


# ================================================================ I: at the update - PIM for Groups
def test_the_second_entry_of_a_pim_group_assignment_of_the_day_of_the_update_brings_nothing_back(tmp_path,
                                                                                                 monkeypatch):
    """The release before told "requested" (10:20 - 50 min = 09:30) at 50 and the user dismissed it; its bookmark is
    10:20. "completed" of the same assignment, logged 10:22 (delivered late, or approved later), is read by the first
    scan of this version - without "requested", which lies before the overlap. Same alert key: rated as the version
    before rated it, the dismissed alert stays dismissed. (The release before's alert is stood in for by this version's
    rating of the told entry: 50, the same.)"""
    line = datetime(2026, 12, 1, 10, 20, tzinfo=UTC)
    Clock(monkeypatch, line + timedelta(minutes=10))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    ac = AlertCenter(Store(":memory:"))
    before = Watch(tmp_path / "before", graph)
    before.state.set("checkpoint", line.isoformat())
    requested = pim_at(11, "Add eligible member to role in PIM requested (permanent)", "eve@contoso.com",
                       line - timedelta(minutes=50))
    first = [a for a in ac.ingest("directory_audit", before.scan(requested)) if a.rule_id == "privileged_group"]
    assert [a.score for a in first] == [50]
    ac.dismiss([first[0].id])
    after = Watch(tmp_path / "after", graph)
    after.state.set("checkpoint", line.isoformat())                       # as the release before left it
    completed = pim_at(12, "Add eligible member to role in PIM completed (permanent)", "eve@contoso.com",
                       line + timedelta(minutes=2))
    found = group_alerts(after.scan(completed))["eve@contoso.com"]
    assert da.RATED_BEFORE in [why for _p, why in found.factors], found.factors
    popped = [(a.key, a.score) for a in ac.ingest("directory_audit", [found]) if a.rule_id == "privileged_group"]
    assert popped == [] and ac.get(first[0].id).status == "dismissed", (popped, ac.get(first[0].id).status)


def test_a_pim_group_assignment_of_a_day_after_the_update_is_rated_by_the_groups_roles(tmp_path, monkeypatch):
    line = datetime(2026, 12, 1, 10, 20, tzinfo=UTC)
    clock = Clock(monkeypatch, line + timedelta(minutes=10))
    graph = Graph()
    graph.roles = {ROLE_LISTS[0]: [holding("Global Administrator")], ROLE_LISTS[1]: []}
    watch = Watch(tmp_path, graph)
    watch.state.set("checkpoint", line.isoformat())
    watch.scan()
    clock.at = line + timedelta(days=1)
    found = group_alerts(watch.scan(pim_at(1, "Add eligible member to role in PIM completed (permanent)",
                                           "eve@contoso.com", clock.at - timedelta(minutes=5))))["eve@contoso.com"]
    assert da.RATED_BEFORE not in [why for _p, why in found.factors] and found.score > 50, found.factors
