"""An account that holds an admin role through a group - a role-assignable group it is a member of - holds the role:
it counts as an admin wherever roles count (its context, its rating, the Search page, the live map), and where its
roles are shown, a role it holds only through a group says through which. The members are read with every read of
the accounts: one request per group that holds a role, none when no group does; a group whose members cannot be read
is said as the copy's other gaps are and read again by the next scan, and so are the groups beyond what one read
asks for.

Made-up data only: contoso.com, made-up ids."""
import json
import logging
from datetime import timedelta

import pytest

from conftest import T0, make_signin

from radar import search
from radar.graph import GraphError
from radar.mapview import data
from radar.plugins.signin_threats import accounts as accounts_mod
from radar.plugins.signin_threats.accounts import AccountDirectory, read_missing, sync_directory
from radar.plugins.signin_threats.scoring import Assessor

from earlier_version import earlier_version  # noqa: F401  (the release before, run side by side)
from test_account_context import FakeGraph

TIER0, HELPDESK, NESTED, APP = "g-tier0", "g-helpdesk", "g-nested", "sp-backup"
USERS = [
    {"id": "u-ann", "userPrincipalName": "ann.lee@contoso.com", "displayName": "Ann Lee", "accountEnabled": True},
    {"id": "u-ben", "userPrincipalName": "ben.ito@contoso.com", "displayName": "Ben Ito", "accountEnabled": True},
    {"id": "u-cleo", "userPrincipalName": "cleo.ray@contoso.com", "displayName": "Cleo Ray", "accountEnabled": True},
]
THROUGH_TIER0 = "Global Administrator (through the group Tier-0 Admins)"


def user(uid):
    return {"@odata.type": "#microsoft.graph.user", "id": uid}


class GroupGraph(FakeGraph):
    """The tenant of test_account_context, and: the role-assignable group Tier-0 Admins holds Global Administrator - Ann,
    Ben, Chris Admin (who holds it himself as well) and, through a group inside it, Cleo are its members -; Helpdesk
    Admins holds User Administrator (Ben); an application holds a role too. Notes every listing asked for (``asked``);
    ``fails`` maps a group to the error reading its members raises, ``listing`` is the error reading the role-assignable
    groups raises (None: they are read)."""

    def __init__(self):
        super().__init__()
        self.pages["/v1.0/users"] = self.pages["/v1.0/users"] + USERS
        self.pages["/v1.0/roleManagement/directory/roleAssignments"] = [
            {"principalId": "u-admin", "roleDefinitionId": "r-ga"},
            {"principalId": TIER0, "roleDefinitionId": "r-ga"},
            {"principalId": APP, "roleDefinitionId": "r-ua"},
            {"principalId": HELPDESK, "roleDefinitionId": "r-ua"},
        ]
        self.groups = {TIER0: "Tier-0 Admins", HELPDESK: "Helpdesk Admins", "g-spare": "Spare Admins"}
        # (Entra lets no group be a member of a role-assignable group; were one, its users would be members as well)
        self.members = {TIER0: [user("u-ann"), user("u-ben"), {"@odata.type": "#microsoft.graph.group", "id": NESTED},
                                user("u-cleo"), user("u-admin")],
                        HELPDESK: [user("u-ben")]}
        self.asked, self.fails, self.listing = [], {}, None

    def get_all(self, path, params=None, max_pages=None):
        self.asked.append(path)
        if path == "/v1.0/groups" and "isAssignableToRole" in (params or {}).get("$filter", ""):
            if self.listing is not None:
                raise self.listing
            yield from ({"id": g, "displayName": n} for g, n in self.groups.items())
            return
        gid = path.split("/")[3] if path.startswith("/v1.0/groups/") else ""
        if path.endswith("/transitiveMembers") and gid in self.groups:
            if gid in self.fails:
                raise self.fails[gid]
            yield from self.members.get(gid, [])
            return
        yield from super().get_all(path, params, max_pages)

    def reads(self, what):
        return sum(1 for p in self.asked if p == what)


def members_read(graph):
    return sorted(p.split("/")[3] for p in graph.asked
                  if p.endswith("/transitiveMembers") and p.split("/")[3] in graph.groups)


# ------------------------------------------------------------------ counted as an admin, shown with the group
def test_the_members_of_a_group_that_holds_a_role_hold_it_and_say_through_which_group(history):
    d = sync_directory(GroupGraph(), T0)
    ann, ben, cleo, chris = (d.get(u) for u in ("u-ann", "u-ben", "u-cleo", "u-admin"))
    for acct in (ann, cleo):
        assert acct.roles == ["Global Administrator"] and acct.privileged_tier == 2, acct.upn
        assert acct.roles_via == {"Global Administrator": ["Tier-0 Admins"]}
        assert f"admin: {THROUGH_TIER0}" in acct.context(T0)
    assert ben.roles == ["Global Administrator", "User Administrator"]
    assert ben.roles_via == {"Global Administrator": ["Tier-0 Admins"], "User Administrator": ["Helpdesk Admins"]}
    assert ("admin: " + THROUGH_TIER0 + ", User Administrator (through the group Helpdesk Admins)") in ben.context(T0)
    # held directly and through the group: shown once, as his own
    assert chris.roles == ["Global Administrator"] and chris.roles_via == {}
    assert "admin: Global Administrator · " in chris.context(T0) and "through" not in chris.context(T0)
    # the rating: as any holder of the role (the names compared stay the plain names)
    factors = Assessor.account_factors(ann, make_signin(0, user_id="u-ann", upn="ann.lee@contoso.com"))
    assert [(f.points, f.text) for f in factors] == [(20, "Highly privileged account (Global Administrator)")]
    # the live map's tag, and the Search page: the hit and the account's facts
    assert "admin" in data.account_tags(d, "u-ann")
    assert [h.note for h in search.search("ann lee", history, d, [], T0).hits["account"]] == [THROUGH_TIER0]
    facts = {f.label: f.value for f in search.account_view("u-ann", history, d, [], T0).facts}
    assert facts["Roles"] == THROUGH_TIER0
    assert {f.label: f.value for f in search.account_view("u-admin", history, d, [], T0).facts}["Roles"] == \
        "Global Administrator"


def test_a_role_excluded_from_mfa_is_excluded_for_who_holds_it_through_a_group():
    graph = GroupGraph()
    # (a policy names a role by its template id - a built-in role's id is its template id: r-ga here)
    policy = {"id": "p9", "displayName": "MFA for everyone", "state": "enabled", "grantControls": {"builtInControls": ["mfa"]},
              "conditions": {"users": {"includeUsers": ["All"], "excludeRoles": ["r-ga"]}}}
    graph.get = lambda path, params=None: ({"value": [policy]} if path == "/v1.0/identity/conditionalAccess/policies"
                                           else FakeGraph.get(graph, path, params))
    d = sync_directory(graph, T0)
    assert d.get("u-ann").mfa_excluded == ["MFA for everyone (role Global Administrator)"]
    assert d.get("u-admin").mfa_excluded == ["MFA for everyone (role Global Administrator)"]   # (as before)
    assert d.get("u-joan").mfa_excluded == []


# ------------------------------------------------------------------ what it costs
def test_one_request_per_group_that_holds_a_role_and_none_when_no_group_holds_one():
    graph = GroupGraph()
    sync_directory(graph, T0)
    assert graph.reads("/v1.0/groups") == 1                       # the groups that can hold roles: one listing
    assert members_read(graph) == [HELPDESK, TIER0]                 # a request per group that holds a role - not per role,
    assert not [p for p in graph.asked if APP in p or NESTED in p]  # not per member; nothing for the application
    assert "/v1.0/roleManagement/directory/roleEligibilitySchedules" not in graph.asked

    class Counted(FakeGraph):   # (roles held by accounts only)
        def get_all(self, path, params=None, max_pages=None):
            asked.append(path)
            yield from super().get_all(path, params, max_pages)

    asked = []
    d = sync_directory(Counted(), T0)
    assert d.get("u-admin").roles == ["Global Administrator"]
    assert "/v1.0/groups" not in asked and not [p for p in asked if p.endswith("/transitiveMembers")
                                                and p.split("/")[3] not in ("g-nomfa", "g-admins")]  # (MFA exclusions)


def test_hundreds_of_groups_are_read_a_portion_at_a_time_and_nothing_is_said_of_it(tmp_path):
    graph = GroupGraph()
    many = [f"g-role{i:03d}" for i in range(2 * accounts_mod.ROLE_GROUP_READS + 30)]
    for i, gid in enumerate(many):
        uid = f"u-many{i:03d}"
        graph.pages["/v1.0/users"].append({"id": uid, "userPrincipalName": f"admin{i:03d}@contoso.com", "accountEnabled": True})
        graph.pages["/v1.0/roleManagement/directory/roleAssignments"].append({"principalId": gid, "roleDefinitionId": "r-ua"})
        graph.groups[gid], graph.members[gid] = f"Role group {i:03d}", [user(uid)]
    d = sync_directory(graph, T0)
    assert len(members_read(graph)) == accounts_mod.ROLE_GROUP_READS      # one read of the accounts asks so many ...
    assert d.unread == {} and len(d.role_groups_unread) == len(many) + 2 - accounts_mod.ROLE_GROUP_READS
    path = tmp_path / "accounts.json"
    d.save(path)
    for _scan in range(2):                                                # ... the next scans the rest, a portion each
        graph.asked.clear()
        d = AccountDirectory.load(path)
        assert read_missing(graph, d) is True
        d.save(path)
        assert len(members_read(graph)) <= accounts_mod.ROLE_GROUP_READS and d.unread == {}
    d = AccountDirectory.load(path)
    assert d.role_groups_unread == {} and read_missing(graph, d) is False
    assert all(d.get(f"u-many{i:03d}").roles == ["User Administrator"] for i in range(len(many)))
    assert d.get("u-ann").roles_via == {"Global Administrator": ["Tier-0 Admins"]}


# ------------------------------------------------------------------ what cannot be read
@pytest.mark.parametrize("status, why", [(500, "Graph 500 serviceError"), (404, "it does not exist any more")])
def test_a_group_whose_members_cannot_be_read_is_said_and_read_by_the_next_scan(tmp_path, status, why):
    graph = GroupGraph()
    graph.fails[TIER0] = GraphError(status, "serviceError" if status == 500 else "Request_ResourceNotFound", "Try again.")
    d = sync_directory(graph, T0)
    assert d.get("u-admin").roles == ["Global Administrator"] and d.get("u-joan").pim_roles   # the accounts are read
    assert d.get("u-ben").roles == ["User Administrator"]                                     # ... the other group too
    assert d.get("u-ann").roles == [] and d.get("u-ann").privileged_tier == 0                  # (not known yet)
    notes = [n for n in d.unread if n.startswith("the group Tier-0 Admins that holds admin roles (")]
    assert len(notes) == 1 and why in notes[0] and d.unread[notes[0]] is False, d.unread
    assert notes[0].endswith("; its members are not counted as holding its roles)")
    path = tmp_path / "accounts.json"
    d.save(path)
    # the next scan reads that group again - and only it
    del graph.fails[TIER0]
    graph.asked.clear()
    d = AccountDirectory.load(path)
    assert read_missing(graph, d) is True
    assert members_read(graph) == [TIER0] and "/v1.0/users" not in graph.asked
    assert d.get("u-ann").roles_via == {"Global Administrator": ["Tier-0 Admins"]} and d.unread == {}
    assert d.get("u-admin").roles_via == {} and d.role_groups_unread == {}


def test_a_group_whose_members_may_not_be_read_is_no_failure_to_tell(caplog):
    graph = GroupGraph()
    graph.fails[TIER0] = GraphError(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
    with caplog.at_level(logging.INFO, logger=accounts_mod.log.name):
        d = sync_directory(graph, T0)
    assert d.unread == {} and d.role_groups_unread == {} and d.get("u-ann").roles == []
    assert d.get("u-ben").roles == ["User Administrator"]
    said = [r for r in caplog.records if "no permission" in r.getMessage()]
    assert len(said) == 1 and said[0].levelno == logging.INFO and "Tier-0 Admins" in said[0].getMessage()
    assert read_missing(graph, d) is False                       # (not asked again before the next read of the accounts)
    del graph.fails[TIER0]
    assert sync_directory(graph, T0 + timedelta(hours=12)).get("u-ann").roles == ["Global Administrator"]


@pytest.mark.parametrize("status", [503, 403])
def test_the_groups_that_can_hold_roles_not_readable(status):
    graph = GroupGraph()
    graph.listing = GraphError(status, "x", "The service is temporarily unavailable." if status == 503 else "Denied.")
    d = sync_directory(graph, T0)
    assert d.get("u-admin").roles == ["Global Administrator"] and d.get("u-ann").roles == []
    assert members_read(graph) == []
    if status == 403:   # a permission not given: said in the log, not with every scan
        assert d.unread == {} and d.role_groups_unread == {}
        return
    assert [n.split(" (")[0] for n in d.unread] == ["the groups that hold admin roles"]
    graph.listing = None
    assert read_missing(graph, d) is True and d.get("u-ann").roles == ["Global Administrator"] and d.unread == {}


def test_told_as_the_copys_other_gaps_are(tmp_path, monkeypatch):
    from radar.plugins.signin_threats import SignInThreatsPlugin

    from test_fix_directory import _manager, _reads_from

    _cfg, pm = _manager(tmp_path)
    graph = GroupGraph()
    graph.fails[TIER0] = GraphError(503, "serviceUnavailable", "The service is temporarily unavailable.")
    _reads_from(monkeypatch, graph)
    p = SignInThreatsPlugin()
    first = pm.build_context("signin_threats")
    p._accounts(first, T0)
    assert not first.failing                                        # failing once is no news: logged, read again
    second = pm.build_context("signin_threats")
    p._accounts(second, T0 + timedelta(minutes=10))
    assert [n.split(" (")[0] for n in second.failing] == ["the group Tier-0 Admins that holds admin roles"]
    del graph.fails[TIER0]
    third = pm.build_context("signin_threats")
    d = p._accounts(third, T0 + timedelta(minutes=20))
    assert not third.failing and d.get("u-ann").privileged_tier == 2 and graph.reads("/v1.0/users") == 1


# ------------------------------------------------------------------ eligible through a group
def test_eligible_through_a_group_counts_once_activated_as_eligible_directly_does():
    """RADAR knows the roles an account may activate (PIM) from the activations of the last 30 days - it does not read
    the eligibilities (Entra ID P2 and a permission RADAR does not ask for). A member of a group that is eligible for a
    role activates it for themselves (Microsoft: "Each member of the group is then eligible to activate the role
    assignment"): the activation is theirs, and counts as anyone's."""
    graph = GroupGraph()
    graph.pages["/v1.0/roleManagement/directory/roleEligibilitySchedules"] = [
        {"principalId": TIER0, "roleDefinitionId": "r-ua", "status": "Provisioned"}]
    graph.pages["/v1.0/auditLogs/directoryAudits"] = graph.pages["/v1.0/auditLogs/directoryAudits"] + [
        {"initiatedBy": {"user": {"id": "u-cleo"}},
         "targetResources": [{"type": "Role", "displayName": "Security Administrator"}]}]
    d = sync_directory(graph, T0)
    cleo = d.get("u-cleo")
    assert cleo.pim_roles == ["Security Administrator"] and cleo.privileged_tier == 2
    assert "Security Administrator (PIM)" in cleo.context(T0)
    assert "/v1.0/roleManagement/directory/roleEligibilitySchedules" not in graph.asked


# ------------------------------------------------------------------ the copy on disk
def test_the_copy_keeps_through_which_group_and_what_is_still_to_be_read(tmp_path):
    graph = GroupGraph()
    graph.fails[HELPDESK] = GraphError(500, "serviceError", "Try again.")
    d = sync_directory(graph, T0)
    path = tmp_path / "accounts.json"
    d.save(path)
    again = AccountDirectory.load(path)
    assert again.accounts == d.accounts                              # (an account compares with through which group)
    assert again.get("u-ann").roles_via == {"Global Administrator": ["Tier-0 Admins"]}
    assert again.role_groups_unread == {HELPDESK: ["User Administrator"]} and again.unread == d.unread
    kept = json.loads(path.read_text(encoding="utf-8"))
    # beside the accounts, never in them: a RADAR before builds each account from exactly the fields it knows
    assert all("roles_via" not in row for row in kept["accounts"].values())


RELEASE_COPY = """
from datetime import datetime, timezone
from pathlib import Path
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
path = Path(sys.argv[1])
if path.exists():   # the copy this version wrote, read by the release before
    d = AccountDirectory.load(path)
    print(json.dumps({u: a.roles for u, a in sorted(d.accounts.items())}))
else:               # a copy as the release before writes it
    d = AccountDirectory({"u-ann": AccountInfo("u-ann", "ann.lee@contoso.com", "Ann Lee"),
                          "u-admin": AccountInfo("u-admin", "chrisadmin@contoso.com", roles=["Global Administrator"])},
                         datetime(2026, 11, 9, 12, 0, tzinfo=timezone.utc))
    d.unread = {"the break-glass group g-bg (Graph 503 x; sign-ins of its members are not judged as break-glass)": False}
    d.save(path)
    print(json.dumps("saved"))
"""


def test_a_copy_of_the_release_before_is_read_as_it_was_and_it_reads_this_one(earlier_version, tmp_path):  # noqa: F811
    old = tmp_path / "old" / "accounts.json"
    old.parent.mkdir()
    assert earlier_version(RELEASE_COPY, old) == "saved"
    d = AccountDirectory.load(old)
    assert d.get("u-admin").roles == ["Global Administrator"] and d.get("u-admin").roles_via == {}
    assert d.get("u-ann").roles == [] and d.role_groups_unread == {} and len(d.unread) == 1
    assert all(a.roles_via == {} for a in d.accounts.values())
    # ... and the release before reads the copy this version writes (installing it again must not break its scans)
    new = tmp_path / "new" / "accounts.json"
    new.parent.mkdir()
    graph = GroupGraph()
    graph.fails[HELPDESK] = GraphError(500, "serviceError", "Try again.")
    sync_directory(graph, T0).save(new)
    roles = earlier_version(RELEASE_COPY, new)
    assert roles["u-ann"] == ["Global Administrator"] and roles["u-admin"] == ["Global Administrator"]
