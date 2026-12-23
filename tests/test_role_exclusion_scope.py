"""A Conditional Access policy that excludes a directory role excludes who holds that role for the whole tenant, and
only a built-in role: Microsoft's role condition does not apply to a role assignment scoped to an administrative unit
or a single object, nor to a custom role. RADAR marks "excluded from MFA (role X)" only for those - held directly or
through a group (Microsoft does not say whether a role exclusion applies to a role held through a group: RADAR counts
it as applying). The roles themselves are shown and count as before. Made-up data only: contoso.com, made-up ids."""
import json

from conftest import T0

from radar.plugins.signin_threats.accounts import AccountDirectory, read_missing, sync_directory
from test_account_context import FakeGraph
from test_roles_through_groups import HELPDESK, TIER0, GroupGraph

EXCLUDED = "MFA for everyone (role {})"
AU = "/administrativeUnits/00000000-0000-4000-8000-0000000000a1"


def tenant(*assignments, roles=("r-ga", "r-ua", "r-custom")):
    """GroupGraph with these role assignments and a policy excluding ``roles`` from MFA; r-custom is a custom role."""
    graph = GroupGraph()
    graph.pages["/v1.0/roleManagement/directory/roleDefinitions"] = [
        {"id": "r-ga", "displayName": "Global Administrator", "templateId": "r-ga", "isBuiltIn": True},
        {"id": "r-ua", "displayName": "User Administrator", "templateId": "r-ua", "isBuiltIn": True},
        {"id": "r-custom", "displayName": "Contoso Helpdesk", "templateId": "r-custom", "isBuiltIn": False}]
    graph.pages["/v1.0/roleManagement/directory/roleAssignments"] = list(assignments)
    policy = {"id": "p9", "displayName": "MFA for everyone", "state": "enabled", "grantControls": {"builtInControls": ["mfa"]},
              "conditions": {"users": {"includeUsers": ["All"], "excludeRoles": list(roles)}}}
    graph.get = lambda path, params=None: ({"value": [policy]} if path == "/v1.0/identity/conditionalAccess/policies"
                                           else FakeGraph.get(graph, path, params))
    return graph


def excluded(d, uid):
    return d.get(uid).mfa_excluded


def test_a_role_held_for_the_whole_tenant_excludes_directly_and_through_a_group():
    d = sync_directory(tenant({"principalId": "u-admin", "roleDefinitionId": "r-ga", "directoryScopeId": "/"},
                              {"principalId": TIER0, "roleDefinitionId": "r-ga", "directoryScopeId": "/"}), T0)
    assert excluded(d, "u-admin") == [EXCLUDED.format("Global Administrator")]
    assert excluded(d, "u-ann") == [EXCLUDED.format("Global Administrator")]          # (through Tier-0 Admins)


def test_a_role_held_in_an_administrative_unit_or_on_one_object_excludes_nobody():
    d = sync_directory(tenant({"principalId": "u-admin", "roleDefinitionId": "r-ga", "directoryScopeId": AU},
                              {"principalId": HELPDESK, "roleDefinitionId": "r-ua", "directoryScopeId": AU},
                              {"principalId": "u-cleo", "roleDefinitionId": "r-ua",
                               "directoryScopeId": "/00000000-0000-4000-8000-0000000000b2"}), T0)
    assert excluded(d, "u-admin") == excluded(d, "u-ben") == excluded(d, "u-cleo") == []
    assert d.get("u-admin").roles == ["Global Administrator"]                          # still shown, still counts
    assert d.get("u-ben").roles_via == {"User Administrator": ["Helpdesk Admins"]}
    assert d.get("u-admin").privileged_tier == 2


def test_a_custom_role_excludes_nobody():
    d = sync_directory(tenant({"principalId": "u-cleo", "roleDefinitionId": "r-custom", "directoryScopeId": "/"}), T0)
    assert excluded(d, "u-cleo") == [] and d.get("u-cleo").roles == ["Contoso Helpdesk"]


def test_one_assignment_for_the_whole_tenant_is_enough():
    """Ben holds User Administrator in an administrative unit himself and for the whole tenant through a group."""
    d = sync_directory(tenant({"principalId": "u-ben", "roleDefinitionId": "r-ua", "directoryScopeId": AU},
                              {"principalId": HELPDESK, "roleDefinitionId": "r-ua", "directoryScopeId": "/"}), T0)
    assert excluded(d, "u-ben") == [EXCLUDED.format("User Administrator")]


def test_an_assignment_that_names_no_scope_is_for_the_whole_tenant_as_before():
    d = sync_directory(tenant({"principalId": "u-admin", "roleDefinitionId": "r-ga"}), T0)
    assert excluded(d, "u-admin") == [EXCLUDED.format("Global Administrator")]


def test_the_copy_keeps_which_roles_are_held_only_in_a_part_and_one_written_before_reads_as_it_did(tmp_path):
    d = sync_directory(tenant({"principalId": "u-admin", "roleDefinitionId": "r-ga", "directoryScopeId": AU}), T0)
    path = tmp_path / "accounts.json"
    d.save(path)
    again = AccountDirectory.load(path)
    assert again.accounts == d.accounts and again.get("u-admin").roles_scoped == ["Global Administrator"]
    kept = json.loads(path.read_text(encoding="utf-8"))
    assert all("roles_scoped" not in row for row in kept["accounts"].values())   # (beside: a RADAR before loads it)
    del kept["roles_scoped"]                                                     # a copy as 1.0.15 wrote it
    kept["exclusions_read"] = False
    path.write_text(json.dumps(kept), encoding="utf-8")
    before = AccountDirectory.load(path)
    assert before.get("u-admin").roles_scoped == []
    # read again in part (the exclusions): an account of that copy counts as the release before counted it
    graph = tenant({"principalId": "u-admin", "roleDefinitionId": "r-ga"})
    assert read_missing(graph, before) and excluded(before, "u-admin") == [EXCLUDED.format("Global Administrator")]


def test_a_group_read_by_a_later_scan_keeps_the_scope_of_its_role(tmp_path):
    from radar.graph import GraphError

    graph = tenant({"principalId": HELPDESK, "roleDefinitionId": "r-ua", "directoryScopeId": AU})
    graph.fails[HELPDESK] = GraphError(500, "serviceError", "Try again.")
    d = sync_directory(graph, T0)
    path = tmp_path / "accounts.json"
    d.save(path)
    later = AccountDirectory.load(path)
    later.exclusions_read = False
    del graph.fails[HELPDESK]
    assert read_missing(graph, later)
    assert later.get("u-ben").roles_via == {"User Administrator": ["Helpdesk Admins"]} and excluded(later, "u-ben") == []
