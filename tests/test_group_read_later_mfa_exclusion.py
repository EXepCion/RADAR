"""A group that can hold admin roles whose members could not be read with the accounts is read by the next scan
(read_missing): its members then hold the group's role - and a Conditional Access policy that excludes that role from
MFA excludes them too, as it does when they are read at once (sync_directory): the exclusions are worked out again
with them, also where they had been read fine. Made-up data only."""
from conftest import T0

from radar.graph import GraphError
from radar.plugins.signin_threats.accounts import AccountDirectory, read_missing, sync_directory

from test_account_context import FakeGraph
from test_roles_through_groups import TIER0, GroupGraph

POLICY = {"id": "p9", "displayName": "MFA for everyone", "state": "enabled", "grantControls": {"builtInControls": ["mfa"]},
          "conditions": {"users": {"includeUsers": ["All"], "excludeRoles": ["r-ga"]}}}
EXCLUDED = ["MFA for everyone (role Global Administrator)"]


def graph_with_policy():
    graph = GroupGraph()
    graph.get = lambda path, params=None: ({"value": [POLICY]} if path == "/v1.0/identity/conditionalAccess/policies"
                                           else FakeGraph.get(graph, path, params))
    return graph


def test_read_at_once_the_member_is_excluded_through_the_groups_role():
    d = sync_directory(graph_with_policy(), T0)
    assert d.get("u-ann").mfa_excluded == EXCLUDED


def test_read_by_the_next_scan_the_member_is_excluded_through_the_groups_role_too(tmp_path):
    graph = graph_with_policy()
    graph.fails[TIER0] = GraphError(503, "serviceUnavailable", "The service is temporarily unavailable.")
    d = sync_directory(graph, T0)
    assert d.exclusions_read and d.role_groups_unread            # (exclusions read; the group's members not yet)
    path = tmp_path / "accounts.json"
    d.save(path)
    del graph.fails[TIER0]
    later = AccountDirectory.load(path)
    assert read_missing(graph, later)
    assert later.get("u-ann").roles == ["Global Administrator"]  # the role now counts for her ...
    assert later.get("u-ann").mfa_excluded == EXCLUDED           # ... and so must the policy that excludes it (FAILS)
