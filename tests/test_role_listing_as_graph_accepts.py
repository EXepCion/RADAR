"""The role assignments are asked for as Microsoft Graph accepts it. The directory's role assignments have no
appScopeId: Graph refuses a $select that names it (400 Request_BadRequest "Could not find a property named ...") -
and with it the whole listing: no role was read (a build before 1.0.16; the release before asked
for the two properties it needed). So it is not asked for; where Graph sends it all the same it is read. And a $select
Graph refuses for another property costs no listing either: it is asked again without one, and from then on plainly."""
import pytest

from radar import entra
from radar.graph import GraphError
from radar.plugins.signin_threats import accounts as accounts_mod
from radar.plugins.signin_threats.accounts import AccountInfo

GA = "62e90394-69f5-4237-9190-012177145e10"
GROUP, ANNA = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000002"
REAL = {"id", "principalId", "roleDefinitionId", "directoryScopeId"}   # what a directory role assignment has


class Graph:
    """Refuses, as Graph does, a $select naming a property the type does not have (``has``: what it has)."""

    def __init__(self, has=REAL, rows=None):
        self.has, self.asked = set(has), []
        self.rows = rows if rows is not None else [
            {"id": "1", "principalId": GROUP, "roleDefinitionId": GA, "directoryScopeId": "/"},
            {"id": "2", "principalId": ANNA, "roleDefinitionId": GA, "directoryScopeId": "/"}]

    def get_all(self, path, params=None, max_pages=None):
        self.asked.append((path, dict(params or {})))
        if path.endswith("/roleDefinitions"):
            yield {"id": GA, "displayName": "Global Administrator", "templateId": GA, "isBuiltIn": True}
            return
        for name in filter(None, (params or {}).get("$select", "").split(",")):
            if name not in self.has:
                raise GraphError(400, "Request_BadRequest", f"Could not find a property named '{name}' on type "
                                                            f"'Microsoft.DirectoryServices.RoleAssignment'.")
        yield from self.rows


def account():
    return {ANNA: AccountInfo(user_id=ANNA, upn="anna@contoso.com")}


def test_the_roles_of_groups_are_read_from_a_graph_that_has_no_app_scope():
    graph = Graph()
    held = entra.held_roles(graph, entra.ROLE_ASSIGNMENTS, [GROUP], {GA: ("Global Administrator", GA)})
    assert held == {GROUP: [["Global Administrator", "/", GA]]}
    assert len(graph.asked) == 1                                  # (not by a request that fails first)


def test_the_roles_of_accounts_are_read_from_a_graph_that_has_no_app_scope():
    graph, accounts = Graph(), account()
    accounts_mod._read_roles(graph, accounts)
    assert accounts[ANNA].roles == ["Global Administrator"] and accounts[ANNA].roles_scoped == []
    assert [p for p, _q in graph.asked].count(entra.ROLE_ASSIGNMENTS) == 1


@pytest.mark.parametrize("listing", [entra.ROLE_ASSIGNMENTS, entra.ROLE_ELIGIBILITIES])
def test_no_listing_asks_for_the_app_scope(listing):
    graph = Graph(has=REAL | {"scheduleInfo", "status"})
    entra.held_roles(graph, listing, [GROUP], {})
    assert "appScopeId" not in graph.asked[0][1]["$select"]


def test_an_app_scope_graph_sends_all_the_same_is_read():
    rows = [{"principalId": GROUP, "roleDefinitionId": GA, "appScopeId": "dddddddd-0000-4000-8000-000000000001"}]
    held = entra.held_roles(Graph(rows=rows), entra.ROLE_ASSIGNMENTS, [GROUP], {GA: ("Global Administrator", GA)})
    assert held == {GROUP: [["Global Administrator", "/appScopes/dddddddd-0000-4000-8000-000000000001", GA]]}


def test_a_select_graph_refuses_is_asked_again_without_one_and_plainly_from_then_on():
    graph = Graph(has={"id", "principalId", "roleDefinitionId"})          # (no directoryScopeId either)
    names = {GA: ("Global Administrator", GA)}
    assert entra.held_roles(graph, entra.ROLE_ASSIGNMENTS, [GROUP], names) == {GROUP: [["Global Administrator", "/", GA]]}
    assert [q for _p, q in graph.asked] == [{"$select": "principalId,roleDefinitionId,directoryScopeId"}, {}]
    entra.held_roles(graph, entra.ROLE_ASSIGNMENTS, [GROUP], names)
    assert graph.asked[2:] == [(entra.ROLE_ASSIGNMENTS, {})]
    accounts = account()
    accounts_mod._read_roles(graph, accounts)
    assert accounts[ANNA].roles == ["Global Administrator"]


def test_what_graph_refuses_for_another_reason_is_raised_as_before():
    class Forbidden(Graph):
        def get_all(self, path, params=None, max_pages=None):
            self.asked.append((path, params))
            raise GraphError(403, "Authorization_RequestDenied", "Insufficient privileges.")
            yield
    graph = Forbidden()
    with pytest.raises(GraphError) as e:
        entra.held_roles(graph, entra.ROLE_ELIGIBILITIES, [GROUP], {})
    assert e.value.status == 403 and len(graph.asked) == 1


def test_a_400_that_names_no_property_is_not_asked_twice():
    # (PIM's eligibilities without the licence for them: refused with 400 - not readable, and that is no failure)
    class Unlicensed(Graph):
        def get_all(self, path, params=None, max_pages=None):
            self.asked.append((path, params))
            raise GraphError(400, "AadPremiumLicenseRequired", "The tenant needs an AAD Premium 2 license.")
            yield
    graph = Unlicensed()
    with pytest.raises(GraphError):
        entra.held_roles(graph, entra.ROLE_ELIGIBILITIES, [GROUP], {})
    assert len(graph.asked) == 1 and not entra.PLAIN_LISTINGS
