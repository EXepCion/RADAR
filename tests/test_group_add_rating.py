"""A member added to a role-assignable group is rated by the roles the group held when the member was added, as the
log shows them - not by a role given to the group after it, however the scans fell (DirectoryAuditPlugin._held_at).
Example data only (contoso.com, example GUIDs)."""
from datetime import timedelta

from scan_cuts_audit import ROLE_LISTS, World, at_times, holding, local, one_scan, run
from test_scan_cuts_audit import group_add, role_to_group

DAY = (2026, 11, 3)          # a Tuesday


def alert(result, key):
    return result.end["alerts"][key]


def test_a_member_added_to_a_group_that_is_given_global_admin_minutes_later_ends_alike(tmp_path):
    # The user sees: "Member added to privileged group" Medium (60, "Roles of the group: Exchange Administrator") when
    # a scan read the addition before Global Administrator was given to the group 20 minutes later; read by one scan
    # after that, the same alert is High (85, "Global Administrator"). The alert is never rated again.
    t = local(*DAY, 10, 0)
    world = World([group_add(1, t, "eve@contoso.com"), role_to_group(2, t + timedelta(minutes=20))],
                  roles=[(t + timedelta(minutes=20), {ROLE_LISTS[0]: [holding("Global Administrator")],
                                                      ROLE_LISTS[1]: []})])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=25))
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    # (expectation changed: the addition is rated by the roles the group held when it was made, as the
    # log shows them - Global Administrator was given 20 minutes later and is an alert of its own; the one scan that
    # rated it 85 counted a role given after the addition)
    assert alert(one, "privgroup|e1")["score"] == 60
    assert alert(cut, "privgroup|e1")["score"] == 60
