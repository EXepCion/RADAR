"""What an audit alert saw - the keys that tie it to other alerts - is the same however the scans fell: a mass deletion
has the keys of every deletion it counts, whichever scan read it (deletions "made"), and an attacker key is at the
address's latest use (acted_addresses). Each runs the same entries once read by scans that cut them and once by one
scan at the end (scan_cuts_audit). Example data only (contoso.com, documentation addresses, example GUIDs)."""
from datetime import timedelta, timezone

from scan_cuts_audit import World, at_times, local, make, one_scan, run, user
from test_scan_cuts_audit import EVIL, OFFICE

DAY = (2026, 11, 3)          # a Tuesday (ISO week 45)
UNWATCHED = "Update user"    # a change no rule watches: it moves the bookmark on


def unwatched(i, at):
    return make(i, UNWATCHED, at=at, who="helpdesk@contoso.com", category="UserManagement",
                targets=[user(f"user{i}@contoso.com")])


def alert(result, key):
    return result.end["alerts"][key]


def test_a_mass_deletion_follows_on_from_the_sign_in_of_the_address_its_first_deletion_came_from(tmp_path):
    # The user sees: "Mass deletion" by cleanup@contoso.com Medium (50) and alone - read by one scan it is 80 and says
    # it follows on from the unfamiliar sign-in of cleanup@contoso.com from 192.0.2.77, the address of the first
    # deletion. With scans every 15 minutes the first deletions were read by scans that raised nothing (below the
    # limit of 5), and the scan that crossed the limit only gave the alert the keys of the entries it read itself.
    from radar.plugin_api import ProofKey
    from test_scan_cuts_audit import CLEANER, every, signin_finding

    t = local(*DAY, 12, 0)
    signin = signin_finding("signin|unfamiliar|cleanup", CLEANER, t - timedelta(hours=1),
                            keys=[ProofKey("address", "192.0.2.77", t - timedelta(hours=1), False, "signin")])
    deletions = [make(10 + k, "Delete user", at=t + timedelta(minutes=25 * k), who=CLEANER, category="UserManagement",
                      ip="192.0.2.77" if k == 0 else OFFICE, targets=[user(f"leaver{k}@contoso.com")]) for k in range(5)]
    world = World(deletions, busy=True, signins=[(t - timedelta(minutes=30), [signin])])
    end = world.end() + timedelta(minutes=110)
    key = f"diraudit|mass_deletion|{CLEANER}|2026-11-03"
    one = run(world, one_scan(world, end), tmp_path / "one")
    cut = run(world, every(world, 15, 3, end), tmp_path / "cut")
    assert [tie[1] for tie in one.end["ties"] if tie[0] == key] == ["signin|unfamiliar|cleanup"]
    assert [tie[1] for tie in cut.end["ties"] if tie[0] == key] == ["signin|unfamiliar|cleanup"]




def test_the_attacker_key_of_a_role_alert_is_at_its_latest_use_however_the_scans_fell(tmp_path):
    # The user sees: nothing at once - the role alert's key "attacker 203.0.113.66" is kept at 10:00:00 (the first of
    # the two entries of the role given) where the address was proven after the scans read the role, at 10:00:40
    # where one scan read it all. docs/DETECTION.md: "One key per kind, value and source, at its latest use". A tie
    # whose window ends between the two would be made in one run and not in the other.
    t = local(*DAY, 10, 0)
    world = World([make(1, "Add member to role", at=t, ip=EVIL, targets=[_role(), user("eve@contoso.com")]),
                   make(2, "Add member to role outside of PIM (permanent)", at=t + timedelta(seconds=40), ip=EVIL,
                        targets=[_role(), user("eve@contoso.com")]),
                   unwatched(3, t + timedelta(minutes=95))], hostile=[(EVIL, local(*DAY, 13, 0), "a stolen session")])
    scans = at_times(world, t + timedelta(minutes=5), t + timedelta(minutes=100), local(*DAY, 13, 5))
    one = run(world, one_scan(world, scans[-1]), tmp_path / "one")
    cut = run(world, scans, tmp_path / "cut")
    attacker = [k[3] for k in one.end["keys"] if k[1] == "attacker"]
    assert attacker == [(t + timedelta(seconds=40)).astimezone(timezone.utc).isoformat(timespec="microseconds")]
    assert [k[3] for k in cut.end["keys"] if k[1] == "attacker"] == attacker




def _role(name="Global Administrator"):
    from scan_cuts_audit import role
    return role(name)
