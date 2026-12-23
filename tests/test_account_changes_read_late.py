"""The sign-in check reads the audit log's account changes (MFA methods, passwords, reported prompts, role activations)
again as far back as the audit check does: 90 minutes before the newest entry it read (directory_audit.OVERLAP_MINUTES)
- an entry Microsoft lists up to 90 minutes late is judged as listed on time. And the sign-ins by hand are read again
for two hours: the sign-in that caused a reported MFA prompt may be listed that late. Example data only."""
import threading
from datetime import datetime, timedelta, timezone

from radar.config import ConfigManager
from radar.plugin_manager import PluginManager
from radar.plugins.directory_audit import OVERLAP_MINUTES
from radar.plugins.signin_threats.plugin import SignInThreatsPlugin
from radar.store import Store
from scan_cuts_signins import (BASE, CARRIED, LAGOS, PEOPLE, PUSH, base_world, cut_run, mfa_change, one_scan,
                               report)

T = BASE + timedelta(hours=1)   # 10:00 local
A = PEOPLE[0]
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def alerts(radar):
    return radar.end_state()["alerts"]


# ------------------------------------------------------------------------------------------- the whole plug-in
def test_an_mfa_change_listed_80_minutes_late_is_judged_with_scans_every_5_minutes(tmp_path):
    """An MFA method registered from a foreign address, the audit entry listed 80 minutes late: "MFA method
    registered" in every case (1.0.15 read the audit log again only 60 minutes before its last reading)."""
    w = base_world(1)
    mfa_change(w, T, A, "203.0.113.151", late=80)
    w.signin(T - timedelta(minutes=2), A, ip="203.0.113.151", place=LAGOS, steps=PUSH, os_="Linux",
             browser="Firefox 140.0", app="My Signins")
    w.finish()
    times = [BASE + timedelta(minutes=5 * k) for k in range(1, 30)]
    one, cut = one_scan(tmp_path / "one", w), cut_run(tmp_path / "cut", w, times)
    assert sorted(alerts(cut)) == sorted(alerts(one))
    assert any(k.startswith("mfachg|") for k in alerts(one))


def test_the_sign_in_behind_a_reported_prompt_listed_90_minutes_late_is_linked(tmp_path):
    """A user reports an MFA prompt; the sign-in that caused it is listed 90 minutes late, while others keep signing
    in: High 85 "caused by a sign-in from Lagos" with scans every 10 minutes as in one scan (1.0.15 read the sign-ins
    by hand again for an hour only: High 75 without the place)."""
    w = base_world(4)
    report(w, T, PEOPLE[2])
    w.signin(T - timedelta(seconds=20), PEOPLE[2], ip="203.0.113.171", place=LAGOS, code=500121, steps=("Password",),
             failed_step="Mobile app notification", os_="Linux", browser="Firefox 140.0", late=90)
    for k in range(16):
        w.signin(T + timedelta(minutes=10 * k), PEOPLE[3], ip=PEOPLE[3].home_ip, device=PEOPLE[3].laptop,
                 managed=True, steps=CARRIED)
    w.finish()
    times = [BASE + timedelta(minutes=10 * k) for k in range(1, 30)]
    one, cut = one_scan(tmp_path / "one", w), cut_run(tmp_path / "cut", w, times)
    rated = {k: (a["severity"], a["score"]) for k, a in alerts(cut).items()}
    assert rated == {k: (a["severity"], a["score"]) for k, a in alerts(one).items()}
    assert (3, 85) in rated.values()


# ------------------------------------------------------------------------------------------- where it reads from
class AuditLog:
    """The audit log's account changes as listed now: what the scan asks for is kept."""

    def __init__(self, *when):
        self.entries = [{"id": f"a-{n}", "activityDateTime": stamp(t), "activityDisplayName":
                         "User registered security info", "result": "success",
                         "resultReason": "User registered security info", "loggedByService": "Authentication Methods",
                         "initiatedBy": {"user": {"id": "u1", "userPrincipalName": "user1@contoso.com"}},
                         "targetResources": [{"id": "u1", "type": "User", "userPrincipalName": "user1@contoso.com"}]}
                        for n, t in enumerate(when)]
        self.asked: list[str] = []

    def get_pages(self, path, params=None, max_pages=None):
        if path.endswith("directoryAudits") and "Authentication Methods" in params["$filter"]:
            self.asked.append(params["$filter"].split(" ")[2])
            start = params["$filter"].split(" ")[2]
            yield [e for e in self.entries if e["activityDateTime"] >= start]

    def get_all(self, path, params=None, max_pages=None):
        return iter(())

    def get(self, path, params=None):
        return {"value": []}


def scan(tmp_path, log, checkpoint=None):
    pm = PluginManager(ConfigManager(tmp_path / "config.json"), Store(":memory:"), graph_factory=lambda: None,
                       user_dir=tmp_path / "plugins", stop_event=threading.Event())
    pm.discover()
    ctx = pm.build_context("signin_threats")
    ctx.graph = log
    if checkpoint is not None:
        ctx.state.set("checkpoint:changes", checkpoint)
    SignInThreatsPlugin().run(ctx)
    return ctx


def test_the_bookmark_is_the_newest_entry_read_and_the_next_read_starts_90_minutes_before_it(tmp_path):
    assert OVERLAP_MINUTES == 90
    newest = NOW - timedelta(minutes=30)
    log = AuditLog(NOW - timedelta(hours=5), newest)
    ctx = scan(tmp_path, log, stamp(NOW - timedelta(hours=6)))
    assert log.asked == [stamp(NOW - timedelta(hours=7, minutes=30))]
    assert ctx.state.get("checkpoint:changes") == newest.isoformat()
    log.asked.clear()
    SignInThreatsPlugin().run(ctx)
    assert log.asked == [stamp(newest - timedelta(minutes=90))]


def test_after_a_pause_of_days_the_read_starts_90_minutes_before_the_bookmark_kept_from_before(tmp_path):
    friday = NOW - timedelta(days=3)
    log = AuditLog(friday + timedelta(hours=1), NOW - timedelta(hours=2))
    ctx = scan(tmp_path, log, friday.isoformat())
    assert log.asked == [stamp(friday - timedelta(minutes=90))]
    assert ctx.state.get("checkpoint:changes") == (NOW - timedelta(hours=2)).isoformat()


def test_the_first_read_after_the_update_reads_no_less_than_before(tmp_path):
    """1.0.15 kept the time of its last reading and read 60 minutes before it; 1.0.16 reads that bookmark 90 minutes
    back - more, never less."""
    read_at = NOW - timedelta(minutes=10)
    log = AuditLog()
    ctx = scan(tmp_path, log, read_at.isoformat())
    assert log.asked == [stamp(read_at - timedelta(minutes=90))]
    assert log.asked[0] < stamp(read_at - timedelta(minutes=60))
    assert abs(datetime.fromisoformat(ctx.state.get("checkpoint:changes")) - datetime.now(timezone.utc)) \
        < timedelta(minutes=5)                                   # nothing read: the bookmark is the time of reading
