"""What the alert store keeps of the database in memory follows the database. When what was written is rolled back -
the last save of a delivery fails (a full disk at that moment), whoever's transaction it was - the next delivery is
judged exactly as a freshly opened alert store on the same database judges it: the same alerts announced, the same
database after it. (SQLite may roll a failed save back itself, or leave it open; either way none of it stays.)
Example data only."""
import json
import sqlite3
from datetime import timedelta

import pytest

from test_fix_notices import _quiet
from test_merged_stays import anna_and_bob, bob, for_anna
from test_open_again import NOW, finding

from radar import alerts, paths
from radar.alerts import HIDDEN_AT_UPDATE, MERGED_HOSTS_KNOWN, MUTED, MUTED_AT_UPDATE, AlertCenter
from radar.store import Store

PLUGIN = "signin_threats"


class SaveFails:
    """The store's connection, whose next commit fails once - rolled back by SQLite (as on a full disk), or left open
    (as on a busy database)."""

    def __init__(self, conn, rolled_back):
        self._conn, self.rolled_back, self.armed = conn, rolled_back, False

    def commit(self):
        if self.armed:
            self.armed = False
            if self.rolled_back:
                self._conn.rollback()
            raise sqlite3.OperationalError("database or disk is full")
        self._conn.commit()

    def __getattr__(self, name):
        return getattr(self._conn, name)


def dump(store):
    """Everything the store holds: every column of every alert, the keys, the ties and the store's own entries."""
    return ({r["key"]: dict(r) for r in store.query("SELECT * FROM alerts")},
            [tuple(r) for r in store.query("SELECT * FROM alert_keys ORDER BY alert_key, kind, value, at")],
            [tuple(r) for r in store.query("SELECT * FROM alert_ties ORDER BY alert_key, earlier_key")],
            [tuple(r) for r in store.query("SELECT * FROM kv ORDER BY namespace, key")])


def hidden_at_update(app):
    """The update from 1.0.15: Bob's alert merged into the campaign against Anna and Bob, which an entry made before
    the update switches off for Anna - the campaign is hidden at the update (HIDDEN_AT_UPDATE). Then the user removes
    the entry: the scan that reads the campaign again finds it shown - it leaves the list. Returns that scan."""
    app.alerts.ingest(PLUGIN, [bob()], now=NOW)
    app.alerts.ingest(PLUGIN, [anna_and_bob(supersedes=["one"])], now=NOW)
    app.store.kv_delete("core", MERGED_HOSTS_KNOWN)
    app.alerts = AlertCenter(app.store)                             # RADAR starts after the update
    app.quiet_entries = lambda: [for_anna(since=NOW - timedelta(days=3))]
    app.deliver(PLUGIN, [finding("z", 50, rule="other")])
    assert app.store.kv_get("core", HIDDEN_AT_UPDATE) == ["both"]
    app.quiet_entries = lambda: []
    return lambda: [anna_and_bob(supersedes=["one"])], ("core", HIDDEN_AT_UPDATE, ["both"])


def muted_at_update(app):
    """The update from 1.0.15: an alert merged by a title no alert carries, and an alert below the level - both muted
    at the update (MUTED_AT_UPDATE). The scan that reads the second one at High finds it shown - it leaves the list.
    Returns that scan."""
    app.alerts.ingest(PLUGIN, [finding("m", 50), finding("h", 10)], now=NOW)
    m = app.alerts._by_key("m")
    app.store.execute("UPDATE alerts SET status=?, fields=? WHERE id=?",
                      (MUTED, json.dumps({**m.fields, "Merged into": "distributed_attack (a campaign since gone)"}), m.id))
    app.store.kv_delete("core", MERGED_HOSTS_KNOWN)
    app.alerts = AlertCenter(app.store)                             # RADAR starts after the update
    assert app.store.kv_get("core", MUTED_AT_UPDATE) == ["h", "m"]
    app.quiet_entries = lambda: []
    return lambda: [finding("h", 80)], ("core", MUTED_AT_UPDATE, ["h", "m"])


@pytest.mark.parametrize("rolled_back", [True, False], ids=["rolled-back-by-sqlite", "left-open"])
@pytest.mark.parametrize("update", [hidden_at_update, muted_at_update], ids=["hidden-at-update", "muted-at-update"])
def test_a_delivery_whose_last_save_fails_leaves_nothing_in_memory_the_next_is_judged_as_by_a_fresh_start(
        tmp_path, monkeypatch, update, rolled_back):
    from radar.app import App

    monkeypatch.setattr(alerts, "utcnow", lambda: NOW + timedelta(hours=1))   # (both runs: the same times)
    app = _quiet(App(demo=True))
    try:
        scan, (namespace, name, kept) = update(app)
        save = app.store._conn = SaveFails(app.store._conn, rolled_back)
        save.armed = True
        with pytest.raises(sqlite3.OperationalError):
            app.deliver(PLUGIN, scan())                             # the disk is full at the last save
        assert not save.armed and app.store.kv_get(namespace, name) == kept       # nothing of it written
        copy = tmp_path / "copy.db"
        src, dst = sqlite3.connect(paths.db_path()), sqlite3.connect(copy)
        src.backup(dst)                                             # the database as it is saved
        src.close(), dst.close()

        announced = [a.key for a in app.deliver(PLUGIN, scan())]   # the next scan delivers it again
        after = dump(app.store)
        fresh = Store(copy)
        app.store, app.alerts = fresh, AlertCenter(fresh)           # the same, freshly started on that database
        try:
            assert ([a.key for a in app.deliver(PLUGIN, scan())], dump(fresh)) == (announced, after)
        finally:
            fresh.close()
    finally:
        app.stop_event.set()
        save._conn.close()
