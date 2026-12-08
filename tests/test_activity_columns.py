"""The activity record keeps each run's network and device name in columns of their own, with an index that holds all
that Machines reads (machines.py): once per scan it went through the JSON of every run - 11 to 16 s on 3,000 accounts,
0.2 s from the index. A history written by RADAR 1.0.14 gets the columns once, the first time a scan opens it; that
upgrade is one step - stopped half-way, nothing of it is there and the next start does it again -, and a window that
opens the history read-only never upgrades it: it reads the JSON as before until the columns are there."""
import logging
import sqlite3
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from radar.plugins.signin_threats import history as history_mod
from radar.plugins.signin_threats.history import SignInHistory

from conftest import T0, make_signin

HOUR = 60
SRC = Path(__file__).resolve().parents[1] / "src"
# device_users as RADAR 1.0.14 worked it out: from the JSON of every run
OLD = ("SELECT device, user_id, json_extract(data, '$.asn'), json_extract(data, '$.device_name'), SUM(n), MIN(first_ts) "
       "FROM activity GROUP BY 1, 2, 3, 4")


def signins():
    """Runs of several accounts: with and without a device id, network and device name, some apart by hours."""
    rows = []
    for a in range(4):
        for k in range(12):
            rows.append(make_signin(-k * 3 * HOUR - a, user_id=f"u{a}", upn=f"user{a}@contoso.com", interactive=k % 3 == 0,
                                    ip=f"198.51.100.{a + 1}" if k % 4 else f"203.0.113.{k}", asn=(64500, 64501, None)[k % 3],
                                    device_id=("", f"dev-{a}")[k % 2], device_name=("", f"LT-{a}", f"PH-{a}")[k % 3],
                                    os="Windows10", browser="Edge 131.0"))
    rows.append(make_signin(-30, user_id="u9", upn="cloud@contoso.com", ip="203.0.113.200", asn=8075,
                            device_id="vm-1", device_name="AVD-HOST-1"))
    return rows


def as_before(conn) -> Counter:
    return Counter((device, user, int(asn) if asn else None, name or "", int(n), datetime.fromtimestamp(first, timezone.utc))
                   for device, user, asn, name, n, first in conn.execute(OLD))


def columns(path) -> set[str]:
    conn = sqlite3.connect(path)
    try:
        return {r[1] for r in conn.execute("PRAGMA table_info(activity)")}
    finally:
        conn.close()


def old_shaped(path, rows=None) -> Counter:
    """A history as RADAR 1.0.14 left it (the activity record without the columns); what device_users gave there."""
    h = SignInHistory(path)
    h.add(signins() if rows is None else rows)
    h.close()
    conn = sqlite3.connect(path)
    try:
        conn.executescript("DROP INDEX IF EXISTS ix_activity_dev; ALTER TABLE activity DROP COLUMN asn; "
                           "ALTER TABLE activity DROP COLUMN device_name; DELETE FROM meta WHERE key='activity_columns';")
        conn.commit()
        assert not {"asn", "device_name"} & {r[1] for r in conn.execute("PRAGMA table_info(activity)")}
        return as_before(conn)
    finally:
        conn.close()


def upgrades(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("Activity record")]


def test_an_older_history_gets_the_columns_once_and_machines_read_the_same(tmp_path, caplog):
    path = tmp_path / "signins.db"
    before = old_shaped(path)
    caplog.set_level(logging.INFO)
    h = SignInHistory(path)
    try:
        assert {"asn", "device_name"} <= columns(path)
        assert Counter(h.device_users()) == before
        (said,) = upgrades(caplog)
        assert "upgraded" in said and " s " in said and "runs" in said      # once, said with how long it took
        plan = " ".join(r[3] for r in h.conn.execute("EXPLAIN QUERY PLAN " + history_mod.DEVICE_USERS))
        assert "COVERING INDEX ix_activity_dev" in plan and "TEMP B-TREE" not in plan, plan
    finally:
        h.close()
    caplog.clear()
    h = SignInHistory(path)
    try:
        assert upgrades(caplog) == [] and Counter(h.device_users()) == before   # not again
    finally:
        h.close()


def test_an_upgrade_that_fails_half_way_leaves_nothing_of_it_and_the_next_start_does_it(tmp_path, monkeypatch, caplog):
    path = tmp_path / "signins.db"
    before = old_shaped(path)
    monkeypatch.setattr(history_mod, "ACTIVITY_UPGRADE", (*history_mod.ACTIVITY_UPGRADE, "SELECT no_such_function()"))
    caplog.set_level(logging.INFO)
    h = SignInHistory(path)
    try:
        assert not {"asn", "device_name"} & columns(path)                   # the columns, the copy, the index: undone
        assert Counter(h.device_users()) == before                          # (from the JSON, as before)
        h.add([make_signin(5, user_id="u1", ip="198.51.100.2", device_id="dev-1", device_name="LT-1")])
        assert [b for o, b, _e, _n in h.activity(T0, T0 + timedelta(hours=1), "u1") if o.device_id == "dev-1"] \
            == [T0 + timedelta(minutes=5)]                                  # recorded as before
    finally:
        h.close()
    assert any("not upgraded" in text for text in upgrades(caplog))
    monkeypatch.undo()
    h = SignInHistory(path)
    try:
        assert {"asn", "device_name"} <= columns(path)
        assert Counter(h.device_users()) == as_before(h.conn)
    finally:
        h.close()


KILLED = """
import os, sys
sys.path.insert(0, {src!r})
from radar.plugins.signin_threats import history as m

class Dies(m._Connection):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.create_function("die", 0, lambda: os._exit(7))

m._Connection = Dies
m.ACTIVITY_UPGRADE = (*m.ACTIVITY_UPGRADE, "SELECT die()")   # the process ends in the middle of the upgrade
m.SignInHistory({path!r})
"""


def test_an_upgrade_whose_process_ends_in_the_middle_is_done_again_at_the_next_start(tmp_path):
    path = tmp_path / "signins.db"
    before = old_shaped(path)
    child = subprocess.run([sys.executable, "-c", KILLED.format(src=str(SRC), path=str(path))], capture_output=True,
                           text=True, timeout=60)
    assert child.returncode == 7, child.stderr
    assert not {"asn", "device_name"} & columns(path)
    h = SignInHistory(path)
    try:
        assert {"asn", "device_name"} <= columns(path) and Counter(h.device_users()) == before
    finally:
        h.close()


def test_a_window_opens_an_older_history_without_upgrading_it_and_reads_it_as_before(tmp_path):
    path = tmp_path / "signins.db"
    before = old_shaped(path)
    reader = SignInHistory(path, read_only=True)
    try:
        assert Counter(reader.device_users()) == before
        assert len(reader.activity(T0 - timedelta(days=2), T0 + timedelta(hours=1), "u1")) > 1
        assert not {"asn", "device_name"} & columns(path)                   # nothing written
        writer = SignInHistory(path)                                        # a scan upgrades it meanwhile
        try:
            assert Counter(writer.device_users()) == before
            assert Counter(reader.device_users()) == before                 # the window goes on reading
        finally:
            writer.close()
    finally:
        reader.close()
    reader = SignInHistory(path, read_only=True)
    try:
        assert Counter(reader.device_users()) == before                     # (now from the columns)
        assert "ix_activity_dev" in " ".join(r[3] for r in reader.conn.execute("EXPLAIN QUERY PLAN " + history_mod.DEVICE_USERS))
    finally:
        reader.close()


def test_runs_recorded_after_the_upgrade_carry_their_network_and_device_name(history):
    history.add(signins())
    history.add([make_signin(10, user_id="u1", ip="198.51.100.2", asn=64999, device_id="dev-1", device_name="LT-1"),
                 make_signin(11, user_id="u7", ip="203.0.113.77", device_name="KIOSK-7")])
    assert history.conn.execute("SELECT COUNT(*) FROM activity WHERE asn IS NOT json_extract(data, '$.asn') "
                                "OR device_name IS NOT json_extract(data, '$.device_name')").fetchone() == (0,)
    assert history.conn.execute("SELECT COUNT(*) FROM activity").fetchone()[0] > 20
    assert Counter(history.device_users()) == as_before(history.conn)


def test_a_record_rebuilt_from_the_stored_sign_ins_carries_them_too(tmp_path):
    path = tmp_path / "signins.db"
    old_shaped(path)
    conn = sqlite3.connect(path)
    conn.executescript("DELETE FROM activity; DELETE FROM meta WHERE key='activity';")   # (built again at the next start)
    conn.commit()
    conn.close()
    h = SignInHistory(path)
    try:
        assert h.conn.execute("SELECT COUNT(*) FROM activity").fetchone()[0] > 20
        assert h.conn.execute("SELECT COUNT(*) FROM activity WHERE asn IS NOT json_extract(data, '$.asn') "
                              "OR device_name IS NOT json_extract(data, '$.device_name')").fetchone() == (0,)
        assert Counter(h.device_users()) == as_before(h.conn)
    finally:
        h.close()


def test_runs_an_older_version_recorded_after_the_upgrade_get_their_columns_at_the_next_start(tmp_path):
    """Someone goes back to the version before for a while: it records runs without the columns. Back on this
    version, they are filled in at the next start - machines read the same as from the JSON."""
    path = tmp_path / "signins.db"
    h = SignInHistory(path)
    h.add(signins())
    h.close()
    conn = sqlite3.connect(path)                         # (the older version's insert: it names its own columns)
    late = make_signin(500, user_id="u9", upn="zoe@contoso.com", device_id="dev-9", device_name="PC-9", asn=64509)
    conn.execute("INSERT INTO activity(user_id, device, ip, first_ts, last_ts, n, data) VALUES(?,?,?,?,?,1,?)",
                 ("u9", "dev-9", late.ip, late.created.timestamp(), late.created.timestamp(), late.to_json()))
    conn.commit()
    conn.close()
    h = SignInHistory(path)
    try:
        conn = sqlite3.connect(path)
        assert Counter(h.device_users()) == as_before(conn)
        assert ("dev-9", "u9", 64509, "PC-9") in {row[:4] for row in h.device_users()}
        conn.close()
    finally:
        h.close()
