"""What the alert store does with ties (radar.ties): a finding's keys are kept with its alert for good, a tie is written
once on the later alert - also when the earlier step's log came later - and never taken back; the later alert's rating
follows from its ties, the same on every path that stores or judges it again and never twice; an alert a tie made
worse comes back. Purging an alert takes its keys and ties along; a database from before ties gets the two tables."""
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from radar import chains, ties
from radar import quiet as quiet_rules
from radar.alerts import ACTIVE, CHAINS_RETIRED, DISMISSED, MUTED, AlertCenter
from radar.plugin_api import Finding, ProofKey, Severity
from radar.store import Store

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
ANNA, BEN = "anna@contoso.com", "ben@contoso.com"
SESSION = "5f0c2a8e-1111-4a2b-9c3d-00000000000a"
HOTEL, OTHER = "198.51.100.23", "203.0.113.40"


def sev(score):
    return Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO


def finding(key, rule, score, hours_ago, user=ANNA, keys=(), **kw):
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=kw.pop("title", f"{rule}: {user}"),
                   occurred_at=NOW - timedelta(hours=hours_ago), fields=kw.pop("fields", {"User": user}),
                   subjects=kw.pop("subjects", [user]), factors=kw.pop("factors", [(score, f"rated {score}")]),
                   keys=list(keys), **kw)


def k(kind, value, own=False, source="sign-in", at=None):
    return ProofKey(kind, value, at, own, source)


def aitm(score=80):
    """An AiTM sign-in (stage 3), High, five hours ago."""
    return finding("aitm", "aitm_replay", score, 5, keys=[k("session", SESSION), k("address", HOTEL)],
                   title="AiTM sign-in: anna")


def later(score=35, keys=None):
    """Half an hour after it, in the same session: a sensitive application (stage 4) - Low on its own."""
    return finding("later", "sensitive_app", score, 4.5,
                   keys=[k("session", SESSION, source="matched")] if keys is None else keys)


def center():
    return AlertCenter(Store(":memory:"))


def by_key(ac):
    return {a.key: a for a in ac.recent()}


def tie_lines(alert):
    return [t for _p, t in alert.factors if t.startswith(ties.TIE_PREFIX)]


# ======================================================================== keys
def test_a_findings_keys_are_kept_with_its_alert_and_only_ever_added_to():
    ac = center()
    at = NOW - timedelta(hours=3)
    ac.ingest("signin_threats", [finding("x", "new_country", 40, 3, keys=[k("session", SESSION.upper()), k("address", HOTEL, at=at)])],
              now=NOW)
    kept = {(x.kind, x.value): x for x in ac.keys_of("x")}
    assert set(kept) == {("session", SESSION), ("address", HOTEL)} and kept[("address", HOTEL)].at == at
    # judged again: what is new is added, nothing is taken away, a key seen again stays as it was first written
    ac.ingest("signin_threats", [finding("x", "new_country", 50, 3, keys=[k("address", HOTEL, own=True, at=at),
                                                                          k("address", OTHER)])], now=NOW)
    ac.replace_assessment(finding("x", "new_country", 30, 3))
    kept = {(x.kind, x.value): x for x in ac.keys_of("x")}
    assert set(kept) == {("session", SESSION), ("address", HOTEL), ("address", OTHER)} and not kept[("address", HOTEL)].own


# ======================================================================== ties
def test_a_tie_is_written_once_on_the_later_alert_and_never_taken_back():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    [tie] = ac.ties_of("later")
    assert (tie.alert_key, tie.earlier_key, tie.kind, tie.value, tie.text) == ("later", "aitm", "session", SESSION, "same session")
    assert tie.made_at == NOW
    assert ac.ties_of("aitm") == [] and ac.followers_of("aitm") == [tie]
    # judged again without the key, the earlier step again, a reassessment: the tie stays as it was written
    ac.ingest("signin_threats", [later(keys=[]), aitm()], now=NOW + timedelta(hours=1))
    ac.replace_assessment(later(score=30, keys=[]))
    assert ac.ties_of("later") == [tie]


def test_the_earlier_step_read_late_ties_the_later_alert_raises_it_and_shows_it_again():
    ac = center()
    ac.ingest("signin_threats", [later()], now=NOW)
    ac.mark_seen([by_key(ac)["later"].id])
    popped = ac.ingest("signin_threats", [aitm()], now=NOW + timedelta(minutes=30))     # its log came later
    assert [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]
    step = by_key(ac)["later"]
    assert step.score == 90 and step.severity == Severity.HIGH and step.base_severity == Severity.LOW and not step.seen
    assert {a.key for a in popped} == {"aitm", "later"}


def test_the_raise_is_applied_once_and_survives_every_path_that_stores_or_judges_the_alert_again():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)

    def check(score):
        step = by_key(ac)["later"]
        assert step.score == score and tie_lines(step) == ["Follows on from AiTM sign-in: anna (same session)"], step.factors
        return step

    check(90)                                                   # max(35, 80) + 10
    ac.ingest("signin_threats", [later()], now=NOW)             # the same again
    check(90)
    ac.ingest("signin_threats", [later(score=20)], now=NOW)     # lower: the explanation stays
    check(90)
    ac.ingest("signin_threats", [later(score=85)], now=NOW)     # higher than the earlier step: from its own score
    check(95)
    ac.replace_assessment(later(score=40))                      # reassessed lower: raised all the same
    check(90)
    revoked = Finding(key="rev", rule_id="session_revocations", severity=Severity.INFO, score=0, signal="sessions_revoked",
                      subjects=[ANNA], title=f"Sessions revoked: {ANNA}", occurred_at=NOW - timedelta(hours=4),
                      fields={"Account": ANNA, "Initiated by": "helpdesk@contoso.com"})
    ac.ingest("directory_audit", [revoked], now=NOW)
    step = check(75)                                            # the response takes its points off the raised score
    assert [p for p, t in step.factors if t.startswith("Response: ")] == [-15]
    ac.ingest("signin_threats", [later(), aitm()], now=NOW)
    step = check(75)
    ac.dismiss([step.id])
    ac.reactivate([step.id])
    check(75)


def test_the_later_alert_follows_the_earlier_steps_own_score_but_does_not_come_back_for_it():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    ac.dismiss([by_key(ac)["later"].id])
    ac.ingest("signin_threats", [aitm(score=95)], now=NOW)      # the earlier step is worse now: its own reminder says so
    step = by_key(ac)["later"]
    assert step.score == 100 and step.status == DISMISSED


@pytest.mark.parametrize("how", ["dismissed", "snoozed", "closed by RADAR"])
def test_an_alert_that_left_the_reminders_comes_back_when_an_earlier_step_turns_up(how):
    ac = center()
    ac.ingest("signin_threats", [later(score=30)], now=NOW - timedelta(days=10))
    step = by_key(ac)["later"]
    ac.mark_seen([step.id])
    if how == "dismissed":
        ac.dismiss([step.id])
    elif how == "snoozed":
        ac.snooze([step.id], 60 * 24 * 7, now=NOW)
    else:
        assert ac.close_stale(7, NOW) == 1
    popped = ac.ingest("signin_threats", [aitm()], now=NOW)
    step = by_key(ac)["later"]
    assert step.status == ACTIVE and not step.seen and step.snooze_until is None and step.score == 90
    assert "later" in {a.key for a in popped} and "Closed" not in step.fields
    ac.dismiss([step.id])                                       # dismissed again, with the story in view
    for _scan in range(2):
        ac.ingest("signin_threats", [aitm(), later(score=30)], now=NOW)
        assert by_key(ac)["later"].status == DISMISSED


def test_a_new_tie_that_adds_nothing_to_the_rating_brings_nothing_back():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    ac.dismiss([by_key(ac)["later"].id])
    pw = finding("pw", "password_not_completed", 50, 6, keys=[k("address", OTHER)])     # in time, but weaker
    ac.ingest("signin_threats", [pw], now=NOW)
    assert {t.earlier_key for t in ac.ties_of("later")} == {"aitm", "pw"}
    step = by_key(ac)["later"]
    assert step.score == 90 and step.status == DISMISSED


def test_dismissing_the_earlier_step_never_lowers_or_clears_the_later_one():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW)
    ac.dismiss([by_key(ac)["aitm"].id])
    ac.ingest("signin_threats", [later(), aitm()], now=NOW + timedelta(hours=1))
    step = by_key(ac)["later"]
    assert step.score == 90 and step.status == ACTIVE and [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]


def test_a_rule_switched_off_for_the_account_keeps_a_raised_alert_quiet_up_to_the_severity_it_covers():
    covers = lambda level: quiet_rules.Quiet("sensitive_app", ANNA, NOW + timedelta(days=30), int(level), NOW)  # noqa: E731
    ac = center()
    ac.ingest("signin_threats", [later()], now=NOW, quiet=[covers(Severity.HIGH)])
    ac.ingest("signin_threats", [aitm()], now=NOW, quiet=[covers(Severity.HIGH)])
    step = by_key(ac)["later"]
    assert step.status == MUTED and step.score == 90
    ac = center()                                               # switched off up to Medium: High is worse, it comes up
    ac.ingest("signin_threats", [later()], now=NOW, quiet=[covers(Severity.MEDIUM)])
    assert by_key(ac)["later"].status == MUTED
    ac.ingest("signin_threats", [aitm()], now=NOW, quiet=[covers(Severity.MEDIUM)])
    step = by_key(ac)["later"]
    assert step.status == ACTIVE and quiet_rules.NOTE_FIELD not in step.fields


def test_a_low_alert_a_tie_raised_is_not_closed_as_a_low_one():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later(), finding("plain", "legacy_auth", 30, 4, user=BEN)],
              now=NOW - timedelta(days=10))
    ac.mark_seen([a.id for a in ac.recent()])
    assert ac.close_stale(7, NOW) == 1
    assert by_key(ac)["plain"].status == DISMISSED and by_key(ac)["later"].status == ACTIVE


def test_a_consent_that_follows_on_and_has_a_partner_keeps_one_rating_whose_points_add_up():
    theft = finding("theft", "session_theft", 75, 5, keys=[k("session", SESSION)], title="Session theft: anna")
    consent = finding("consent", "consent_grant", 30, 4, keys=[k("session", SESSION, source="matched")],
                      signal="app_consent", title="Consent: anna")
    ac = center()
    popped = ac.ingest("signin_threats", [theft, consent], now=NOW)
    first = by_key(ac)["consent"]
    assert "consent" in [a.key for a in popped] and first.status == ACTIVE
    # 75 + 10 - the alert it follows on from is no partner as well: it would raise it twice
    assert first.score == 85 and sum(p for p, _t in first.factors) == 85
    assert [p for p, t in first.factors if t.startswith(ties.TIE_PREFIX)] == [55] and not first.fields.get("Correlated with")
    assert ties.own_score(first.score, first.factors) == 30 and first.severity == Severity.HIGH
    for _scan in range(3):                                                             # the next scans: the same
        ac.ingest("signin_threats", [theft, consent], now=NOW)
        again = by_key(ac)["consent"]
        assert (again.score, again.factors, again.status) == (first.score, first.factors, ACTIVE)


# ======================================================================== removing
def test_purging_an_alert_removes_its_keys_and_its_ties():
    ac = center()
    ac.ingest("signin_threats", [aitm(), later()], now=NOW - timedelta(days=100))
    ac.dismiss([by_key(ac)["aitm"].id])
    # the open reminder "later" stands on it: its story keeps its first step
    assert ac.purge(90, now=NOW) == 0
    assert ac.keys_of("aitm") and [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]
    ac.dismiss([by_key(ac)["later"].id])
    assert ac.purge(90, now=NOW) == 2
    assert ac.keys_of("aitm") == [] and ac.keys_of("later") == [] and ac.ties_of("later") == []
    count = lambda table: ac._store.query_one(f"SELECT COUNT(*) AS n FROM {table}")["n"]  # noqa: E731
    assert count("alert_keys") == 0 and count("alert_ties") == 0


def test_a_database_from_before_ties_gets_the_two_tables(tmp_path):
    path = tmp_path / "radar.db"
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, plugin_id TEXT NOT NULL,
            rule_id TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL, title TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '', fields TEXT NOT NULL DEFAULT '{}',
            evidence TEXT NOT NULL DEFAULT '[]', links TEXT NOT NULL DEFAULT '[]', occurred_at TEXT,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL, snooze_until TEXT, dismissed_at TEXT);
        CREATE TABLE kv (namespace TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (namespace, key));
    """)
    old = (NOW - timedelta(hours=8)).isoformat()
    con.execute("INSERT INTO alerts(key, plugin_id, rule_id, severity, title, occurred_at, first_seen, last_seen, status) "
                "VALUES('old', 'signin_threats', 'password_not_completed', 2, 'Password known: anna', ?, ?, ?, 'active')",
                (old, old, old))
    con.commit()
    con.close()
    store = Store(path)
    try:
        tables = {r["name"] for r in store.query("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"alert_keys", "alert_ties"} <= tables
        assert [r["name"] for r in store.query("PRAGMA table_info(alert_keys)")] == ["alert_key", "kind", "value", "at", "own", "source"]
        assert [r["name"] for r in store.query("PRAGMA table_info(alert_ties)")] == \
            ["alert_key", "earlier_key", "kind", "value", "text", "made_at"]
        ac = AlertCenter(store)
        ac.ingest("signin_threats", [aitm(), later()], now=NOW)
        assert [t.earlier_key for t in ac.ties_of("later")] == ["aitm"] and by_key(ac)["old"].status == ACTIVE
    finally:
        store.close()


# ======================================================================== reading
def test_the_story_is_the_alert_and_what_it_follows_on_from_oldest_first_with_the_ties_of_each():
    ac = center()
    pw = finding("pw", "password_not_completed", 50, 8, keys=[k("address", OTHER)])
    ac.ingest("signin_threats", [pw, aitm(), later()], now=NOW)
    story = ac.story(by_key(ac)["later"])
    assert [s.alert.key for s in story] == ["pw", "aitm", "later"]
    assert story[0].ties == [] and [(t.earlier_key, t.kind) for t in story[1].ties] == [("pw", ties.IN_TIME)]
    assert {(t.earlier_key, t.kind) for t in story[2].ties} == {("aitm", "session"), ("pw", ties.IN_TIME)}
    assert by_key(ac)["later"].score == 90                      # the strongest tie rates it
    # a tie the other way round (written by hand: the store never makes one) does not send it round in circles
    ac._store.execute("INSERT INTO alert_ties(alert_key, earlier_key, kind, value, text, made_at) VALUES(?,?,?,?,?,?)",
                      ("pw", "later", "session", SESSION, "same session", NOW.isoformat()))
    assert [s.alert.key for s in ac.story(by_key(ac)["later"])] == ["pw", "aitm", "later"]
    assert {s.alert.key for s in ac.story(by_key(ac)["aitm"])} == {"pw", "aitm", "later"}


def test_a_story_has_at_most_ten_steps():
    ac = center()
    people = [f"user{i}@contoso.com" for i in range(12)]
    ac.ingest("signin_threats", [finding(f"s{i}", "new_country", 40, 12 - i, user=p) for i, p in enumerate(people)], now=NOW)
    for i in range(1, 12):
        ac._store.execute("INSERT INTO alert_ties(alert_key, earlier_key, kind, value, text, made_at) VALUES(?,?,?,?,?,?)",
                          (f"s{i}", f"s{i - 1}", "address", HOTEL, "same address, new to the account", NOW.isoformat()))
    story = ac.story(by_key(ac)["s11"])
    assert len(story) == 10 and [s.alert.key for s in story] == [f"s{i}" for i in range(2, 12)]


def test_repeated_finds_earlier_alerts_of_the_same_rule_about_the_same_account_within_30_days():
    ac = center()
    ac.ingest("signin_threats", [finding("nc40", "new_country", 40, 24 * 40), finding("nc20", "new_country", 40, 24 * 20),
                                 finding("nc5", "new_country", 40, 24 * 5), finding("now", "new_country", 40, 1),
                                 finding("ben", "new_country", 40, 24 * 3, user=BEN),
                                 finding("other", "risky_signin", 40, 24 * 2)], now=NOW)
    current = by_key(ac)["now"]
    assert [a.key for a in ac.earlier_same(current)] == ["nc20", "nc5"]
    assert [a.key for a in ac.earlier_same(current, days=10)] == ["nc5"]
    assert ac.earlier_same(by_key(ac)["nc40"]) == []


# ======================================================================== attack chains are no more
def test_attack_chain_alerts_still_open_are_dismissed_once_with_a_note_the_rest_stays_as_it_is():
    ac = center()
    chain = lambda key: Finding(key=key, rule_id="attack_chain", severity=Severity.HIGH, score=80,  # noqa: E731
                                title=f"Possible attack chain: {ANNA} ({key})", occurred_at=NOW - timedelta(days=1),
                                fields={"Account": ANNA})
    ac.ingest(chains.CHAIN_PLUGIN, [chain("open"), chain("snoozed"), chain("dismissed")], now=NOW)
    ac.snooze([by_key(ac)["snoozed"].id], 60)
    ac.dismiss([by_key(ac)["dismissed"].id])
    before = by_key(ac)["dismissed"]
    assert ac.retire_chains(now=NOW) == 2
    after = by_key(ac)
    for key in ("open", "snoozed"):
        assert after[key].status == DISMISSED and after[key].fields["Closed"] == CHAINS_RETIRED
        assert after[key].dismissed_at == NOW and after[key].snooze_until is None
    assert (after["dismissed"].fields, after["dismissed"].dismissed_at) == (before.fields, before.dismissed_at)
    assert ac.retire_chains(now=NOW) == 0


# ------------------------------------------------------------------ the update to the version with ties
def old_database(path, *rows):
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, plugin_id TEXT NOT NULL,
            rule_id TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL, title TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '', fields TEXT NOT NULL DEFAULT '{}',
            evidence TEXT NOT NULL DEFAULT '[]', links TEXT NOT NULL DEFAULT '[]', occurred_at TEXT,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL, snooze_until TEXT, dismissed_at TEXT,
            score INTEGER NOT NULL DEFAULT 0, factors TEXT NOT NULL DEFAULT '[]', seen_at TEXT,
            subjects TEXT NOT NULL DEFAULT '[]', signal TEXT NOT NULL DEFAULT '');
        CREATE TABLE kv (namespace TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (namespace, key));
    """)
    for key, rule, score, hours_ago in rows:
        when = (NOW - timedelta(hours=hours_ago)).isoformat()
        con.execute("INSERT INTO alerts(key, plugin_id, rule_id, severity, title, fields, occurred_at, first_seen, last_seen, "
                    "status, dismissed_at, score, factors, seen_at, subjects) VALUES(?, 'signin_threats', ?, ?, ?, ?, ?, ?, ?, "
                    "'dismissed', ?, ?, ?, ?, ?)",
                    (key, rule, int(sev(score)), f"{rule}: anna", '{"User": "anna@contoso.com"}', when, when, when, when,
                     score, f'[[{score}, "rated {score}"]]', when, '["anna@contoso.com"]'))
    con.commit()
    con.close()


def test_an_alert_from_before_the_update_is_tied_and_rated_but_not_brought_back(tmp_path):
    """The first scans after the update judge the last days again and find ties among alerts that were dismissed long
    ago: they are written down and rated - a reminder comes back only for what happened after the update."""
    path = tmp_path / "radar.db"
    old_database(path, ("later", "sensitive_app", 35, 4.5))
    store = Store(path)
    try:
        since = store.kv_get("core", "ties_since")
        assert since is not None and datetime.fromisoformat(since) > NOW        # the moment of the update, written once
        ac = AlertCenter(store)
        assert [a.key for a in ac.ingest("signin_threats", [later(), aitm()], now=NOW)] == ["aitm"]  # only the new one
        a = by_key(ac)
        assert [t.earlier_key for t in ac.ties_of("later")] == ["aitm"]
        assert a["later"].score == 90 and a["later"].status == DISMISSED          # rated, and left where it was
        # what happens after the update comes back as always
        store.kv_set("core", "ties_since", (NOW - timedelta(hours=10)).isoformat())
        ac.ingest("signin_threats", [finding("pw", "password_not_completed", 60, 6, keys=[k("session", SESSION)])], now=NOW)
        ac.dismiss([by_key(ac)["aitm"].id])
        assert Store(path).kv_get("core", "ties_since") == (NOW - timedelta(hours=10)).isoformat()   # never moved
    finally:
        store.close()


def test_what_happened_before_the_update_but_is_read_after_it_comes_up(tmp_path):
    """RADAR was off for days and is updated: the backlog it then reads happened before the update - its alerts are
    new all the same, and one that follows on from another is a reminder."""
    path = tmp_path / "radar.db"
    old_database(path, ("old", "new_country", 40, 300))
    store = Store(path)
    try:
        store.kv_set("core", "ties_since", (NOW - timedelta(minutes=5)).isoformat())   # updated five minutes ago
        ac = AlertCenter(store)
        ac.ingest("signin_threats", [aitm()], now=NOW)                                # (five hours ago)
        ac.ingest("signin_threats", [later(score=20)], now=NOW)                       # on its own: logged only
        a = by_key(ac)["later"]
        assert a.score == 90 and a.status == ACTIVE and tie_lines(a)
    finally:
        store.close()


def test_a_new_database_has_no_such_moment_and_brings_back_as_always():
    ac = center()
    assert ac._store.kv_get("core", "ties_since") is None
    ac.ingest("signin_threats", [later()], now=NOW)
    ac.dismiss([by_key(ac)["later"].id])
    ac.ingest("signin_threats", [aitm()], now=NOW)
    assert by_key(ac)["later"].status == ACTIVE


# ======================================================================== a device the organisation enrolled
DEVICE = "0a1b2c3d-2222-4e5f-8a9b-00000000000d"


def registered():
    """The audit log's "device registered" (stage 5 would be persistence - here: Low, a day ago)."""
    return finding("devreg", "device_registration", 30, 24, keys=[k("device", DEVICE, source="registered")],
                   title="Device registered by anna: LAPTOP-NEW")


def from_the_device():
    return finding("abroad", "new_country", 50, 2, keys=[k("device", DEVICE), k("address", OTHER)])


def test_a_sign_in_from_a_device_registered_then_follows_on_from_its_registration():
    ac = center()
    ac.ingest("directory_audit", [registered()], now=NOW)
    ac.ingest("signin_threats", [from_the_device()], now=NOW)
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("abroad")] == [("devreg", "device")]


def test_a_device_the_organisation_enrolled_ties_nothing_whichever_alert_says_so():
    """The audit log's registration does not know the device was enrolled; the enrolment's own record does."""
    ac = center()
    ac.ingest("directory_audit", [registered()], now=NOW)
    ac.ingest("signin_threats", [finding("enrol", "device_enrolment", 0, 23, keys=[k("device", DEVICE, own=True, source="registered")],
                                         title="Device enrolled by anna: LAPTOP-NEW")], now=NOW)
    ac.ingest("signin_threats", [from_the_device()], now=NOW)
    assert ac.ties_of("abroad") == [] and tie_lines(by_key(ac)["abroad"]) == []

