"""The number settings of the sign-in check: what each counts as when it is missing, when it is no usable number, and
when it is larger than the sign-in history (SQLite) holds.

- a number is read as it always was: true is 1 and false 0, a fraction is cut to a whole number where a whole one is
  read, a number below 0 is kept where it always was - and is 0 where 0 has always been "off" or "no limit";
- one that is no usable number counts as the default the settings declare (default_settings) - every call that reads
  one names that default; where a missing one has always counted as another number, it still does;
- a whole number of 2 ** 63 or more counts as the largest the history holds: a threshold that large is never reached, a
  limit that large is no limit - no check and no scan fails for it, and the log has nothing to say about it."""
import ast
import importlib
import logging
import os
import pathlib
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from conftest import T0, make_signin
from radar.plugins.signin_threats import SignInThreatsPlugin, rules, setting
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.models import graph_time
from radar.plugins.signin_threats.overview import ongoing_attacks
from radar.plugins.signin_threats.rules import RuleContext
from radar.plugins.signin_threats.setting import MOST, duration, number, usable
from test_overview import NOW as OVERVIEW_NOW, build as attacks

PACKAGE = pathlib.Path(rules.__file__).parent
REPO = pathlib.Path(__file__).resolve().parents[1]
DECLARED = SignInThreatsPlugin.default_settings


@pytest.fixture
def unsaid(monkeypatch):
    """What the settings that are no usable number said in the log so far is forgotten (it is said once a run)."""
    monkeypatch.setattr(setting, "_said", set())


def told(caplog):
    return [r.getMessage() for r in caplog.records if "Sign-in threat detection: the setting " in r.getMessage()]


# ------------------------------------------------------------------ the default an unusable value counts as
def _calls():
    """Every call of number / duration in the plug-in's modules: (where, the module, the call)."""
    for path in sorted(PACKAGE.glob("*.py")):
        if path.name == "setting.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            func = node.func if isinstance(node, ast.Call) else None
            name = getattr(func, "id", None) or getattr(func, "attr", None)
            if name in ("number", "duration") and len(node.args) >= 3:
                yield f"{path.name}:{node.lineno}", f"radar.plugins.signin_threats.{path.stem}", node


def _value(expr, module):
    """What an argument of a call says: a constant, or what an expression of the module's own names comes to."""
    if isinstance(expr, ast.Constant):
        return expr.value
    return eval(compile(ast.Expression(expr), "<call>", "eval"), vars(importlib.import_module(module)))  # noqa: S307


def test_every_number_setting_falls_back_to_the_default_the_settings_declare():
    # an unusable value counts as the default at the call - which must be what default_settings declares (and what
    # the log names). Every call of every module, also those whose default is an expression (registrations.WAIT)
    wrong, calls = [], 0
    for where, module, node in _calls():
        calls += 1
        key = node.args[1]
        assert isinstance(key, ast.Constant), f"{where}: the setting's name is no constant - it cannot be checked"
        within = next((k.value for k in node.keywords if k.arg == "within"), None)
        within = _value(within, module) if within is not None else ""
        section = DECLARED.get(within, {}) if within else DECLARED
        if key.value not in section:
            continue  # (read with a default of its own: there is no other)
        try:
            default = _value(node.args[2], module)
        except Exception:  # noqa: BLE001 - a local name: what it comes to is only known when it runs
            wrong.append(f"{where} {key.value}: its default cannot be checked - write the declared one")
            continue
        if section[key.value] != default:
            wrong.append(f"{where} {within + '.' if within else ''}{key.value}: {default} (declared {section[key.value]})")
    assert calls > 80 and wrong == []


def seed(settings, accounts=60):
    """The accounts excluded from MFA whose pattern one scan learns, with these settings."""
    state: dict = {}
    ctx = SimpleNamespace(settings=settings, state=SimpleNamespace(get=lambda k, d=None: state.get(k, d), set=state.__setitem__),
                          graph=SimpleNamespace(get_pages=lambda *a, **k: iter(())),
                          check_cancelled=lambda: None, set_status=lambda *_a: None, log=logging.getLogger("test"))
    excluded = SimpleNamespace(mfa_excluded=lambda: [SimpleNamespace(user_id=f"u{i}", enabled=True, upn=f"user{i}@contoso.com")
                                                     for i in range(accounts)])
    SignInThreatsPlugin()._seed_patterns(ctx, SimpleNamespace(add=lambda rows: []), excluded, datetime.now(timezone.utc))
    return len(state["seeded_patterns"])


def test_an_unusable_seed_accounts_per_run_counts_as_the_default_the_settings_declare(caplog, unsaid):
    declared = DECLARED["mfa_exempt_watch"]["seed_accounts_per_run"]
    with caplog.at_level(logging.WARNING):
        assert seed({"mfa_exempt_watch": {"seed_accounts_per_run": "forty"}}) == declared == 40
    assert told(caplog) == ["Sign-in threat detection: the setting mfa_exempt_watch.seed_accounts_per_run is 'forty', "
                            "not a whole number - the default, 40, is used"]
    # as it always was: what is written is used - and with none written, 10 a scan
    assert seed({"mfa_exempt_watch": {"seed_accounts_per_run": 25}}) == 25
    assert seed({"mfa_exempt_watch": {"seed_accounts_per_run": 0}}) == 0
    assert seed({"mfa_exempt_watch": {}}) == seed({}) == seed({"mfa_exempt_watch": None}) == 10


def first_baseline(settings):
    """How far back the very first scan reads the sign-ins by hand, with these settings."""
    asked = []

    def get_pages(path, params=None, max_pages=None):
        asked.append(params["$filter"])
        return iter(())

    state: dict = {}
    ctx = SimpleNamespace(settings=settings, state=SimpleNamespace(get=lambda k, d=None: state.get(k, d), set=state.__setitem__),
                          graph=SimpleNamespace(get_pages=get_pages), check_cancelled=lambda: None,
                          set_status=lambda *_a: None, log=logging.getLogger("test"))
    history = SignInHistory(":memory:")
    try:
        SignInThreatsPlugin()._ingest(ctx, history, "interactiveUser", T0)
    finally:
        history.close()
    (flt,) = asked
    return flt.split(" and ")[0]


def test_an_unusable_baseline_days_counts_as_the_default_the_settings_declare(caplog, unsaid):
    def back(days):
        return f"createdDateTime ge {graph_time(T0 - timedelta(days=days))}"

    with caplog.at_level(logging.WARNING):
        assert first_baseline({"baseline_days": "thirty"}) == back(DECLARED["baseline_days"]) == back(30)
    assert told(caplog) == ["Sign-in threat detection: the setting baseline_days is 'thirty', not a number - the "
                            "default, 30, is used"]
    # as it always was: what is written is used - and with none written, 7 days
    assert first_baseline({"baseline_days": 12}) == back(12)
    assert first_baseline({"baseline_days": 0}) == back(0)
    assert first_baseline({}) == back(7)
    for written, days in ((True, 1), (False, 0), (2.5, 2.5), ("2.5", 2.5), (-1, -1)):
        assert first_baseline({"baseline_days": written}) == back(days), written


# ------------------------------------------------------------------ a whole number a float holds, SQLite does not
@pytest.mark.parametrize("large", [2 ** 63, 10 ** 19, 1e19, "1e19", 10 ** 30, 1e300])
def test_a_whole_number_larger_than_the_history_holds_counts_as_the_largest_it_holds(caplog, unsaid, large):
    with caplog.at_level(logging.WARNING):
        assert number({"min_failures": large}, "min_failures", 10, whole=True, within="brute_force") == MOST
        assert usable(large, whole=True) == MOST
    assert told(caplog) == []                                   # what was written is used: nothing to say
    # what the history holds is as it was - and so is 0 (each setting's "no limit" / "off"), and a number that is no
    # whole number (a distance, a time: they never reach the history as they are)
    assert number({"k": MOST}, "k", 10, whole=True) == MOST and number({"k": MOST - 1}, "k", 10, whole=True) == MOST - 1
    assert number({"k": 0}, "k", 10, whole=True) == 0 and number({"k": "0"}, "k", 10, whole=True) == 0
    assert number({"k": 1e300}, "k", 900.0) == 1e300


@pytest.mark.parametrize("large", [10 ** 308 * 10, 10 ** 400, "1" + "0" * 400, "1e400"],
                         ids=["309 digits", "401 digits", "401 digits as text", "1e400 as text"])
def test_a_whole_number_too_large_for_a_float_counts_as_the_largest_the_history_holds(caplog, unsaid, large):
    # (json reads a whole number of 309 digits or more as one too large for a float: float() of it fails - it is a
    # whole number all the same, larger than any other. As text, float() makes infinity of it: the same number)
    with caplog.at_level(logging.WARNING):
        assert number({"min_failures": large}, "min_failures", 10, whole=True, within="brute_force") == MOST
        assert number({"min_distance_km": large}, "min_distance_km", 500, within="impossible_travel") == float(MOST)
    assert told(caplog) == []                                   # what was written is used: nothing to say
    with caplog.at_level(logging.WARNING):                      # (below 0 it is no count: the default, and said so)
        assert number({"min_failures": -10 ** 400}, "min_failures", 10, whole=True, within="brute_force") == 10
    (said,) = told(caplog)
    assert "is -1000" in said and "not a whole number of 0 or more - the default, 10, is used" in said and len(said) < 300
    for nothing in (float("inf"), "inf", "Infinity", float("nan")):   # (no number: the default)
        assert number({"min_failures": nothing}, "min_failures", 10, whole=True, within="brute_force") == 10


@pytest.mark.parametrize("large", [10 ** 19, 1e19], ids=["int", "float"])
def test_a_large_threshold_does_not_fail_a_check(history, large):
    # SQLite holds 2 ** 63 - 1 at most: history.candidates(..., minimum) raised OverflowError - the check failed at
    # every scan. Now a threshold that large is never reached
    rows = [make_signin(i, user_id="u1", error_code=50126) for i in range(12)]
    history.add(rows)
    rc = RuleContext.build(rows, history, {"brute_force": {"window_minutes": 60, "min_failures": large}},
                           T0 + timedelta(hours=2))
    assert rules.brute_force(rc) == []


def test_large_thresholds_fail_no_check_and_not_the_attacks_overview(history):
    big = 10 ** 30
    settings = {"brute_force": {"min_failures": big}, "password_spray": {"min_distinct_users": big},
                "distributed_attack": {"min_failures": big, "min_distinct_ips": big}, "mfa_fatigue": {"min_denials": big},
                "mfa_exempt_watch": {"min_failures": big}}
    rc = attacks(history)                                       # a rotating campaign, repeated failures, a spray
    assert ongoing_attacks(rc, hours=72).accounts               # (found with the defaults)
    rc = RuleContext.build([], history, settings, OVERVIEW_NOW, accounts=rc.accounts)
    for check in (rules.brute_force, rules.password_spray, rules.distributed_attack, rules.mfa_fatigue):
        assert check(rc) == [], check.__name__
    assert ongoing_attacks(rc, hours=72).accounts == []


@pytest.mark.parametrize("key", ["judge_per_scan", "refresh_incomplete_max"])
def test_a_large_count_of_the_scan_does_not_end_it(key):
    # history.pending / history.incomplete with LIMIT 10 ** 19 raised OverflowError: the scan ended (judge_per_scan is
    # in every settings file; "a large number" for "no limit" is a natural thing to write). A limit that large is none
    h = SignInHistory(":memory:")
    try:
        h.add([make_signin(-i, id=f"s-{key}-{i}") for i in range(3)], unjudged=True)
        limit = number({key: 10 ** 19}, key, 50000, whole=True)
        if key == "judge_per_scan":
            assert len(h.pending(limit or None)[1]) == 3
        else:
            h.incomplete(T0 - timedelta(hours=6), limit=limit)
    finally:
        h.close()


# ------------------------------------------------------------------ a threshold of 0
def test_a_wave_check_with_min_accounts_0_ends_and_finds_what_it_finds_with_1(tmp_path):
    """signin_wave.min_accounts 0 is a whole number, kept as written - but a wave has one account at least: with 0 the
    check finds what it finds with 1. (Once it never ended: an empty wave was found again and again, and the scan's
    memory grew without end - nothing asked the history, so no time limit stopped it.) A check of its own, in a
    process of its own: should it hang again, the test fails within 15 s."""
    code = textwrap.dedent("""
        import sys
        from datetime import datetime, timedelta, timezone
        sys.path.insert(0, "src")
        from radar.plugins.signin_threats import rules
        from radar.plugins.signin_threats.history import SignInHistory
        from radar.plugins.signin_threats.models import SignIn
        from radar.plugins.signin_threats.rules import RuleContext
        now = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)
        rows = [SignIn(id=f"w{i}", created=now - timedelta(minutes=30 + i), user_id=f"u{i}", upn=f"u{i}@contoso.com",
                       ip=f"203.0.113.{70 + i}", country="CA", city="Toronto", asn=64496, app="Office 365",
                       client_app="Browser", interactive=True, user_agent="Mozilla/5.0", auth_methods=["Password"],
                       password_ok=True) for i in range(5)]
        h = SignInHistory(":memory:")
        h.add(rows)
        found = [sorted((f.key, f.score) for f in rules.signin_wave(RuleContext.build(rows, h, {"signin_wave": {
            "min_accounts": least}}, now))) for least in (0, 1)]
        print("ended", found[0] == found[1])
    """)
    try:
        done = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True, timeout=15,
                              env={**os.environ, "RADAR_HOME": str(tmp_path)})
    except subprocess.TimeoutExpired:
        pytest.fail("signin_wave with min_accounts 0 did not end within 15 s")
    assert done.returncode == 0 and "ended True" in done.stdout, done.stderr[-2000:]


# ------------------------------------------------------------------ read as it always was
VALUES = [True, False, -1, 0, 0.5, 2.5, "2.5", "-1", 1e9]
WHOLE = [1, 0, -1, 0, 0, 2, None, -1, 1000000000]                       # int(): None - "2.5" is no whole number
FRACTION = [1.0, 0.0, -1.0, 0.0, 0.5, 2.5, 2.5, -1.0, 1e9]               # float()
OFF_BELOW_0 = [1.0, 0.0, 0.0, 0.0, 0.5, 2.5, 2.5, 0.0, 1e9]               # float(), and below 0 is 0 ("off")


@pytest.mark.parametrize("value, whole, fraction, at_least_0", list(zip(VALUES, WHOLE, FRACTION, OFF_BELOW_0)),
                         ids=repr)
def test_a_number_is_read_as_it_always_was_value_by_value(caplog, unsaid, value, whole, fraction, at_least_0):
    with caplog.at_level(logging.WARNING):
        assert number({"k": value}, "k", 7, was=float) == fraction
        assert number({"k": value}, "k", 7, was=setting.AT_LEAST_0) == at_least_0
        assert number({"k": value}, "k", 7, whole=True, was=setting.AT_LEAST_0) == int(at_least_0)
        if whole is not None:
            assert number({"k": value}, "k", 7, was=int) == whole
            assert type(number({"k": value}, "k", 7, was=int)) is int
    assert told(caplog) == []


def test_nan_and_infinity_are_read_as_they_always_were_where_they_were_read(caplog, unsaid):
    nan, inf = float("nan"), float("inf")
    with caplog.at_level(logging.WARNING):   # (int("2.5") failed: it is no whole number - the default, said)
        assert number({"k": "2.5"}, "k", 7, was=int) == 7
    assert told(caplog) == ["Sign-in threat detection: the setting k is '2.5', not a whole number - the default, 7, is "
                            "used"]
    assert number({"k": nan}, "k", 7, was=setting.AT_LEAST_0) == 0.0     # (max(0.0, nan): 0 - "off", "no limit")
    assert number({"k": inf}, "k", 7, was=setting.AT_LEAST_0) == inf     # (no limit)
    assert number({"k": inf}, "k", 900, was=float) == inf                 # (a speed no journey reaches)
    assert duration({"k": inf}, "k", 7, "hours", was=float) == timedelta(hours=7)   # (no time: it failed - the default)
    assert duration({"k": -1}, "k", 7, "hours", was=float) == timedelta(hours=-1)


def test_a_time_in_seconds_is_read_in_seconds():
    # (mfa_report's match_seconds_before / match_seconds_after are the only settings in seconds: read as twice as
    # long, or as no time at all, a reported MFA prompt would be matched to the wrong sign-ins)
    cfg = {"match_seconds_before": 180, "match_seconds_after": 45.5}
    assert duration(cfg, "match_seconds_before", 180, "seconds", within="mfa_report", was=float) == timedelta(seconds=180)
    assert duration(cfg, "match_seconds_after", 60, "seconds", within="mfa_report", was=float) == timedelta(seconds=45.5)
    assert duration({}, "match_seconds_after", 60, "seconds", within="mfa_report", was=float) == timedelta(seconds=60)


def test_a_time_is_50_years_at_most_and_as_far_below_0():
    # (a time of more than 50 years is 50 years - 18,250 days -, the longest RADAR counts with: time and date stay in
    # the range Python reckons in)
    years_50 = timedelta(days=50 * 365)
    assert duration({"k": 18250}, "k", 7, "days", was=float) == years_50
    assert duration({"k": 18251}, "k", 7, "days", was=float) == years_50
    assert duration({"k": 18250 * 24 * 60 + 1}, "k", 7, "minutes", was=float) == years_50
    assert duration({"k": -18251}, "k", 7, "days", was=float) == -years_50
    assert duration({"k": 18249}, "k", 7, "days", was=float) == timedelta(days=18249)


def test_the_largest_whole_number_is_the_largest_the_history_holds(history):
    # 2 ** 63 - 1 is the largest whole number SQLite keeps; one more is no number it can compare with
    assert number({"k": 2 ** 63 - 1}, "k", 10, whole=True) == 2 ** 63 - 1
    assert number({"k": 2 ** 63}, "k", 10, whole=True) == 2 ** 63 - 1
    assert number({"k": -(2 ** 63)}, "k", 10, whole=True, was=int) == -(2 ** 63 - 1)
    largest = number({"k": 10 ** 30}, "k", 10, whole=True)
    assert history._conn.execute("SELECT ? + 0", (largest,)).fetchone() == (2 ** 63 - 1,)


def check(settings, new):
    rows = [make_signin(-i, **kw) for i, kw in enumerate(new)]
    h = SignInHistory(":memory:")
    h.add(rows)
    return RuleContext.build(rows, h, settings, T0 + timedelta(minutes=30))


def test_a_threshold_with_a_fraction_is_cut_to_a_whole_number_as_it_always_was():
    # (brute_force.min_failures 2.5 is 2: two wrong passwords are an attack, as with 2)
    rc = check({"brute_force": {"window_minutes": 60}}, [dict(user_id="u1", error_code=50126)] * 2)
    found = {m: [f.key for f in rules.brute_force(RuleContext.build(rc.new, rc.history, {
        "brute_force": {"window_minutes": 60, "min_failures": m}}, rc.now))] for m in (2, 2.5, 3)}
    assert found[2.5] == found[2] != found[3] == []


@pytest.mark.parametrize("value", [False, -1, "-1", 0])
def test_slow_spray_counts_of_false_or_below_0_switch_the_check_off_as_0_does(value):
    # docs/DETECTION.md: "slow_spray (0 switches a count off)" - false is 0, and so is a count below 0: the check reads
    # nothing at all
    rc = check({"slow_spray": {"min_accounts": value, "network_min_accounts": value}},
               [dict(error_code=50126, ip="198.51.100.7")])
    asked = []
    rc.window_start = lambda *a, **kw: asked.append(a) or rc.now - timedelta(hours=24)
    assert rules.slow_spray(rc) == [] and asked == []


@pytest.mark.parametrize("value, seconds", [(-1, 0.0), ("-1", 0.0), (False, 0.0), (True, 3600.0), (0.5, 1800.0)])
def test_how_soon_a_network_is_familiar_is_never_below_0_as_it_always_was(value, seconds):
    # (familiar_after_hours below 0 - and false - is 0: at once; unvouched_after_days likewise, never before familiar)
    rc = check({"scoring": {"familiar_after_hours": value, "unvouched_after_days": value}}, [{}])
    assert rc.assessor.familiar_after.total_seconds() == seconds
    assert rc.assessor.unvouched_after.total_seconds() == max(seconds, seconds * 24)


@pytest.mark.parametrize("minutes, wait", [(-1, 60.0), (False, 60.0), (0, 60.0), (5, 300.0), ("abc", 1800.0)])
def test_the_wait_for_an_enrolment_proof_is_a_minute_at_least_as_it_always_was(monkeypatch, minutes, wait):
    from radar.plugins.signin_threats import enrolment

    waits = []

    def settle(*args, **kw):
        waits.append(args[-1].total_seconds())
        raise RuntimeError("recorded")

    monkeypatch.setattr(enrolment, "settle", settle)
    ctx = SimpleNamespace(settings={"device_enrolment": {"wait_minutes": minutes}}, rule_enabled=lambda rule: True,
                          state=SimpleNamespace(get=lambda k, d=None: d, set=lambda k, v: None),
                          log=logging.getLogger("test"))
    h = SignInHistory(":memory:")
    try:
        SignInThreatsPlugin()._settle_enrolments(ctx, h, [], T0)
    except RuntimeError:
        pass
    finally:
        h.close()
    assert waits == [wait]


def test_the_log_writes_true_false_and_null_as_the_settings_file_does(caplog, unsaid):
    from radar.config import shown

    assert [shown(v) for v in (True, False, None, float("nan"), float("inf"), -float("inf"))] == [
        "true", "false", "null", "NaN", "Infinity", "-Infinity"]
    assert shown([True, None, "x", 2.5]) == "[true, null, 'x', 2.5]"
    assert shown({"a": False, "b": [None]}) == "{'a': false, 'b': [null]}"
    with caplog.at_level(logging.WARNING):
        number({"k": None}, "k", 10, within="brute_force")
        number({"j": [False]}, "j", 10, within="brute_force")
    assert told(caplog) == [
        "Sign-in threat detection: the setting brute_force.k is null, not a number of 0 or more - the default, 10, "
        "is used",
        "Sign-in threat detection: the setting brute_force.j is [false], not a number of 0 or more - the default, 10, "
        "is used"]
