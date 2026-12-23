"""The settings of the sign-in check that are no numbers - sections, lists, texts, patterns, AS numbers -, whatever
their type or shape: none ends a scan, a check or a rating.

- A section that is no section counts as one with nothing in it: each of its settings counts as its default. A list,
  a list of AS numbers or of patterns of another shape (a number, true, a text that is not empty) counts as its
  default; an entry of no use ("²" among the AS numbers, a pattern that cannot be read) is left out. Either is said in
  the log once.
- A value that can be used is used as it always was: a list written as {entry: note} is the list of its entries, an
  empty text a list with nothing in it, a text setting that is no text its text (api_version 1: v1.0), true a number
  (1).

Whole scans run against a made-up Microsoft Graph (as in test_download_bounds); example data only (contoso.com,
192.0.2.x, 198.51.100.x, 203.0.113.x, 198.18.x.x)."""
import copy
import logging
import re
import threading
from datetime import timedelta

import pytest
import requests

from conftest import T0, make_signin
from radar.config import ConfigManager
from radar.plugin_manager import PluginManager
from radar.plugins.signin_threats import SignInThreatsPlugin, asnames, hosts, netintel, offices, plugin, rules, setting
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.models import SignIn
from radar.plugins.signin_threats.rules import RuleContext
from radar.plugins.signin_threats.setting import as_numbers, networks, pattern
from radar.store import Store
from test_download_bounds import BG, HAND, NOW, Server, client, within

PLUGIN = "signin_threats"
DECLARED = SignInThreatsPlugin.default_settings
# read by the check, not declared: the offices and the virtual desktops (missing: none)
UNDECLARED = {"offices": None, "virtual_desktops": []}
MAPPINGS = {("ignore_ips",), ("trusted_ips",)}   # a list of addresses, or {address: label}
ODD = [7, "abc", [7], {"x": 7}, None, True]      # a number, a text, a list, a section, null, true


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """No scan here asks anyone but the made-up Graph: the names of the networks are not looked up, and whatever
    would go out anyway fails the test."""
    asked = []

    def send(adapter, request, *args, **kw):
        asked.append(request.url)
        raise requests.ConnectionError("no network in the tests")

    monkeypatch.setattr(asnames.AsnNameResolver, "_fetch", lambda self, asn, session=None: "")
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    yield
    assert asked == []


@pytest.fixture
def unsaid(monkeypatch):
    """What the settings of no use said in the log so far is forgotten (it is said once a run)."""
    monkeypatch.setattr(setting, "_said", set())


def told(caplog):
    return [r.getMessage() for r in caplog.records if "Sign-in threat detection: the setting " in r.getMessage()]


def errors(caplog):
    return [f"{r.getMessage()} {r.exc_text or ''}".strip() for r in caplog.records if r.levelno >= logging.ERROR]


# ------------------------------------------------------------------------------------------------ the tenant
def uid(name):
    return f"{sum(map(ord, name)):08x}-0000-4000-8000-{sum(map(ord, name)):012x}"


def signin(n, minutes_ago, user, ip, *, country="CA", city="Toronto", lat=43.65, lon=-79.38, error=0, asn=64496,
           kind=HAND, device="", agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/141.0", client="Browser"):
    when = NOW - timedelta(minutes=minutes_ago)
    return {"id": f"s-{n:04d}", "createdDateTime": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z", "userId": uid(user),
            "userPrincipalName": f"{user}@contoso.com", "ipAddress": ip, "autonomousSystemNumber": asn,
            "status": {"errorCode": error}, "clientAppUsed": client, "isInteractive": kind == HAND,
            "location": {"countryOrRegion": country, "city": city,
                         "geoCoordinates": {"latitude": lat, "longitude": lon}},
            "appDisplayName": "Office 365", "signInEventTypes": [kind], "userAgent": agent,
            "deviceDetail": {"deviceId": device, "displayName": device, "operatingSystem": "Windows10"}}


def tenant():
    """Six people at home in Toronto for ten days - and what the checks find in the last hours: a brute force, a
    password spray, new countries, an impossible journey, a wave of sign-ins from one new network with an attack
    tool, legacy authentication, background sign-ins."""
    people = ["alice", "bob", "carol", "dave", "erin", "frank"]
    rows, n = [], iter(range(10_000))
    for day in range(2, 11):
        rows += [signin(next(n), 60 * 24 * day + k, user, "203.0.113.10", device=f"pc-{user}")
                 for k, user in enumerate(people)]
    rows += [signin(next(n), 120 - k, "bob", "198.51.100.66", country="NL", city="Amsterdam", lat=52.37, lon=4.9,
                    error=50126, asn=64497) for k in range(12)]                                    # brute force
    rows += [signin(next(n), 70 - k, user, "198.51.100.77", country="RO", city="Bucharest", lat=44.43, lon=26.1,
                    error=50126, asn=64498) for k, user in enumerate(people)]                      # spray
    rows.append(signin(next(n), 30, "carol", "198.18.4.1", country="DK", city="Copenhagen", lat=55.68, lon=12.57,
                       asn=64500))                                                                 # new country
    rows += [signin(next(n), 90, "dave", "203.0.113.10", device="pc-dave"),
             signin(next(n), 60, "dave", "198.18.9.9", country="KR", city="Seoul", lat=37.57, lon=126.98,
                    asn=64501)]                                                                    # impossible travel
    rows += [signin(next(n), 40 + k, user, f"198.18.7.{k + 1}", country="CA", city="Montreal", lat=45.5,
                    lon=-73.57, asn=64511, agent="python-requests/2.32") for k, user in enumerate(people[:5])]  # wave
    rows.append(signin(next(n), 20, "frank", "203.0.113.10", client="IMAP4", agent="BAV2ROPC"))    # legacy auth
    rows += [signin(next(n), 10 + k, "alice", "203.0.113.10", kind=BG, device="pc-alice") for k in range(5)]
    return rows


def scan(tmp_path, monkeypatch, settings, name="scan", **plugin):
    """The very first scan of a new installation with these settings (and, in ``plugin``, what else the settings file
    has for the plug-in): (its context, what it found - rule, key, score)."""
    home = tmp_path / name
    monkeypatch.setenv("RADAR_HOME", str(home))
    stop = threading.Event()
    server = Server(tenant(), size=50)
    cfg = ConfigManager(home / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: client(server, stop), user_dir=home / "none",
                       stop_event=stop)
    pm.discover()
    cfg.set("plugins", PLUGIN, "settings", value=settings)
    for key, value in plugin.items():
        cfg.set("plugins", PLUGIN, key, value=value)
    ctx = pm.build_context(PLUGIN)
    findings = within(lambda: SignInThreatsPlugin().run(ctx), 30)
    return ctx, sorted((f.rule_id, f.key, f.score) for f in findings)


def settings_with(path, value, *more):
    """The declared settings with the one at ``path`` (its keys, outermost first) - and those at ``more`` - set to
    ``value``."""
    out = copy.deepcopy(DECLARED)
    for keys in (path, *more):
        node = out
        for key in keys[:-1]:
            node = node[key]
        node[keys[-1]] = copy.deepcopy(value)
    return out


def every_path(node=DECLARED, path=()):
    """Every setting the check declares - the sections and what is in them -, and those it reads undeclared."""
    for key, value in node.items():
        yield path + (key,), value
        if isinstance(value, dict):
            yield from every_path(value, path + (key,))
    if not path:
        yield from (((key,), value) for key, value in UNDECLARED.items())


def usable(path, default, value):
    """Can the setting at ``path`` (declared as ``default``) use ``value`` - so that it may find otherwise than with
    its default? As it always could: a switch takes any value for true or false; a number any number - true too (1);
    a list a list or {entry: note} (its entries); a text any value (as its text: 7 is "7"); a section only a
    section."""
    if isinstance(default, bool):
        return True
    if isinstance(default, (int, float)):
        return isinstance(value, (int, float))
    if default is None or isinstance(default, list):   # (a list - or none: the patterns of suspicious_user_agents)
        return isinstance(value, (list, dict))
    if isinstance(default, str):
        return True
    return isinstance(value, type(default))


# ------------------------------------------------------------------------------------------------ every setting
@pytest.mark.parametrize("value", ODD, ids=["number", "text", "list", "section", "null", "true"])
def test_no_setting_of_any_type_or_shape_fails_a_scan_and_one_of_no_use_finds_what_its_default_finds(
        tmp_path, monkeypatch, caplog, unsaid, value):
    """Every setting the check reads set to ``value`` - through whole scans: each scan ends, no check of it fails,
    nothing in it raises, nothing is said twice. Where a setting cannot use the value, the scan finds exactly what it
    finds with the declared settings: the value counts as the default.

    (Setting by setting that is some 120 scans a value; they go in groups instead - those of one depth that cannot
    use the value together, those that can together, the rest declared. A group that goes wrong is scanned again
    setting by setting, so the failure names its settings.)"""
    with caplog.at_level(logging.WARNING):
        base_ctx, base = scan(tmp_path, monkeypatch, copy.deepcopy(DECLARED), "declared")
    assert errors(caplog) == [] and base_ctx.incomplete == []
    assert {"brute_force", "password_spray", "new_country", "impossible_travel", "signin_wave", "legacy_auth",
            "attack_tooling"} <= {rule for rule, _key, _score in base}   # (what the tenant is made to show)
    scans = iter(range(10_000))

    def wrong_with(paths, compare):
        caplog.clear()
        names = ", ".join(".".join(p) for p in paths)
        try:
            with caplog.at_level(logging.WARNING):
                ctx, found = scan(tmp_path, monkeypatch, settings_with(paths[0], value, *paths[1:]), f"s{next(scans)}")
        except Exception as exc:  # noqa: BLE001 - the scan ended: which setting did it?
            return [f"{names} = {value!r}: the scan ended - {exc!r}"]
        said = told(caplog)
        if errors(caplog) or ctx.incomplete or len(said) != len(set(said)):
            return [f"{names} = {value!r}: {errors(caplog) or ctx.incomplete or said}"]
        if compare and found != base:
            return [f"{names} = {value!r} finds otherwise than the default: {set(found) ^ set(base)}"]
        return []

    groups = {}   # (depth, can it use the value) -> the settings
    for path, default in every_path():
        groups.setdefault((len(path), usable(path, default, value)), []).append(path)
    wrong = []
    for (_depth, can), paths in sorted(groups.items()):
        found = wrong_with(paths, compare=not can)
        if found and len(paths) > 1:   # (which of them?)
            found = [w for path in paths for w in wrong_with([path], compare=not can)] or found
        wrong += found
    assert wrong == []


# ------------------------------------------------------------------------------------------------ the wrong shape
def test_a_trusted_asn_written_with_a_digit_that_is_no_decimal_fails_no_check(history, caplog, unsaid):
    # ("²" is a digit to str.isdigit - not one int() reads: it is no AS number, left out and said once)
    rows = [make_signin(i, error_code=50126) for i in range(3)]
    history.add(rows)
    with caplog.at_level(logging.WARNING):
        for _ in range(2):
            rc = RuleContext.build(rows, history, {"scoring": {"trusted_asns": ["²", 64500]}}, T0 + timedelta(hours=1))
            rc.assessor.assess(rows[0], 10, "example")     # (what every check that rates a sign-in does first)
    assert rc.assessor.trusted_asns == {64500}
    assert told(caplog) == ["Sign-in threat detection: the setting scoring.trusted_asns has '²' in it, which is no AS "
                            "number - it is left out"]


@pytest.mark.parametrize("settings", [
    {"pinned_accounts": ["scanner@contoso.com"]},                       # no section
    {"pinned_accounts": {"accounts": ["scanner@contoso.com"]}},         # no {account: addresses}
    {"pinned_accounts": {"accounts": {"scanner@contoso.com": 7}}},      # no list of addresses
    {"scoring": {"extra_asns": [64500]}},                                # no {AS number: [name, category]}
    {"scoring": {"extra_asns": {"64500": ["My VPN provider"]}}},        # a name without its category
    {"new_country": {"allowed_countries": ["CA", 1, None]}},            # a number, null among the country codes
    {"new_country": ["CA"]},                                             # no section
    {"ignore_users": 7}, {"breakglass_accounts": 7}, {"ignore_ips": 7},  # no list
    {"scoring": {"suspicious_user_agents": ["(unclosed"]}},              # no regular expression
    {"scoring": 7}, {"risky_signin": {"min_risk_level": 7}}, [], 7,
], ids=["pinned-list", "pinned-accounts-list", "pinned-addresses-number", "extra-asns-list", "extra-asns-one-item",
        "allowed-countries-number", "new-country-list", "ignore-users-number", "breakglass-number", "ignore-ips-number",
        "agents-unreadable", "scoring-number", "risk-level-number", "settings-list", "settings-number"])
def test_a_setting_of_the_wrong_shape_fails_no_check(history, settings):
    rows = [make_signin(0, asn=64500, country="DK", city="Copenhagen", lat=55.68, lon=12.57),
            make_signin(-60 * 24 * 3, asn=64500)]
    history.add(rows)
    rc = RuleContext.build(rows[:1], history, settings, T0 + timedelta(hours=1))
    rc.assessor.assess(rows[0], 10, "example")
    list(rules.new_country(rc))
    list(rules.risky_signin(rc))


@pytest.mark.parametrize("path, value", [
    (("virtual_desktops",), 7), (("offices",), 7), (("trusted_ips",), 7), (("ignore_users",), 7),
    (("breakglass_accounts",), 7), (("event_types",), 7), (("event_types",), "interactiveUser"),
    (("pinned_accounts",), ["alice@contoso.com"]), (("scoring", "extra_asns"), [64500]),
    (("new_country",), "CA"),
], ids=lambda v: ".".join(v) if isinstance(v, tuple) else repr(v))
def test_a_setting_of_the_wrong_shape_counts_as_its_default_and_is_said_once(tmp_path, monkeypatch, caplog, unsaid,
                                                                             path, value):
    _ctx, base = scan(tmp_path, monkeypatch, copy.deepcopy(DECLARED), "declared")
    with caplog.at_level(logging.WARNING):
        for n in range(2):
            ctx, found = scan(tmp_path, monkeypatch, settings_with(path, value), f"s{n}")
            assert found == base and ctx.incomplete == [] and errors(caplog) == []
    (said,) = told(caplog)
    assert said.startswith(f"Sign-in threat detection: the setting {'.'.join(path)} is {value!r}, not ")
    assert len(said) < 300


def test_a_pattern_that_cannot_be_read_is_left_out_and_the_others_still_find(caplog, unsaid):
    patterns = ["python-requests", "(unclosed", "(?i)curl", "go-http-client"]
    with caplog.at_level(logging.WARNING):
        found = pattern({"suspicious_user_agents": patterns}, "suspicious_user_agents", [], within="scoring")
        pattern({"suspicious_user_agents": patterns}, "suspicious_user_agents", [], within="scoring")
    assert found.search("python-requests/2.32") and found.search("Go-http-client/1.1") and not found.search("curl")
    assert [s.split(" in it, which is ")[0] for s in told(caplog)] == [
        "Sign-in threat detection: the setting scoring.suspicious_user_agents has '(unclosed'",
        "Sign-in threat detection: the setting scoring.suspicious_user_agents has '(?i)curl'"]


@pytest.mark.parametrize("patterns", [None, [], ["python-requests", "", "curl/"], [7, "BAV2ROPC"]])
def test_patterns_that_can_be_read_find_what_they_always_found(patterns):
    """As 1.0.15's netintel.compile_user_agents always made them: all of them in one, any case - the default ones for
    null, none for an empty list."""
    items = [p for p in (netintel.DEFAULT_SUSPICIOUS_USER_AGENTS if patterns is None else patterns) if p]
    expected = re.compile("|".join(f"(?:{p})" for p in items), re.IGNORECASE) if items else None
    assert pattern({"suspicious_user_agents": patterns}, "suspicious_user_agents",
                   netintel.DEFAULT_SUSPICIOUS_USER_AGENTS, within="scoring") == expected


def test_as_numbers_are_read_as_int_reads_them(caplog, unsaid):
    entries = ["64500", 64501, " 64502", "AS64503", "²", 64504.0, True, None, [64505]]
    with caplog.at_level(logging.WARNING):
        assert as_numbers({"trusted_asns": entries}, "trusted_asns", within="scoring") == {64500, 64501}
        assert as_numbers({"trusted_asns": "64500"}, "trusted_asns", within="scoring") == set()
    assert len(told(caplog)) == 8   # (each entry of no use once - and the text that is no list)


def test_an_as_number_of_more_digits_than_python_reads_is_left_out(caplog, unsaid):
    # (Python turns no text of more than 4,300 digits into a number: it is left out, as "AS64500" is)
    with caplog.at_level(logging.WARNING, logger="radar.plugin.signin_threats"):
        got = as_numbers({"trusted_asns": ["1" * 4301, "64500"]}, "trusted_asns", within="scoring")
    assert got == {64500} and len(told(caplog)) == 1


def test_such_an_as_number_does_not_end_every_rating(history):
    rc = RuleContext.build([], history, {"scoring": {"trusted_asns": ["1" * 4301, "64500"]}}, T0)
    assert rc.assessor.trusted_asns == {64500}   # (it raised ValueError: every check that rates a sign-in failed)


@pytest.mark.parametrize("value", [0, False])
def test_a_list_setting_written_as_0_or_false_counts_as_its_default(value):
    # 0 or false would be a list with nothing in it - event_types: 0 would read no sign-in in the background - where a
    # number, true or false counts as the default (said once). (1.0.15 failed with 0 for a list)
    from radar.plugins.signin_threats.setting import listing
    assert listing({"corporate_types": value}, "corporate_types", ["azureADJoined"]) == ["azureADJoined"]
    assert SignInThreatsPlugin._event_types({"event_types": value}) == ["interactiveUser", "nonInteractiveUser"]


def test_a_section_that_is_no_section_is_said_and_a_missing_one_is_not(caplog, unsaid):
    # a section written as a number (or a list, a text) counts as empty, and is said; one that is simply missing is
    # not said at all
    with caplog.at_level(logging.WARNING, logger="radar.plugin.signin_threats"):
        assert setting.section({"brute_force": 7}, "brute_force") == {}
        assert setting.section({}, "impossible_travel") == {}
    said = [r.getMessage() for r in caplog.records]
    assert said == ["Sign-in threat detection: the setting brute_force is 7, not a section of settings ({...}) - each "
                    "of its settings counts as its default"]


def test_networks_named_in_the_settings_are_read_as_they_always_were(caplog, unsaid):
    named = {"64500": ["My VPN provider", "vpn"], "64501": "My hoster", "64502": ["Our office ISP"],
             "64503": ["Proxy", "proxy", "more"], "64504": None, "AS64505": ["Proxy", "proxy"], 64506: ["Lab", "lab"]}
    with caplog.at_level(logging.WARNING):
        got = networks({"extra_asns": named}, "extra_asns", within="scoring")
    assert got == {"64500": ("My VPN provider", "vpn"), "64501": ("My hoster", "hosting"),
                   "64502": ("Our office ISP", "hosting"), "64503": ("Proxy", "proxy"), "64506": ("Lab", "lab")}
    assert netintel.asn_info(64500, got) == ("My VPN provider", "vpn")
    assert netintel.asn_info(64502, {"64502": ["Our office ISP"]}) == ("Our office ISP", "hosting")
    assert told(caplog) == ["Sign-in threat detection: the setting scoring.extra_asns has 'AS64505' in it, which is "
                            "no AS number - it is left out"]


@pytest.mark.parametrize("settings, rules_on", [(7, None), ("abc", None), ([7], None), (True, None), (None, None),
                                                ({}, 7), ({}, ["brute_force"]), ({}, "abc")], ids=repr)
def test_settings_or_rules_of_the_plugin_of_the_wrong_shape_count_as_the_defaults(tmp_path, monkeypatch, caplog,
                                                                                  settings, rules_on):
    # (the plug-in's settings no {setting: value}: each setting counts as its default; its rules no {rule: on}: each
    # rule is on or off as it is by default. Nothing given - null - is what it always was: the defaults, unsaid)
    _ctx, base = scan(tmp_path, monkeypatch, copy.deepcopy(DECLARED), "declared")
    with caplog.at_level(logging.WARNING):
        ctx, found = scan(tmp_path, monkeypatch, settings, "odd", **({} if rules_on is None else {"rules": rules_on}))
    assert found == base and ctx.incomplete == [] and errors(caplog) == []
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith("config.json: plugins.")]
    if settings is None:
        assert said == []
    else:
        (one,) = said
        assert one.startswith(f"config.json: plugins.signin_threats.{'settings' if rules_on is None else 'rules'} is ")


def test_settings_of_the_plugin_of_the_wrong_shape_are_said_once_not_every_scan(tmp_path, caplog):
    cfg = ConfigManager(tmp_path / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: None, user_dir=tmp_path / "none",
                       stop_event=threading.Event())
    pm.discover()
    cfg.set("plugins", PLUGIN, "settings", value=[7])
    cfg.set("plugins", PLUGIN, "rules", value=7)
    with caplog.at_level(logging.WARNING):
        contexts = [pm.build_context(PLUGIN) for _ in range(3)]
    assert all(ctx.settings == DECLARED and ctx.settings is not DECLARED for ctx in contexts)
    assert len([r for r in caplog.records if r.getMessage().startswith("config.json: plugins.")]) == 2


# ------------------------------------------------------------------------------------------------ as they always were
WHEN = T0 + timedelta(hours=1)
BACKUP = "svc-backup@contoso.com"


def one_signin(**kw):
    """A sign-in of the backup account, half an hour before WHEN (``kw``: what else it has)."""
    base = dict(id="n1", created=WHEN - timedelta(minutes=30), user_id="u1", upn=BACKUP, ip="203.0.113.20",
                country="DK", city="Copenhagen", lat=55.68, lon=12.57, app="Office 365", client_app="Browser",
                interactive=True)
    base.update(kw)
    return SignIn(**base)


def built(changes, new=()):
    """A rule context with the declared settings and ``changes`` (``section__key`` for a key of a section)."""
    settings = copy.deepcopy(DECLARED)
    for name, value in changes.items():
        section, _, key = name.rpartition("__")
        (settings[section] if section else settings)[key] = value
    return RuleContext.build(list(new), SignInHistory(":memory:"), settings, WHEN)


def test_ignore_users_written_as_entries_with_a_note_still_ignores_the_accounts_it_names():
    # ({entry: note, ...} lists its entries - each with a note: it always did, as a list does)
    assert BACKUP in built({"ignore_users": {BACKUP: "backup service, signs in from the data centre"}}).ignore_users


def test_breakglass_accounts_written_as_entries_with_a_note_still_names_them():
    assert BACKUP in built({"breakglass_accounts": {BACKUP: "emergency account 1"}}).breakglass


def test_trusted_asns_written_as_entries_with_a_note_still_trusts_those_networks():
    assert built({"scoring__trusted_asns": {"64500": "our VPN provider"}}).assessor.trusted_asns == {64500}


def test_virtual_desktops_written_as_entries_with_a_note_still_match_those_hosts():
    assert [h["match"] for h in hosts.load({"virtual_desktops": {"CTX-A-*": "Citrix"}})] == ["CTX-A-*"]


def test_legacy_auth_allowed_users_written_as_entries_with_a_note_still_allows_them():
    s = one_signin(client_app="IMAP4")
    assert rules.legacy_auth(built({"legacy_auth__allowed_users": {BACKUP: "scanner mailbox"}}, [s])) == []
    assert rules.legacy_auth(built({}, [s]))                               # (not allowed: found)


def test_allowed_countries_written_as_entries_with_a_note_still_are_the_list():
    s = one_signin(country="BR", city="Sao Paulo", lat=-23.55, lon=-46.63)
    rc = built({"new_country__allowed_countries": {"DK": "Denmark", "EE": "Estonia"}}, [s])
    assert rules._new_country_verdict(rc, s) is not None                  # not on the list of allowed countries


def test_the_ips_of_an_office_written_as_entries_with_a_note_are_still_trusted(caplog, unsaid):
    settings = {"offices": [{"name": "HQ", "city": "Copenhagen", "country": "DK",
                             "ips": {"203.0.113.20": "fibre line", "203.0.113.21": "backup line"}}]}
    with caplog.at_level(logging.WARNING):
        assert {"203.0.113.20", "203.0.113.21"} <= set(offices.trusted_map(settings))
    assert told(caplog) == []


@pytest.mark.parametrize("key", ["ignore_users", "ignore_ips", "breakglass_accounts", "virtual_desktops"])
def test_an_empty_text_for_a_list_is_a_list_with_nothing_in_it(caplog, unsaid, key):
    # (as it always was - and nothing to say about it; a text that is not empty counts as the default, said once)
    with caplog.at_level(logging.WARNING):
        assert setting.listing({key: ""}, key, ["default"]) == []
        assert setting.listing({key: "203.0.113.5"}, key, ["default"]) == ["default"]
    assert [s.split(", not ")[0] for s in told(caplog)] == [f"Sign-in threat detection: the setting {key} is "
                                                            "'203.0.113.5'"]


def test_entries_of_a_list_of_texts_that_are_no_text_are_read_as_their_text(caplog, unsaid):
    # (a number is its digits - an entry such as null or true its text too, as always: it names nothing; said once)
    with caplog.at_level(logging.WARNING):
        for _ in range(2):
            assert setting.texts({"k": ["a", 7, 2.5, None, True]}, "k", []) == ["a", "7", "2.5", "None", "True"]
        assert setting.texts({"k": ["CA", "", None, 0, " "]}, "k", [], empty=False) == ["CA", " "]
    assert len(told(caplog)) == 2


def test_a_list_inside_a_list_of_texts_is_not_written_to_the_log_whole(caplog, unsaid):
    # ignore_users written with one pair of brackets too many: [[...2,000 accounts...]] - the entry and what it is read
    # as are said cut short (config.shown), never the whole list
    accounts = [f"user{i}@contoso.com" for i in range(2000)]
    with caplog.at_level(logging.WARNING, logger="radar.plugin.signin_threats"):
        setting.texts({"ignore_users": [accounts]}, "ignore_users", [])
    said = [r.getMessage() for r in caplog.records]
    assert said, "the entry that is no text is said in the log"
    assert max(len(m) for m in said) < 500, f"a log line of {max(len(m) for m in said):,} characters"
    assert not any("user1999@contoso.com" in m for m in said), "the whole list of accounts is in the log"


def test_a_value_is_said_whole_up_to_80_characters_and_cut_short_after():
    # (what a setting of no use is, as the log says it: its text as the settings file writes it)
    from radar.config import shown

    assert shown("x" * 78) == repr("x" * 78)                                 # 80 characters with its quotes
    assert shown("x" * 79) == "'" + "x" * 49 + "... (81 characters)"


def test_the_patterns_of_32_lists_are_kept_and_a_33rd_starts_afresh(monkeypatch):
    # (each list is worked out once while no more than 32 are in use - every RuleContext asks; beyond that the ones
    # kept are let go: a list that changes with every edit of the settings does not pile up)
    monkeypatch.setattr(setting, "_patterns", {})
    worked_out = []
    real = setting._joined
    monkeypatch.setattr(setting, "_joined", lambda items: worked_out.append(list(items)) or real(items))
    lists = [{"p": [f"tool{i}/"]} for i in range(33)]
    for _ in range(2):
        for settings in lists[:32]:
            assert pattern(settings, "p", []).search(settings["p"][0] + "1.0")
    assert len(worked_out) == 32                                             # each of 32 once
    pattern(lists[32], "p", [])                                              # a 33rd
    pattern(lists[0], "p", [])                                               # the first is worked out again
    assert worked_out[-2:] == [["tool32/"], ["tool0/"]]


ABSENT = object()


@pytest.mark.parametrize("value, api", [(ABSENT, "beta"), ("beta", "beta"), ("BETA", "beta"),
                                        ("v1.0", "v1.0"), (1, "v1.0"), (1.0, "v1.0"), (None, "v1.0"), (True, "v1.0"),
                                        (["beta"], "v1.0"), ("", "v1.0")], ids=repr)
def test_an_api_version_that_is_no_text_is_read_as_its_text(caplog, unsaid, value, api):
    # (1 or 1.0 - and null - is not "beta": v1.0, as it always was. Nothing to say about it)
    with caplog.at_level(logging.WARNING):
        assert plugin._api({} if value is ABSENT else {"api_version": value}) == api
    assert told(caplog) == []


@pytest.mark.parametrize("types, kinds", [({"interactiveUser": True, "nonInteractiveUser": True},
                                           ["interactiveUser", "nonInteractiveUser"]),
                                          ({"nonInteractiveUser": "background"}, ["nonInteractiveUser"]),
                                          ({}, ["interactiveUser"]), ("", ["interactiveUser"])], ids=repr)
def test_event_types_written_as_entries_with_a_note_are_read_by_their_entries(types, kinds):
    assert SignInThreatsPlugin._event_types({"event_types": types}) == kinds


@pytest.mark.parametrize("empty", [[], "", 0, False, {}], ids=repr)
def test_plugin_settings_that_are_empty_count_as_none_given_each_as_when_it_is_missing(tmp_path, caplog, empty):
    # (as they always did: each setting as when it is missing from them - the first baseline 7 days, sign-ins by hand
    # only, 10 accounts' patterns a scan ... - and nothing to say about it)
    cfg = ConfigManager(tmp_path / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: None, user_dir=tmp_path / "none",
                       stop_event=threading.Event())
    pm.discover()
    cfg.set("plugins", PLUGIN, "settings", value=empty)
    with caplog.at_level(logging.WARNING):
        ctx = pm.build_context(PLUGIN)
    assert ctx.settings == {}
    assert SignInThreatsPlugin._event_types(ctx.settings) == ["interactiveUser"]
    assert [r for r in caplog.records if r.getMessage().startswith("config.json: plugins.")] == []


TRUSTED = {"203.0.113.5": "CA office (HQ Toronto)"}


@pytest.mark.parametrize("empty", [[], {}, "", 0, False, {"HQ": {"ips": ["203.0.113.9"]}}], ids=repr)
def test_offices_with_no_office_in_them_are_saved_offices_none_of_them(caplog, unsaid, empty):
    # (as they always were: the offices are saved - and there is none; they are not derived from the old labels)
    settings = {"trusted_ips": dict(TRUSTED), "offices": empty}
    with caplog.at_level(logging.WARNING):
        assert offices.configured(settings) and offices.load(settings) == [] and offices.by_name(settings) == {}
        assert offices.trusted_map(settings) == TRUSTED
    assert told(caplog) == []
    derived = offices.load({"trusted_ips": dict(TRUSTED)})                  # (never saved: derived)
    assert [o.name for o in derived] == ["CA office"]


def test_offices_written_as_a_text_have_no_office_in_them_and_it_is_said_once(caplog, unsaid):
    settings = {"trusted_ips": dict(TRUSTED), "offices": "HQ"}
    with caplog.at_level(logging.WARNING):
        for _ in range(2):
            assert offices.configured(settings) and offices.load(settings) == []
    (said,) = told(caplog)
    assert said.startswith("Sign-in threat detection: the setting offices is 'HQ', not ")


@pytest.mark.parametrize("value, place", [(True, 1.0), ("52.5", 52.5), (0, 0.0), (float("nan"), None),
                                          (float("inf"), None), ("abc", None), (None, None)], ids=repr)
def test_a_place_of_an_office_is_read_as_it_always_was_and_none_the_map_cannot_show(value, place):
    # (true is 1, a number in a text that number; nan and infinity are no place the map can show: none)
    (office,) = offices.load({"offices": [{"name": "HQ", "ips": ["203.0.113.10"], "lat": value, "lon": value}]})
    assert (office.lat, office.lon) == (place, place)


def test_one_unreadable_pattern_among_many_is_left_out_without_costing_seconds(caplog, unsaid, monkeypatch):
    # (each entry is read by itself once, and those left are put together once - not each with all the ones before it:
    # a thousand entries took seconds so, for every RuleContext - each scan, the overview, the map, every search page)
    import time

    monkeypatch.setattr(setting, "_patterns", {})
    patterns = [f"tool{i}/" for i in range(1000)] + ["(?i)bad"]
    re.purge()
    began = time.perf_counter()
    with caplog.at_level(logging.WARNING):
        found = pattern({"suspicious_user_agents": patterns}, "suspicious_user_agents", [], within="scoring")
    assert time.perf_counter() - began < 2.0
    assert found is not None and found.search("tool999/1.0") and not found.search("bad")
    assert [s.split(" in it, which is ")[0] for s in told(caplog)] == [
        "Sign-in threat detection: the setting scoring.suspicious_user_agents has '(?i)bad'"]


def test_patterns_that_name_a_group_alike_keep_the_first_and_each_list_is_read_once(caplog, unsaid, monkeypatch):
    monkeypatch.setattr(setting, "_patterns", {})
    patterns = ["(?P<tool>curl)/", "zgrab", "(?P<tool>wget)/"]
    with caplog.at_level(logging.WARNING):
        first = pattern({"p": patterns}, "p", [])
        again = pattern({"p": list(patterns)}, "p", [])
    assert first is again and first.search("curl/8") and first.search("zgrab/0") and not first.search("wget/1")
    assert [s.split(" in it, which is ")[0] for s in told(caplog)] == [
        "Sign-in threat detection: the setting p has '(?P<tool>wget)/'"]
