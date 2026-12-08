"""A guard on how the checks of the sign-in scan read the history as the tenant grows: run over a made-up tenant, each
check asks the history about as often as there are accounts - never once for each sign-in it judges, which is what took
minutes on a tenant ten times this size (tests/bench_scale.py measures that). Counted are the statements the history
runs, not seconds: a slow test machine changes nothing.

Each new sign-in of an account is one more for the check that asks per sign-in; here an account has about 40 new ones
(two days by hand, three hours in the background), so a check that asks per sign-in is far above its share. (With the
reads of an account's countries and profile made per sign-in again, signin_wave, aitm_replay and new_country are.)"""
import random
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from radar.plugins.signin_threats import SignInThreatsPlugin, rules
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.models import SignIn
from radar.plugins.signin_threats.rules import RuleContext

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
DAY, HOUR, MINUTE = timedelta(days=1), timedelta(hours=1), timedelta(minutes=1)
ACCOUNTS = 40
PLACES = {"CA": ("Toronto", 43.65, -79.38), "US": ("Chicago", 41.88, -87.63), "DE": ("Berlin", 52.52, 13.4),
          "BR": ("Sao Paulo", -23.55, -46.63), "JP": ("Tokyo", 35.68, 139.69)}
# Statements a check may run: so many per account with new sign-ins, plus a few for the whole run (reading the
# machines, the indicators, the account changes ...). Checks that look a sign-in up by design - each one cheaply, by
# an index - have their own, per sign-in of the kind they judge:
PER_ACCOUNT, FIXED = 6, 25
PER_SIGNIN = {
    "impossible_travel": "the previous located sign-in of each sign-in by hand (one row, by the account's index)",
    "new_shared_ip": "when each address signed in from by hand was first seen (one row, by the address's index)",
}


def uid(a: int) -> str:
    return f"{a:08x}-0000-4000-8000-{a:012x}"


def upn(a: int) -> str:
    return f"user{a}@contoso.com"


SEQ = iter(range(10 ** 9))


def sig(a: int, when: datetime, hand: bool = True, kind: str = "laptop", code: int = 0, **kw) -> SignIn:
    n = next(SEQ)
    cc = kw.pop("country", "CA")
    city, lat, lon = PLACES[cc]
    d = dict(id=f"{n:08x}-0000-4000-9000-{n:012x}", created=when, user_id=uid(a), upn=upn(a), user_name=f"User {a}",
             interactive=hand, error_code=code, app="Office 365", app_id="00000002-0000-0ff1-ce00-000000000000",
             ip=f"198.51.100.{a + 1}", asn=64500 + a % 3, country=cc, city=city, lat=lat, lon=lon,
             session_id=f"{a:08x}-5e55-4000-8000-{(NOW - when).days:012x}",
             client_app="Browser" if hand else "Mobile Apps and Desktop clients")
    if kind == "laptop":
        d.update(device_id=f"{a:08x}-d100-4000-8000-{a:012x}", device_name=f"LT-{a}", os="Windows10", browser="Edge 131.0",
                 trust_type="Azure AD joined", compliant=True, managed=True)
    elif kind == "phone":
        d.update(device_id=f"{a:08x}-d200-4000-8000-{a:012x}", device_name=f"PH-{a}", os="Ios 18.1",
                 browser="Rich Client 4.6", ip=f"10.{100 + a}.{when.day}.{when.hour + 1}", asn=64510)
    else:
        d.update(os="Windows10", browser="Chrome 131.0")
    if hand and code == 0:
        d.update(auth_methods=["Password", "Mobile app notification"], password_ok=True,
                 auth_requirement="multiFactorAuthentication")
    if a % 4 == 0 and hand and kind == "laptop" and when.weekday() < 5 and 8 <= when.hour < 17:   # at the office
        d.update(ip="192.0.2.10", asn=64496, trusted_network=True, network_names=["Office"])
    d.update(kw)
    return SignIn(**d)


def tenant() -> tuple[list[SignIn], list[SignIn]]:
    """(what is stored before, what is new): 30 days by hand, the background sign-ins of the last hours, two days of
    sign-ins by hand and three hours of background ones new - with travel, wrong passwords and the like among them."""
    rng = random.Random(11)
    old, new = [], []
    for a in range(ACCOUNTS):
        for d in range(30, 0, -1):
            for h in (9, 11, 14, 16):
                when = NOW - d * DAY + h * HOUR + rng.randrange(50) * MINUTE
                kind = rng.choice(("laptop", "laptop", "phone", "none"))
                trip = a % 10 == 3 and 6 <= d <= 8
                row = sig(a, when, True, kind, **({"country": "DE", "ip": f"203.0.113.{a}", "asn": 64600} if trip else {}))
                (new if d <= 2 else old).append(row)
        for m in range(0, 180, 6):  # the background of the last three hours: laptop and phone
            new.append(sig(a, NOW - m * MINUTE, False, "laptop" if m % 12 else "phone"))
        if a % 10 == 5:  # background activity in a country new to the account
            new += [sig(a, NOW - m * MINUTE, False, "phone", country="BR", ip="203.0.113.200", asn=64700) for m in (5, 9, 13)]
        if a % 10 == 6:  # a sign-in by hand from a new country
            new.append(sig(a, NOW - 50 * MINUTE, True, "none", country="JP", ip="203.0.113.201", asn=64701))
    for a in range(5, 15):  # wrong passwords from rotating addresses, on ten accounts
        new += [sig(a, NOW - (k * 37 + a) * MINUTE, True, "none", 50126, ip=f"203.0.113.{10 + k * 7 + a % 7}",
                    asn=64800 + k, country=("US", "BR", "JP")[k % 3]) for k in range(9)]
    for a in (20, 21):  # MFA prompts denied
        new += [sig(a, NOW - (30 + k) * MINUTE, True, "none", 500121, ip="203.0.113.150", asn=64900) for k in range(4)]
    new += [sig(30, NOW - k * 9 * MINUTE, False, "phone", 50057) for k in range(15)]   # a disabled account still tried
    return old, new


@pytest.fixture(scope="module")
def tenant_history():
    history = SignInHistory(":memory:")
    old, new = tenant()
    history.add(old)
    history.add(new)
    accounts = AccountDirectory({uid(a): AccountInfo(user_id=uid(a), upn=upn(a), display_name=f"User {a}",
                                                     enabled=a != 30, roles=["Global Administrator"] if a == 9 else [])
                                 for a in range(ACCOUNTS)})
    yield history, new, accounts
    history.close()


def statements(history: SignInHistory, rule: rules.RuleDef, new: list[SignIn], accounts) -> int:
    rc = RuleContext.build(new, history, SignInThreatsPlugin.default_settings, NOW, accounts=accounts)
    asked: list[str] = []
    history.conn.set_trace_callback(asked.append)
    try:
        rule.evaluate(rc)
    finally:
        history.conn.set_trace_callback(None)
    return len(asked)


@pytest.mark.parametrize("rule", [r for r in rules.RULES if r.meta.id != "hostile_reuse"], ids=lambda r: r.meta.id)
def test_a_check_asks_the_history_per_account_not_per_sign_in(tenant_history, rule):
    history, new, accounts = tenant_history
    asked = statements(history, rule, new, accounts)
    budget = PER_ACCOUNT * len({s.user_id for s in new}) + FIXED
    if rule.meta.id in PER_SIGNIN:
        budget += len([s for s in new if s.interactive])
    assert asked <= budget, f"{rule.meta.id} ran {asked} statements for {len(new)} new sign-ins of " \
                            f"{len({s.user_id for s in new})} accounts (at most {budget})"


def test_the_tenant_is_big_enough_to_tell(tenant_history):
    """An account has far more new sign-ins than a check may ask per account: one that asks per sign-in is caught."""
    _history, new, _accounts = tenant_history
    per_account = Counter(s.user_id for s in new)
    assert min(per_account.values()) > 4 * PER_ACCOUNT and len(per_account) == ACCOUNTS
