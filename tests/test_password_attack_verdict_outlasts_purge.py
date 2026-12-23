"""A password attack from rotating addresses is judged alike on time and when a scan judges its week again hours later.

The background sign-ins that succeeded are kept 3 hours, the wrong passwords and the runs of activity (background
sign-ins included) as long as the sign-ins by hand. What distributed_attack weighs of the account's successful sign-ins
during the attack - the sign-in the person completed after an MFA prompt (that prompt is theirs, not the attacker's
"got past the password"), a successful sign-in from a network the account never used without a device id (a possible
break-in) - it reads by hand and by the account's runs of activity: a new wrong password hours later judges the week
again to the same verdict, and a break-in is never merged into the campaign of the accounts that were only tried.
Example data only: contoso.com, documentation and benchmark addresses, private AS numbers."""
from datetime import timedelta

from conftest import T0, make_signin
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from test_distributed_attack import HOME, campaign as rotating
from test_failed_background_kept import purge

U1 = dict(user_id="u1", upn="paula@contoso.com")
U2 = dict(user_id="u2", upn="omar@contoso.com")
BACKGROUND = dict(interactive=False, client_app="Mobile Apps and Desktop clients")


def home(history, who):
    history.add([make_signin(-60 * 24 * 5 - i, **who, **dict(HOME, device_id=f"mac-{who['user_id']}"))
                 for i in range(5)])


def guess(minutes, who, n):
    """One more wrong password of the attack, from an address and network of its own."""
    return make_signin(minutes, **who, ip=f"198.19.40.{n}", asn=20400 + n, country="FR", city="X", error_code=50053,
                       failure_reason="The account is locked", app="Azure Active Directory PowerShell")


def verdict(findings, key_part):
    """What is said of the account but how many wrong passwords there were (the first reason: a new one adds one)."""
    return sorted((f.key, f.title, f.score, tuple(t for _p, t in f.factors[1:]), f.fields.get("Not counted", ""))
                  for f in findings if key_part in f.key)


def test_a_prompt_completed_in_the_background_stays_the_persons_when_the_week_is_judged_again(history):
    """The person's MFA prompt from a hotel (Entra lists it first without a network) and the sign-in their mail app
    completed from there five minutes later in the background, during an attack on the account: the prompt is theirs.
    On time, after the purge when a new wrong password judges the week again, and read late at once: the same."""
    home(history, U1)
    hotel = dict(**U1, ip="198.18.15.4", city="X")
    prompt = make_signin(-30, error_code=50074, asn=None, country="", failure_reason="Strong Authentication is required.",
                         **hotel)
    done = make_signin(-25, asn=12345, country="AU", **BACKGROUND, **hotel)
    rows = rotating() + [prompt, done]
    history.add(rows)
    now = T0 + timedelta(minutes=5)
    on_time = rules.distributed_attack(RuleContext.build(rows, history, {}, now))
    assert on_time and all("got past the password" not in f.title for f in on_time)
    purge(history, T0 + timedelta(hours=4))
    assert history.get(done.id) is None                                  # (the background sign-in is gone)
    more = guess(60 * 4 + 5, U1, 1)
    history.add([more])
    again = rules.distributed_attack(RuleContext.build([more], history, {}, more.created + timedelta(minutes=1)))
    assert verdict(again, "|u1|") == verdict(on_time, "|u1|")
    other = SignInHistory(":memory:")
    try:
        home(other, U1)
        other.add(rows + [more])
        late = rules.distributed_attack(RuleContext.build(rows + [more], other, {}, more.created + timedelta(minutes=1)))
        assert verdict(late, "|u1|") == verdict(on_time, "|u1|")
    finally:
        other.close()


def test_a_break_in_in_the_background_is_never_merged_into_the_campaign_when_the_week_is_judged_again(history):
    """Two accounts guessed at from rotating addresses; the first one's token is used from a network it never used,
    without a device id, in the background, during the attack: a possible break-in - its own alert; the second one was
    only tried. Hours later (the background sign-in is gone) a new wrong password of the second account judges the week
    again: the first account is still the break-in - nothing merges its alert into a campaign of accounts only tried."""
    home(history, U1)
    home(history, U2)
    token = make_signin(-60 * 13, **U1, ip="198.18.16.98", asn=29998, country="US", city="X", **BACKGROUND)
    rows = rotating() + rotating(user="u2", upn=U2["upn"], start_minutes=-60 * 59) + [token]
    history.add(rows)
    now = T0 + timedelta(minutes=5)
    on_time = rules.distributed_attack(RuleContext.build(rows, history, {}, now))
    [u1] = [f for f in on_time if "|u1|" in f.key]
    assert "possible break-in" in u1.title
    purge(history, T0 + timedelta(hours=4))
    more = guess(60 * 4 + 5, U2, 2)
    history.add([more])
    again = rules.distributed_attack(RuleContext.build([more], history, {}, more.created + timedelta(minutes=1)))
    assert again and not any(u1.key in f.supersedes for f in again), [(f.key, f.supersedes) for f in again]
    assert not any(f.key.startswith("dpa-campaign|") for f in again)
