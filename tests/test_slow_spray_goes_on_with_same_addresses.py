"""A slow spray's alert keeps up with a campaign that goes on: the attacker who uses his addresses again after a first
round of one attempt each does not make it worth less - an alert whose rule rates it lower keeps the older, higher
verdict (radar.alerts) with its accounts and "Got in", and the account broken into later would be named nowhere."""
from datetime import datetime, timedelta
from conftest import T0, make_signin
from radar.alerts import AlertCenter
from radar.store import Store
from radar.correlation import SECURE_FIELD
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from test_failed_background_kept import purge
from test_signin_review import guess, staff

DAY = datetime(2026, 11, 10, 8, 0).astimezone()


def m(t):
    return (t - T0).total_seconds() / 60


def show(center):
    [a] = [a for a in center.recent(50) if a.rule_id == "slow_spray"]
    return dict(title=a.title, tried=a.fields["Failed attempts"], got=a.fields.get("Got in"),
                secure=a.fields.get(SECURE_FIELD), score=a.score, late_in_accounts="user36@" in a.fields["Accounts"],
                subjects=len(a.subjects), new_in_evidence="user28@contoso.com" in str(a.evidence))


def scans(signins, times):
    h = SignInHistory(":memory:"); staff(h, 40)
    center, read, pops = AlertCenter(Store(":memory:")), 0, []
    for now in times:
        new = [s for s in signins[read:] if s.created <= now]; read += len(new)
        h.add(new)
        found = rules.slow_spray(RuleContext.build(new, h, {}, now))
        pops += [(now.strftime("%H:%M"), a.score, a.fields.get("Got in")) for a in center.ingest("signin_threats", found, now=now)]
        h.set_spray_settled(now - rules.TYPO_PUT_RIGHT[1]); purge(h, now)
    out = show(center); h.close()
    return out, pops


def worlds(second_break_in=True, first_break_in=True):
    h = SignInHistory(":memory:"); people = staff(h, 40); h.close()
    # 26 accounts, one attempt per address, 08:00-10:05; user1 got in from the address user2 was tried from
    out = [guess(m(DAY + timedelta(minutes=5 * n)), people[n], n + 1) for n in range(26)]
    net = lambda i: dict(ip=f"192.0.2.{i}", asn=64600 + i, country="US", city="Ashburn")
    if first_break_in:
        out.append(make_signin(m(DAY + timedelta(minutes=130)), **people[0], **net(2)))
    # a second round from 12:00: the proxies are used again, 10 more accounts among them
    out += [guess(m(DAY + timedelta(hours=4, minutes=5 * n)), people[n + 16], n + 1) for n in range(20)]
    if second_break_in:
        out.append(make_signin(m(DAY + timedelta(hours=6)), **people[27], **net(5)))
    return sorted(out, key=lambda s: s.created)


def test_a_second_account_that_got_in_is_named_when_the_addresses_are_used_again():
    signins = worlds()
    end = DAY + timedelta(hours=8)
    timely, _pops = scans(signins, [DAY + timedelta(minutes=10 * n) for n in range(1, 49)])
    late, _ = scans(signins, [end])
    assert "user28@contoso.com" in timely["got"] and "user1@contoso.com" in timely["got"]
    assert timely == late


def test_the_figures_go_on_where_nobody_got_in():
    signins = worlds(False, False)
    timely, _pops = scans(signins, [DAY + timedelta(minutes=10 * n) for n in range(1, 49)])
    late, _ = scans(signins, [DAY + timedelta(hours=8)])
    assert timely == late


def test_the_reason_says_that_it_was_so_at_first():
    h = SignInHistory(":memory:"); staff(h, 40)
    signins = worlds()
    h.add(signins)
    reasons = {}
    for now in (DAY + timedelta(hours=3), DAY + timedelta(hours=8)):
        [f] = rules.slow_spray(RuleContext.build([s for s in signins if s.created <= now], h, {}, now))
        reasons[now] = [(p, text) for p, text in f.factors if "attempt per address" in text]
    h.close()
    assert list(reasons.values()) == [[(5, "About one attempt per address: rotating proxies")],
                                      [(5, "About one attempt per address at first: rotating proxies")]]
