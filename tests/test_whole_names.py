"""A list of names that is too long is shortened at a whole name, and says how many it left out. Cut at a fixed
number of characters it ended in the middle of a name - "user12@contoso.c" - which is another name, and a link to
nobody (or to somebody else). What is parsed back (the accounts to secure) is never shortened at all."""
import re

import pytest

from conftest import make_signin
from radar import correlation, linkify
from test_signin_review import guess, staff
from test_slow_spray_got_in import PASSWORD_ONLY
from test_slow_spray_responses import spray

NAMES = [f"person{n:02d}@contoso.com" for n in range(1, 31)]               # 21 characters each
_ADDRESS = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]*")


def items_of(text, sep=", "):
    """The whole items a shortened list shows, and how many it says it left out."""
    shown, _, rest = text.partition(f"{sep}... (+")
    return shown.split(sep), int(rest.removesuffix(" more)")) if rest else 0


def test_a_list_that_fits_is_left_as_it_is():
    assert linkify.cut_list(NAMES[:3], 100) == ", ".join(NAMES[:3])
    assert linkify.cut_list(NAMES[:3], len(", ".join(NAMES[:3]))) == ", ".join(NAMES[:3])
    assert linkify.cut_list([], 10) == ""


@pytest.mark.parametrize("limit", [60, 61, 100, 200, 300, 400])
def test_a_list_too_long_ends_at_a_whole_name_and_counts_the_rest(limit):
    text = linkify.cut_list(NAMES, limit)
    shown, rest = items_of(text)
    assert len(text) <= limit
    assert shown == NAMES[:len(shown)] and rest == len(NAMES) - len(shown)  # whole names, every one accounted for
    assert len(", ".join(NAMES[:len(shown) + 1]) + f", ... (+{rest - 1} more)") > limit   # as many as fit


def test_the_first_name_is_shown_whole_even_when_it_alone_is_longer():
    assert linkify.cut_list(NAMES, 10) == f"{NAMES[0]}, ... (+29 more)"
    assert linkify.cut_list(NAMES[:1], 10) == NAMES[0]


def test_lines_are_cut_at_a_whole_line():
    lines = [f"{name}: 3 attempts from 3 IPs" for name in NAMES]
    text = linkify.cut_list(lines, 200, "\n")
    shown, rest = items_of(text, "\n")
    assert shown == lines[:len(shown)] and rest == len(lines) - len(shown) and len(text) <= 200


def test_the_rest_of_a_shortened_list_of_names_is_no_name_to_link():
    devices = [f"DESKTOP-{n:04d}" for n in range(20)]
    text = linkify.cut_list(devices, 60)
    found = [e.value for e in linkify.find_entities(text, "Device")]
    assert text.endswith(" more)") and found == devices[:len(found)] and found


def sprayed(history, n=40):
    """``n`` accounts guessed at once each within a day (192.0.2.i on network 64600+i), and one more account."""
    people = staff(history, n + 1)
    return people, [guess(25 * i, who, i) for i, who in enumerate(people[:n])]


def whole_addresses_only(text, names):
    return all(m.rstrip(".") in names for m in _ADDRESS.findall(text))


def test_a_spray_on_many_accounts_names_whole_accounts(history):
    people, attempts = sprayed(history)
    f = spray(history, attempts)[0]
    names = sorted(p["upn"] for p in people[:40])
    shown, rest = items_of(f.fields["Accounts"])
    assert len(f.fields["Accounts"]) <= 400 and rest > 0
    assert shown == names[:len(shown)] and rest == len(names) - len(shown)


def test_a_spray_many_got_into_names_whole_accounts_and_secures_all_of_them(history):
    people, attempts = sprayed(history)
    got_in = [make_signin(1000 + n, **people[n], ip=f"192.0.2.{n + 1}", asn=64601 + n, country="US", city="Ashburn",
                          **PASSWORD_ONLY) for n in range(30)]          # each from another account's address
    f = spray(history, attempts + got_in)[0]
    winners = sorted(p["upn"] for p in people[:30])
    # (parsed back to tell which accounts a response must cover: never shortened)
    assert correlation.accounts_to_secure(f.fields) == set(winners)
    shown, rest = items_of(f.fields["Got in"])
    assert shown == winners[:len(shown)] and rest == len(winners) - len(shown) and rest > 0
    everyone = {p["upn"] for p in people}
    for text in [r for _p, r in f.factors] + [f.title, f.summary, f.recommendation, *f.fields.values()]:
        assert whole_addresses_only(text, everyone), text                 # never "user12@contoso.co"
