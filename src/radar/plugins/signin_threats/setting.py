"""The settings of the sign-in check, read so that none of them ends a scan or a check - whatever its type or shape.

What a value meant in the release before this one, it still means (``was``: how that release read a number; a list
written as {entry: note} is gone through by its keys, as that release went through it; true counts as 1 and false as
0 wherever a number is read). Only what made it fail - and a single text where a list belongs - is read otherwise:

- A number that is no usable number counts as its default - the one the settings declare
  (SignInThreatsPlugin.default_settings). A whole number too large for the sign-in history counts as the largest it
  holds (number, duration).
- A section that is no section counts as one with nothing in it - its settings count as their defaults (section); a
  list, a text, a list of AS numbers or of patterns that is none counts as its default (texts, text, listing,
  as_numbers, networks, pattern). An entry of a list that is of no use is left out.

Either is said in the log once for each value it has, not at every scan."""
from __future__ import annotations

import decimal
import logging
import math
import re
import threading
from datetime import timedelta
from typing import Any

from ...config import shown

log = logging.getLogger("radar.plugin.signin_threats")

# the longest time a setting can say: what is longer counts as this long - 50 years, which back from now is still after
# 1970: Windows shows no earlier time in local time (an error that would end the scan that says "since ..."), ten
# thousand years back is no date at all, and timedelta(days=10 ** 10) is an error
LONGEST = timedelta(days=50 * 365)
UNITS = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400}

# the largest whole number the sign-in history (SQLite) holds: a whole number setting larger than that counts as this
# one - a threshold that large is never reached, a limit that large is no limit (2 ** 63 and more, in a LIMIT or
# compared with a count in SQL, would end the check or the scan that asks)
MOST = 2 ** 63 - 1

_said: set[tuple[str, str]] = set()   # (the setting, its value as shown) said in the log already
_last: dict[str, tuple[Any, str]] = {}   # the setting -> (the value looked at last, as shown): see _unsaid
_lock = threading.Lock()

# How the release before this one read a number setting (``was`` of number and duration) - what it made of a value
# it could read, this version makes of it too:
# int: int(value) - true 1, false 0, a fraction cut to its whole part (2.5: 2, 0.5: 0), a number below 0 as it is, text
#      of a whole number ("-1"); text of a fraction ("2.5") it could not read.
# float: float(value) - true 1, false 0, any number as it is, below 0 too, text of a number ("2.5"); with ``whole``,
#      int(float(value)) - "2.5" is 2 then.
# AT_LEAST_0: max(0, float(value)) - as float, but a number below 0 is 0, and so is nan (where 0 means "off" or "no
#      limit", what is below 0 is that too); with ``whole``, its whole part. What float() cannot read is the default.
AT_LEAST_0 = "at least 0"


def number(settings: Any, key: str, default: Any, *, whole: bool = False, within: str = "", absent: Any = None,
           was: Any = None) -> Any:
    """The number the setting ``key`` of ``settings`` says - ``default`` when it is missing. ``default`` is the one the
    settings declare for it (default_settings; a test holds every call to that); ``absent``, when given, is what a
    missing key counts as instead, where that has always been another number.

    ``was``: how the release before this one read the setting (int, float or AT_LEAST_0, see there) - a value it could
    read means what it meant then: true is 1, false 0, a number below 0 is what it was (or 0, with AT_LEAST_0), 2.5 of
    a whole number is 2. Nan or infinity, where that release took them for numbers (float, AT_LEAST_0 - not whole), are
    returned as they are: the caller uses them as it always did.

    What it could not read - and without ``was``, any value that is no usable number - counts as ``default``, said in
    the log once by its name (``within``: the section it is in): text that is no number ("abc"), null, a list, nan or
    infinity, a number too large for a float (json reads 1e400 as infinity, a whole number of 309 digits or more as one
    no float holds); without ``was`` also true or false, one below 0 and, with ``whole``, a fraction (2.5:
    neither 2 nor 3 was written; int(0.5) would be 0, which often switches something off). Text that is a number ("6")
    is that number. Returns an int with ``whole`` (MOST at most, -MOST at least), else a float."""
    return _number(settings, key, default, whole, within, absent, was, finite=False)


def _number(settings: Any, key: str, default: Any, whole: bool, within: str, absent: Any, was: Any,
            finite: bool) -> Any:
    if absent is None:
        absent = default
    whole = whole or was is int
    value = settings.get(key, absent) if isinstance(settings, dict) else absent
    if was is not None:
        fit = as_before(value, was, whole)
        if fit is not None and (not finite or math.isfinite(fit)):
            return fit
    fit = usable(value, whole)
    if fit is not None:
        return fit
    name = f"{within}.{key}" if within else key
    said = _unsaid(name, value)   # (shown: never an error - a whole number of 5000 digits has no repr)
    if said is not None:
        kind = ("a whole number" if whole else "a number") + (" of 0 or more" if was is None else "")
        log.warning("Sign-in threat detection: the setting %s is %s, not %s - the default, %s, is used",
                    name, said, kind, shown(default))
    if was is not None and not whole and isinstance(default, int) and not isinstance(default, bool):
        return float(default)   # (a number of the kind the value is read as: 60.0)
    return default


def as_before(value: Any, was: Any, whole: bool = False) -> int | float | None:
    """What the release before this one made of ``value``, read as ``was`` says (int, float or AT_LEAST_0) - None
    where it could not read it (it failed then; with AT_LEAST_0 it took the default). With ``whole`` or ``was`` int, a
    whole number from -MOST to MOST (what is larger was never reached, or no limit)."""
    try:
        if was is int:
            figure: int | float = int(value)
            whole = True
        else:
            figure = float(value)
            if was == AT_LEAST_0:
                figure = max(0.0, figure)   # (nan as well: max(0.0, nan) is 0.0)
            if whole:
                figure = int(figure)
    except (TypeError, ValueError, OverflowError):
        return None
    return max(-MOST, min(MOST, figure)) if whole else figure


def duration(settings: Any, key: str, default: float, unit: str, *, within: str = "", absent: float | None = None,
             was: Any = None) -> timedelta:
    """A setting that says a time in ``unit`` (seconds, minutes, hours or days), as number reads it (``was``: how the
    release before this one read it - a time below 0 is one, then) - LONGEST at most, and as far below 0. Nan or
    infinity is no time: the default (the release before this one failed with it)."""
    amount = _number(settings, key, default, False, within, absent, was, finite=True)
    seconds = max(-LONGEST.total_seconds(), min(float(amount) * UNITS[unit], LONGEST.total_seconds()))
    return timedelta(seconds=seconds)


def usable(value: Any, whole: bool = False) -> int | float | None:
    """``value`` as number returns it - None when it is no usable number (see number). A whole number is MOST at
    most - also one too large for a float (json reads one of 309 digits or more so; text of as many digits is one
    too): it is a whole number all the same."""
    if isinstance(value, bool):
        return None
    try:
        figure = float(value)
    except OverflowError:   # (an int too large for a float)
        return _beyond(value > 0, whole)
    except (TypeError, ValueError):
        return None
    if math.isinf(figure) and isinstance(value, str) and _finite_text(value):
        return _beyond(figure > 0, whole)
    if not math.isfinite(figure) or figure < 0 or (whole and not figure.is_integer()):
        return None
    if whole:
        count = value if isinstance(value, int) else int(figure)
        return count if count <= MOST else MOST
    return figure


def _finite_text(text: str) -> bool:
    """Is ``text`` a number of digits a float cannot hold ("1" and 400 zeros) - not "inf"?"""
    try:
        return decimal.Decimal(text).is_finite()
    except (decimal.InvalidOperation, ValueError):
        return False


def _beyond(positive: bool, whole: bool) -> int | float | None:
    """A number too large for a float: as large as MOST says (a whole number, and in a time or a distance more than
    anything that happens) - None when it is below 0."""
    if not positive:
        return None
    return MOST if whole else float(MOST)


# ------------------------------------------------------------------ what is not a number
_ABSENT = object()


def _value(settings: Any, key: str) -> Any:
    return settings.get(key, _ABSENT) if isinstance(settings, dict) else _ABSENT


def _unsaid(name: str, value: Any) -> str | None:
    """``value`` as shown, when it is not said yet for the setting ``name`` (noted as said now) - None when it is. The
    very value said last for a setting is known again without being shown: a reader asked for every sign-in a check
    judges (a section of the wrong shape, a number that is none) shows a long value once, not for each sign-in."""
    with _lock:
        last = _last.get(name)
        if last is not None and last[0] is value and (name, last[1]) in _said:
            return None
    said = shown(value)
    with _lock:
        _last[name] = (value, said)
        if (name, said) in _said:
            return None
        _said.add((name, said))
    return said


def _say(name: str, value: Any, message: str, *args: Any) -> None:
    """``message`` in the log - once for each setting and value (``value`` as shown). Its first two arguments are the
    setting's name and the value as shown."""
    said = _unsaid(name, value)
    if said is not None:
        log.warning("Sign-in threat detection: " + message, name, said, *args)


def _named(key: str, within: str) -> str:
    return f"{within}.{key}" if within else key


def unfit(name: str, value: Any, what: str, instead: str) -> None:
    _say(name, value, "the setting %s is %s, not %s - %s", what, instead)


def left_out(name: str, entry: Any, what: str) -> None:
    _say(name, entry, "the setting %s has %s in it, which is %s - it is left out", what)


def text_of(value: Any) -> str:
    """str(value) - never an error (Python refuses the text of a whole number of more than 4300 digits)."""
    try:
        return str(value)
    except ValueError:
        return shown(value)


def section(settings: Any, key: str, within: str = "") -> dict:
    """The section ``key`` of ``settings`` - a dict of settings of its own (brute_force, scoring ...). One that is
    missing has nothing in it; one that is no dict (a list, a number, text, null) counts as one with nothing in it -
    each of its settings counts as its default -, said once."""
    value = _value(settings, key)
    if isinstance(value, dict):
        return value
    if value is not _ABSENT:
        unfit(_named(key, within), value, "a section of settings ({...})", "each of its settings counts as its default")
    return {}


def text(settings: Any, key: str, default: str, within: str = "", was: Any = None) -> str:
    """A setting that is a text (api_version, min_risk_level): ``default`` when it is missing - or no text, said
    once. With ``was`` str, a value that is no text is read as its text (str: 1 is "1", null "None"), as the release
    before this one read it."""
    value = _value(settings, key)
    if isinstance(value, str):
        return value
    if value is _ABSENT:
        return default
    if was is str:
        return text_of(value)
    unfit(_named(key, within), value, "a text", f"the default, {default!r}, is used")
    return default


def listing(settings: Any, key: str, default: Any, within: str = "", mapping: bool = False,
            absent: Any = _ABSENT) -> Any:
    """A setting that is a list (a list of entries the caller checks itself) - with ``mapping``, a dict is one too
    (trusted_ips: {address: label}). Without ``mapping`` a dict is gone through by its keys ({entry: note, ...} lists
    its entries with a note each), and an empty text is a list with nothing in it - as they always were. ``default``
    when it is null; one of another shape (a number, true or false, a text - its letters are no entries) counts as
    ``default``, said once. Missing: ``absent``, when given (what a missing one has always counted as), else
    ``default``."""
    value = _value(settings, key)
    if isinstance(value, (list, tuple)):
        return value
    if isinstance(value, dict):
        return value if mapping else list(value)
    if value is _ABSENT:
        return default if absent is _ABSENT else absent
    if isinstance(value, str) and not value:
        return []
    if value is not None:
        unfit(_named(key, within), value, "a list" + (" or {...}" if mapping else ""),
              f"the default, {shown(default)}, is used")
    return default


def texts(settings: Any, key: str, default: list[str], within: str = "", absent: Any = _ABSENT,
          empty: bool = True) -> list[str]:
    """A setting that is a list of texts (UPN patterns, country codes, group ids ...): ``default`` when it is null or
    no list, ``absent`` when it is missing (see listing). Each entry is read as its text, as it always was: a number
    is its digits, and an entry that is no text (null, true, a list ...) is its text as well ("None", "True" - which
    names nothing; that one is said once). With ``empty`` False, an entry that is empty (null, 0, false, "", [], {})
    is passed over, as where it always was."""
    out: list[str] = []
    name = ""
    for entry in listing(settings, key, default, within, absent=absent):
        if not empty and not entry:
            continue
        read = entry if isinstance(entry, str) else text_of(entry)
        if not isinstance(entry, str) and (isinstance(entry, bool) or not isinstance(entry, (int, float))):
            name = name or _named(key, within)
            # (what it is read as is cut short as the value is: a list inside the list is the whole list's text)
            _say(name, entry, "the setting %s has %s in it, which is no text - it is read as %s, as it always was",
                 shown(read))
        out.append(read)
    return out


def as_numbers(settings: Any, key: str, within: str = "") -> set[int]:
    """A setting that is a list of AS numbers (trusted_asns): each one written in digits, as a number or as text
    ("64500"); an entry that is no AS number ("AS64500", 64500.5, "²" - a digit no number is written with, a text of
    more digits than Python turns into a number) is left out, said once. Missing or no list: none."""
    out: set[int] = set()
    for entry in listing(settings, key, [], within):
        digits = text_of(entry) if not isinstance(entry, bool) else ""
        asn = None
        if digits.isdecimal():   # (int() reads every decimal digit - and only those)
            try:
                asn = int(digits)
            except ValueError:   # (more than 4300 of them: Python refuses to read so many)
                pass
        if asn is None:
            left_out(_named(key, within), entry, "no AS number")
        else:
            out.add(asn)
    return out


def networks(settings: Any, key: str, within: str = "") -> dict[str, tuple[str, str]]:
    """A setting that names networks by their AS number (extra_asns): {"64500": ["name", "category"]} - or
    {"64500": "name"} (a hosting network), as netintel.asn_info reads it. Returned as {"64500": (name, category)}:
    a name without a category (["name"]) is a hosting network, as a name alone is; an entry whose key is no AS number
    is left out, said once, and so is one that names nothing (empty, null: the network is not named here). Missing,
    or not {...}: none, said once."""
    value = _value(settings, key)
    if value is _ABSENT or value is None:
        return {}
    name = _named(key, within)
    if not isinstance(value, dict):
        unfit(name, value, "{AS number: [name, category]}", "no network is named by it")
        return {}
    out: dict[str, tuple[str, str]] = {}
    for asn, hit in value.items():
        if not (isinstance(asn, str) and asn.isascii() and asn.isdecimal()) and not (
                isinstance(asn, int) and not isinstance(asn, bool)):
            left_out(name, asn, "no AS number")
            continue
        if not hit:
            continue   # (it names nothing: the network is what it is known as)
        parts = list(hit[:2]) if isinstance(hit, (list, tuple)) else [hit]
        out[str(asn)] = (text_of(parts[0]), text_of(parts[1]) if len(parts) > 1 else "hosting")
    return out


def pattern(settings: Any, key: str, default: list[str], within: str = "") -> re.Pattern | None:
    """A setting that is a list of regular expressions (suspicious_user_agents), as one that finds any of them, any
    case: ``default`` when it is missing, null or no list (said once). An entry that is no regular expression Python
    can read is left out, said once - so is one that cannot stand beside the others (a flag such as (?i) inside it).
    None: nothing to look for (an empty list)."""
    name = _named(key, within)
    items = [p for p in listing(settings, key, default, within) if p]
    found, dropped = _compiled(tuple(text_of(p) for p in items))
    for n, why in dropped:
        left_out(name, items[n], why)
    return found


# the patterns worked out for each list of them (every RuleContext asks - each scan, the overview, the map, every
# search page): (the expression, which entries were left out and why). A few lists at most are ever in use.
_patterns: dict[tuple[str, ...], tuple[re.Pattern | None, list[tuple[int, str]]]] = {}
PATTERNS_KEPT = 32


def _compiled(parts: tuple[str, ...]) -> tuple[re.Pattern | None, list[tuple[int, str]]]:
    """``parts`` as one expression, once for each list: all of them together, as they always were. When they do not go
    together, each is read by itself once - one that cannot be is left out - and those that are left are put together
    once; of two that name a group alike, the later one is left out. (Never one entry together with all the ones
    before it, for each entry: a thousand entries took seconds so.)"""
    with _lock:
        hit = _patterns.get(parts)
    if hit is not None:
        return hit
    joined, dropped = _joined(parts), []
    if joined is None and parts:
        kept: list[tuple[int, str, re.Pattern]] = []
        names: set[str] = set()
        for n, part in enumerate(parts):
            try:
                alone = re.compile(f"(?:{part})", re.IGNORECASE)
            except (re.error, ValueError, RecursionError, OverflowError) as exc:
                dropped.append((n, f"no regular expression that can be read ({exc})"))
                continue
            if names & set(alone.groupindex):
                dropped.append((n, "a regular expression that cannot stand beside the ones before it (a group of the "
                                   "same name)"))
                continue
            names |= set(alone.groupindex)
            kept.append((n, part, alone))
        joined = _joined([part for _n, part, _alone in kept])
        if joined is None and kept:   # (what else keeps them apart: those without a group always go together)
            dropped += [(n, "a regular expression that cannot stand beside the others")
                        for n, _part, alone in kept if alone.groups]
            joined = _joined([part for _n, part, alone in kept if not alone.groups])
    with _lock:
        if len(_patterns) >= PATTERNS_KEPT:
            _patterns.clear()
        _patterns[parts] = (joined, dropped)
    return joined, dropped


def _joined(items: Any) -> re.Pattern | None:
    """``items`` (texts) as one regular expression that finds any of them (None: there are none - or they do not go
    together)."""
    if not items:
        return None
    try:
        return re.compile("|".join(f"(?:{p})" for p in items), re.IGNORECASE)
    except (re.error, ValueError, RecursionError, OverflowError):
        return None
