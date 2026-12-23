"""Small Microsoft Graph client: paging, throttling/retry handling and readable errors - and a download that pages
several chains of one listing at once (Downloader)."""
from __future__ import annotations

import contextlib
import dataclasses
import email.utils
import logging
import math
import queue
import threading
from collections import Counter, deque
import time
from datetime import timezone
from typing import Any, Callable, Iterator

from urllib.parse import urlsplit

import requests

from . import __version__
from .auth import AuthManager
from .config import count_or_off, shown
from .plugin_api import OperationCancelled

log = logging.getLogger(__name__)

GRAPH = "https://graph.microsoft.com"
GRAPH_HOST = "graph.microsoft.com"
RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRIES = 5
BURST_SECONDS = 10   # the span Graph's limits for its log endpoints are counted in
# chains of requests a download reads at once at most: measured, 4 at once were the fastest
# (470 sign-ins a second, one alone 120-180); 6 were answered "too many requests" and ended slower than 2. (Measured
# before RADAR kept to a pace: the pace now limits all streams together.)
MAX_STREAMS = 4
PACE = 4             # requests to the paced logs within BURST_SECONDS at most, by default (Microsoft allows 5)
# a pause for the pace - and, in a download, one before a request is asked again - is waited in slices of this many
# seconds at most: in between, it may be given up (Pace.take, GraphClient._wait_to_ask_again)
PACE_STEP = 0.25


class GraphError(Exception):
    def __init__(self, status: int, code: str, message: str, url: str = ""):
        super().__init__(f"Graph {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.url = url

    @classmethod
    def from_response(cls, resp: requests.Response) -> "GraphError":
        code, message = "", resp.text[:300]
        try:
            err = resp.json().get("error", {})
            code, message = err.get("code", ""), err.get("message", message)
        except ValueError:
            pass
        return cls(resp.status_code, code, message, resp.url)


class Page(list):
    """One page of a listing (its ``value`` array). ``cut``: the paging stopped after it at ``max_pages`` while Graph
    had more - what came after it was not read. ``more``: Graph links to a next page (None: not known). (A plain list -
    what a test stands in with - never says either.)"""

    cut = False
    more: bool | None = None


def page_cut(page: Any) -> bool:
    """Did the paging stop after this page with more to come (see Page)?"""
    return bool(getattr(page, "cut", False))


def page_more(page: Any) -> bool | None:
    """Does Graph have a page after this one? (None: not known - a plain list does not say.)"""
    return getattr(page, "more", None)


def _named_wait(resp: requests.Response) -> float | None:
    """The wait Graph names in an answer (Retry-After: seconds, or an HTTP date), 1 to 120 seconds - as it always was,
    a wait too long to be a number ("inf", 1e400, 400 digits) is the longest, 120 s, and "nan" the shortest, 1 s. None
    when it names none: no such header, a value that is neither (a word, a date no datetime can hold ...), or no time
    to wait at all (0 or less, a date that has passed) - the request answered then waits its own growing pause, and
    no other is held back for it. Whatever it says, it never ends the request."""
    value = resp.headers.get("Retry-After")
    if not value:
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        try:
            parsed = email.utils.parsedate_to_datetime(value)
            if parsed.tzinfo is None:  # "-0000": UTC, said without saying it (not this PC's local time)
                parsed = parsed.replace(tzinfo=timezone.utc)
            seconds = parsed.timestamp() - time.time()
        except Exception:  # noqa: BLE001 - no date (a year of eleven digits: OverflowError ...): no wait named
            return None
    if seconds == math.inf:
        return 120.0
    if math.isnan(seconds):
        return 1.0
    if seconds <= 0:
        return None
    return min(120.0, max(1.0, seconds))


def _retry_after(resp: requests.Response, attempt: int) -> float:
    """How long to wait before asking again: what Graph names (_named_wait), else a growing pause."""
    named = _named_wait(resp)
    return named if named is not None else min(60.0, 2.0 ** attempt)


def paced(url: str) -> bool:
    """Is a request to ``url`` (a path or a full address) one the Pace counts? Those to Graph's sign-in and audit logs
    (auditLogs/..., v1.0 and beta): Microsoft allows 5 of them within 10 seconds for each application and tenant - far
    fewer than anywhere else in Graph. (Further paths that Microsoft limits as hard go here.)"""
    parts = [p.lower() for p in urlsplit(url).path.split("/") if p]
    return len(parts) >= 2 and parts[0] in ("v1.0", "beta") and parts[1] == "auditlogs"


class PauseEnded(Exception):
    """A request was not sent: its pause was ended before its turn came - one for the pace (Pace.take, ``give_up``) or
    one before it was asked again (GraphClient._wait_to_ask_again) -, as the download it was for has no time left, or
    was ended. No answer was dropped: nothing was lost."""


class Pace:
    """At most ``most`` requests within any ``span`` seconds - to the logs Graph allows the fewest to (``paced``). One
    for the whole of RADAR: App hands it to every GraphClient it makes (a client is made for every scan, every look-up
    and every check), so what one asked still counts when the next one asks. Safe to use from several threads at once.

    ``most``: a number, or what tells it - asked before every request, so a changed setting counts from the next one on
    (0: no pace; what goes out meanwhile is still counted - see most() for what else it may say). Its clock and its way
    of waiting come from outside
    (the tests have their own: they never wait for real): ``wait(seconds, stop)`` waits on the stop request and says
    True when it was set - a stop ends a pause at once. A pause is waited in slices of ``step`` seconds at most; in
    between, it may be given up (see take).

    A request a person waits for (at_once: a window opens an entry, the set-up check) goes first: while one waits - for
    a turn, for a hold-back to end, or to be asked again after "too many requests", Graph busy or a network error -, no
    other takes a slot that opens - it gets the next one; several of them in the order they came (claim). The limit
    stays as it is, and so does a hold-back.

    Two times are within the span when the earlier one plus the span is still later than the other one - one way of
    reckoning, for the turns and for what is counted in them (GraphClient.busiest): floats would differ by a hair, and
    a fifth request could go out within the span by the pace's own clock."""

    def __init__(self, most: int | Callable[[], int] = PACE, span: float = BURST_SECONDS,
                 clock: Callable[[], float] = time.monotonic,
                 wait: Callable[[float, threading.Event], bool] | None = None, step: float = PACE_STEP):
        self._most = most if callable(most) else (lambda: most)
        self.span = float(span)
        self.clock = clock
        self._wait = wait or (lambda seconds, stop: stop.wait(seconds))
        self.step = float(step)
        self._sent: deque[float] = deque()   # when the requests within the last span went out, by the clock
        self._until = 0.0                    # none goes out before this (hold_back)
        self._first: deque[object] = deque()   # the requests a person waits for that wait now, in the order they came
        self._local = threading.local()      # (per thread: does a person wait for its requests - see at_once)
        self._lock = threading.Lock()
        self._last = PACE                    # what most() said last (until it said anything: the default)
        self._said: set[str] = set()         # what most() said in the log already (once each - it is asked so often)

    def most(self) -> int:
        """How many may go out within the span now (0: no pace). What tells it is asked each time: when that fails
        (the settings file is locked by another program for a moment ...), the number it said last counts - the
        request never fails on it. One that is neither 0 nor a whole number of 1 or more counts as PACE, not as 0: a
        slip never switches the pace off. Either is said in the log once."""
        try:
            value = self._most()
        except Exception as exc:  # noqa: BLE001 - whatever it was: the requests go on at the pace they had
            self._say_once("unread", "The pace for the sign-in and audit logs could not be read (%s: %s): the one "
                           "read last is kept to - %d within %d seconds (0: no pace)", type(exc).__name__, exc,
                           self._last, self.span)
            return self._last
        most = count_or_off(value)
        if most is None:
            said = shown(value)   # (never an error: a whole number of 5000 digits has no repr)
            self._say_once(f"unfit {said}", "The pace for the sign-in and audit logs is %s - neither 0 (no pace) "
                           "nor a whole number of 1 or more: the default is kept to, %d within %d seconds", said,
                           PACE, self.span)
            most = PACE
        with self._lock:
            self._said.discard("unread")   # (it was read: a failure to read it later is said again)
            self._last = most
        return most

    def _say_once(self, what: str, message: str, *args: Any) -> None:
        with self._lock:
            if what in self._said:
                return
            self._said.add(what)
        log.warning(message, *args)

    @contextlib.contextmanager
    def at_once(self) -> Iterator[None]:
        """Within it, the requests of this thread are ones a person waits for: they go first (see the class). Only the
        work a window starts is in it - never a scan."""
        before = getattr(self._local, "at_once", False)
        self._local.at_once = True
        try:
            yield
        finally:
            self._local.at_once = before

    def hold_back(self, seconds: float) -> None:
        """No request goes out for ``seconds`` from now, from any thread: Graph answered "too many requests" and said
        how long to wait - that counts for every request to these logs, not only for the one it answered. A value that
        names no wait (0 or less, nan) holds nothing back - nor does inf: never for ever."""
        if not 0.0 < seconds < math.inf:
            return
        with self._lock:
            self._until = max(self._until, self.clock() + seconds)

    def claim(self) -> object | None:
        """A request of this thread that a person waits for (at_once) holds a claim on the next turn while it waits:
        this one - None for a scan's request, which claims nothing. Its owner hands it to take for every turn the
        request waits for and to wait_first while it waits to be asked again, and gives it up with drop once the
        request has ended, however: gone, stopped, given up, failed."""
        return object() if getattr(self._local, "at_once", False) else None

    def wait_first(self, claim: object | None) -> None:
        """``claim`` waits from now on - its request waits to be asked again (after "too many requests", Graph busy, a
        network error): no request of a scan takes a turn that opens meanwhile, it is the person's. One that waits
        already keeps its place."""
        if claim is None:
            return
        with self._lock:
            if claim not in self._first:
                self._first.append(claim)

    def drop(self, claim: object | None) -> None:
        """``claim`` waits no more: its request has ended. (Nothing, if it does not wait.)"""
        if claim is None:
            return
        with self._lock:
            with contextlib.suppress(ValueError):
                self._first.remove(claim)

    def take(self, stop: threading.Event, give_up: Callable[[], bool] | None = None,
             waits: Callable[[bool], None] | None = None, claim: object | None = None) -> tuple[float, float]:
        """Wait until a request may go out, and count it as gone: (when it went, by the clock; the seconds waited).
        OperationCancelled when ``stop`` is set meanwhile - at once. ``give_up``: asked before each slice of a pause;
        True ends the pause without the request (PauseEnded - it is not counted). ``waits``: told before each slice
        what keeps the request - True: a hold-back only (the limit itself has a turn free), False: the limit (or a
        person who came first: see the class). A request a person waits for claims the next slot while it waits -
        with ``claim``, its owner's (see claim: it stays queued when the request ends here without its turn, until its
        owner drops it); without, one of its own, which goes with it however it ends. A claim is used up by its turn:
        it is gone in the same step."""
        own = claim is None and getattr(self._local, "at_once", False)
        mine = object() if own else claim   # (its claim, while it waits)
        began = None
        try:
            while True:
                most = self.most()   # (asked outside the lock: it may read the settings)
                with self._lock:
                    now = self.clock()
                    if began is None:
                        began = now
                        if mine is not None and mine not in self._first:   # (one that waits keeps its place)
                            self._first.append(mine)
                    sent = self._sent
                    while sent and sent[0] + self.span <= now:   # (as a turn is reckoned: sent[-most] + span)
                        sent.popleft()
                    free, due, ahead, held = now, now, False, False   # (free: when the limit has a turn free)
                    if most > 0:
                        if len(sent) >= most:
                            free = sent[-most] + self.span
                        due = max(free, self._until)
                        held = free <= now < self._until
                        ahead = bool(self._first) and self._first[0] is not mine   # (a person who came first)
                    if due <= now and not ahead:
                        sent.append(now)
                        if mine is not None:   # (its claim is used: gone in the same step)
                            self._first.remove(mine)
                            mine = None
                        return now, now - began
                    # a slice of the pause - one that ends when the limit has a turn free or the hold-back ends, if that
                    # comes first: what keeps the request may change then. (A slot that is free now is a person's who
                    # came first: they take it within a slice of their pause.)
                    ends = [at for at in (free, self._until) if at > now]
                    pause = min(min(ends) - now, self.step) if ends else self.step
                if stop.is_set():
                    raise OperationCancelled()
                if give_up is not None and give_up():
                    raise PauseEnded()
                if waits is not None:
                    waits(held)
                if self._wait(pause, stop):
                    raise OperationCancelled()
        finally:
            if own and mine is not None:
                self.drop(mine)


class GraphClient:
    """Asks Microsoft Graph. It may be asked from several threads at once (a Downloader's streams): what it counts is
    counted under a lock, the token comes from AuthManager.get_token (which holds a lock of its own, and so does the
    token cache under it), and its one requests.Session is shared - requests' connection pool hands each request a
    connection of its own (up to 10 per host, more than MAX_STREAMS), and RADAR's requests carry no cookies. (A session
    for each stream was not taken: whatever stands in for the session - the tests' fakes of Graph - would be passed
    by.)

    ``pace``: the Pace its requests to the sign-in and audit logs keep to (``paced``) - every attempt, retries included.
    None: no pace (what a test makes without one asks as it always did)."""

    def __init__(self, auth: AuthManager, stop_event: threading.Event | None = None,
                 timeout: tuple[float, float] = (15, 180), pace: Pace | None = None):
        self._auth = auth
        self._stop = stop_event or threading.Event()
        self._timeout = timeout
        self._pace = pace
        self._local = threading.local()   # (per thread: when its pauses for the pace end - see pauses_end)
        self._session = requests.Session()
        self._session.headers["User-Agent"] = f"RADAR/{__version__}"
        # what was asked of Graph through this client (one scan of a plugin has one): requests by what they ask for,
        # how many of them Graph answered with "too many requests", and the seconds in which at least one of its
        # requests waited after such an answer - to be asked again, or held back by it (Pace.hold_back: also by one to
        # another client) while the limit itself had a turn free. Not a sum over them: after the first such answer a
        # download asks on one stream at a time, but the requests already on their way may be answered so too, and
        # wait side by side
        self.asked: Counter[str] = Counter()
        self.throttled, self.waited = 0, 0.0
        self._times: list[float] = []   # when each request went out (Graph limits how many there may be in a short time)
        self._paced: list[float] = []   # when each request to the paced logs went out, by the pace's clock
        # the seconds in which at least one of its requests waited for a turn under the pace's limit (or behind a
        # person who came first) - and none waited after "too many requests": a second counts in one of the two
        # figures at most. Not a sum over the streams that waited at once (three that wait 10 s together held the
        # scan up 10 s, not 30); a wait that ended without its request (given up, stopped) counts too. Both figures
        # are measured by this clock (the pace's, if it has one)
        self.paced_wait = 0.0
        self._clock: Callable[[], float] = pace.clock if pace is not None else time.monotonic
        # (for each figure: how many of its requests wait for it now - and when the figures were brought up to date)
        self._waiting: dict[str, int] = {"waited": 0, "paced_wait": 0}
        self._since = 0.0
        self._counting = threading.Lock()   # (the counters above, from several streams at once)

    @staticmethod
    def _what(url: str) -> str:
        """What a request asks for, in a word or two: 'auditLogs/signIns', 'users' (no ids, no parameters)."""
        parts = [p for p in urlsplit(url).path.split("/") if p][1:]   # (without the version)
        named = [p for p in parts if not any(ch.isdigit() for ch in p) and "(" not in p]
        if named[:1] == ["auditLogs"] or named[:1] == ["identity"] or named[:1] == ["reports"] or named[:1] == ["policies"] or named[:1] == ["roleManagement"]:
            return "/".join(named[:2])
        return named[0] if named else "?"

    def busiest(self, logs: bool = False) -> int:
        """The most requests that went out within any BURST_SECONDS (one that went BURST_SECONDS after another is not
        within them - reckoned as the Pace reckons: the earlier one plus the span, never the difference of the two).
        ``logs``: of those to the paced logs."""
        with self._counting:   # (in order: several streams may note theirs in another order than the pace let them go)
            times = sorted(self._paced if logs else self._times)
        most, first = 0, 0
        for last, at in enumerate(times):
            while times[first] + BURST_SECONDS <= at:
                first += 1
            most = max(most, last - first + 1)
        return most

    def usage(self) -> str:
        """What this client asked of Graph, for the log ('' when nothing). A time waited is said whenever it reads 1 s
        or more - also when the request it was for never went out - and never as "0 s" (:.0f rounds as round() does,
        0.5 to 0)."""
        with self._counting:
            asked, throttled, waited = Counter(self.asked), self.throttled, self.waited
            logs, paced_wait = len(self._paced), self.paced_wait
        total = sum(asked.values())
        waits = []   # (said with the logs: a hold-back and the pace hold back requests to them only)
        if not throttled and round(waited) >= 1:   # (held back after an answer to another client's request)
            waits.append(f"{waited:.0f} s held back after another request was answered 'too many requests'")
        if round(paced_wait) >= 1:
            waits.append(f"{paced_wait:.0f} s waited to keep to the pace")
        if not total and not waits:
            return ""
        if total:
            calls = ", ".join(f"{what} {n:,}" for what, n in asked.most_common())
            text = f"{total:,} request{'s' if total != 1 else ''} to Microsoft Graph ({calls})"
        else:
            text = "no request to Microsoft Graph"
        if total > 1:
            text += f"; at most {self.busiest():,} within {BURST_SECONDS} seconds"
        if throttled:
            text += (", answered with 'too many requests'" if total == 1
                     else f", {throttled:,} of them answered with 'too many requests'")
            if round(waited) >= 1:
                text += f" ({waited:.0f} s waited)"
        if self._pace is not None and logs:
            text += f"; to the sign-in and audit logs at most {self.busiest(logs=True):,} within {BURST_SECONDS} seconds"
        elif waits:
            text += "; none to the sign-in and audit logs"
        if waits:
            text += f" ({', '.join(waits)})"
        return text

    @contextlib.contextmanager
    def pauses_end(self, when: Callable[[], bool]) -> Iterator[None]:
        """Within it, a pause of this thread - for the pace, or before a request is asked again - ends once ``when``
        says so, without its request: PauseEnded comes out (the Downloader: its time is up, or it was ended)."""
        before = getattr(self._local, "give_up", None)
        self._local.give_up = when
        try:
            yield
        finally:
            self._local.give_up = before

    def fresh_token(self) -> None:
        """Get the token now, on this thread - before several streams ask at once: it is renewed five minutes before it
        runs out (AuthManager.get_token), so the streams of a download that takes less than that use it as it is and
        none of them has to renew it (only an answer 401 would make one)."""
        self._auth.get_token()

    def _sleep(self, seconds: float) -> None:
        if self._stop.wait(seconds):
            raise OperationCancelled()

    def _wait_to_ask_again(self, seconds: float, throttled: bool) -> None:
        """The pause before a request is asked again (a network error, "too many requests", Graph busy). A stop request
        ends it at once (OperationCancelled). Within pauses_end (a download) it also ends once that says so - its time
        is up, or it was ended -, as a pause for the pace does: PauseEnded, the request is not asked again. That is
        asked before the pause, between slices of it and right before the request goes again: Graph may say to wait
        two minutes, which would otherwise run on that long past a scan's time limit. A stop request is asked first: it
        wins (OperationCancelled, never PauseEnded - RADAR is quitting, not out of time). ``throttled``: it is for "too
        many requests" - the time it took counts in ``waited``."""
        give_up = getattr(self._local, "give_up", None)
        if throttled:
            self._wait_changes(None, "waited")
        try:
            if give_up is None:   # (only a stop request ends it: one wait)
                self._sleep(seconds)
                return
            left = seconds
            while True:
                if self._stop.is_set():
                    raise OperationCancelled()
                if give_up():
                    raise PauseEnded()
                if left <= 0:
                    return
                step = min(left, PACE_STEP)
                self._sleep(step)
                left -= step
        finally:   # (however the wait ended - asked again, given up, stopped -, its time counts)
            if throttled:
                self._wait_changes("waited", None)

    def _wait_changes(self, before: str | None, after: str | None) -> None:
        """A request of this client starts to wait (``before`` None), ends its wait - with its turn or without it -
        (``after`` None), or waits on for another reason. What it waits for names the figure its time counts in:
        "waited" - after "too many requests" (to be asked again, or held back by such an answer while the limit had a
        turn free) -, or "paced_wait" - for a turn under the pace's limit. Each figure grows by the time in which at
        least one of them waited for it, by the client's clock - "waited" first: a second in which requests waited for
        both counts there only, so the two never count the same second twice."""
        with self._counting:
            now = self._clock()
            passed = max(0.0, now - self._since)
            if self._waiting["waited"]:
                self.waited += passed
            elif self._waiting["paced_wait"]:
                self.paced_wait += passed
            self._since = now
            if before is not None:
                self._waiting[before] -= 1
            if after is not None:
                self._waiting[after] += 1

    def _turn(self, pace: Pace, claim: object | None = None) -> float:
        """Wait for a request's turn (Pace.take - with its ``claim``, when a person waits for it) and say when it went,
        by the pace's clock. Its wait counts in the figure of what keeps it now (_wait_changes) - however it ends: its
        turn, given up, stopped."""
        why: list[str | None] = [None]   # (the figure its wait counts in now)

        def waits(held: bool) -> None:
            figure = "waited" if held else "paced_wait"
            if figure != why[0]:
                self._wait_changes(why[0], figure)
                why[0] = figure

        try:
            return pace.take(self._stop, getattr(self._local, "give_up", None), waits, claim)[0]
        finally:
            if why[0] is not None:
                self._wait_changes(why[0], None)

    @staticmethod
    def _url(path: str) -> str:
        """The address to ask. A full address (a next-page link) is only accepted when it leads to Microsoft Graph:
        the sign-in token is never sent anywhere else."""
        if "://" not in path:
            return f"{GRAPH}/{path.lstrip('/')}"
        parts = urlsplit(path)
        if parts.scheme != "https" or (parts.hostname or "").lower() != GRAPH_HOST or parts.port not in (None, 443) \
                or parts.username or parts.password:
            raise GraphError(0, "untrusted_url", f"refused to send the sign-in token to {parts.hostname or path[:60]!r}", path)
        return path

    def get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        url = self._url(path)
        pace = self._pace if self._pace is not None and paced(url) else None
        # (a person waits for it: it claims the next turn whenever it waits - for its turn, for a hold-back, to be asked
        # again -, and the claim goes with it however it ends)
        claim = pace.claim() if pace is not None else None
        try:
            return self._ask(url, params, pace, claim)
        finally:
            if pace is not None:   # (nothing, for a scan's request: it claimed nothing)
                pace.drop(claim)

    def _ask(self, url: str, params: dict[str, str] | None, pace: Pace | None, claim: object | None) -> dict[str, Any]:
        """get: ask until Graph answers - every attempt keeps to the ``pace`` (None: not paced), with the ``claim`` of
        a person who waits for it."""
        attempt = 0
        refreshed = False
        force_refresh = False
        while True:
            if self._stop.is_set():
                raise OperationCancelled()
            token = self._auth.get_token(force_refresh=force_refresh)
            force_refresh = False
            if pace is not None:  # (each attempt, after the token: it goes out right after its turn)
                went = self._turn(pace, claim)
            with self._counting:  # (the time taken under the lock: the list stays in order with several streams)
                self.asked[self._what(url)] += 1
                self._times.append(time.monotonic())
                if pace is not None:
                    self._paced.append(went)
            try:
                resp = self._session.get(url, params=params, timeout=self._timeout,
                                         headers={"Authorization": f"Bearer {token}"})
            except requests.RequestException as exc:
                attempt += 1
                if attempt > MAX_RETRIES:
                    raise GraphError(0, "network", str(exc), url) from exc
                log.info("Network error (%s), retry %d", exc.__class__.__name__, attempt)
                if pace is not None:   # (it waits to be asked again: the next turn is still the person's, if any)
                    pace.wait_first(claim)
                self._wait_to_ask_again(min(60.0, 2.0 ** attempt), throttled=False)
                continue
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code == 401 and not refreshed:
                refreshed = force_refresh = True
                continue
            if resp.status_code == 429:
                with self._counting:
                    self.throttled += 1
                named = _named_wait(resp) if pace is not None else None
                if pace is not None and named is not None:   # (when Graph named a wait: every thread waits as long)
                    pace.hold_back(named)
            if resp.status_code in RETRY_STATUS and attempt < MAX_RETRIES:
                attempt += 1
                delay = _retry_after(resp, attempt)
                log.info("Graph %s, retrying in %.0fs (attempt %d)", resp.status_code, delay, attempt)
                if pace is not None:   # (as above - also through a hold-back its own answer set)
                    pace.wait_first(claim)
                self._wait_to_ask_again(delay, throttled=resp.status_code == 429)
                continue
            raise GraphError.from_response(resp)

    def get_pages(self, path: str, params: dict[str, str] | None = None,
                  max_pages: int | None = None) -> Iterator[list[dict[str, Any]]]:
        """Yield the ``value`` array of each page (a :class:`Page`), following ``@odata.nextLink``. When ``max_pages``
        ends the paging while Graph has more, the last page yielded says so (``cut``): the caller knows that it did
        not get everything - Graph lists sign-ins newest first, so what is missing is the oldest part."""
        url: str | None = path
        pages = 0
        while url:
            data = self.get(url, params)
            pages += 1
            url, params = data.get("@odata.nextLink"), None
            page = Page(data.get("value", []))
            page.more = bool(url)
            page.cut = bool(url and max_pages and pages >= max_pages)
            if page.cut:
                # one page was asked for on purpose (a sample): nothing was cut short
                log.log(logging.DEBUG if max_pages == 1 else logging.WARNING,
                        "Stopped paging %s after %d pages (max_pages)", path, pages)
            yield page
            if page.cut:
                return

    def get_all(self, path: str, params: dict[str, str] | None = None,
                max_pages: int | None = None) -> Iterator[dict[str, Any]]:
        for page in self.get_pages(path, params, max_pages):
            yield from page


@dataclasses.dataclass(eq=False)
class Chain:
    """One chain of requests of a download: a listing asked for (``path``, ``params``) and the pages Graph links to
    after it, ``max_pages`` at most. What became of it is filled in by the download: ``pages`` read; ``ended`` - Graph
    had nothing more, it was read to its end. Otherwise it stopped with more to read, for the reason ``stopped`` names:
    "time" (the download's time was used up) or "pages" (its page limit)."""

    path: str
    params: dict[str, str]
    max_pages: int | None = None
    pages: int = 0
    ended: bool = False
    stopped: str = ""


_END = object()   # a stream's last word: it has ended


class Downloader:
    """What one scan reads of a listing that Graph pages, in chains of requests (the sign-in log in equal time slices):
    each chain pages on in a thread of its own - at most ``streams`` at once -, and the pages come out on the caller's
    thread as they arrive, so that only that thread works with them; the threads only fetch. (The caller's thread waits
    in here meanwhile: the watchdog says the scan is reading from Microsoft.)

    Graph is asked for no further page once ``stop`` is set (OperationCancelled comes out) or the time the downloader
    has is used up (``seconds`` from when it was made, by ``clock``; 0: no limit). A request already on its way is
    awaited, never cut off - and no thread outlives the download it was started for, however that ends: an error in one
    stream ends the others and comes out on the caller's thread.

    Once a request of it was answered "too many requests" (the client waits as Graph says, then asks again), the rest
    goes on one stream at a time: a stream takes its turn before its next request and keeps it until its chain ends.

    Its requests keep to the client's pace (Pace), and its time counts the pauses for it too. A pause ends - the request
    is not sent - once the time is used up or the download was ended (within one slice of the pause, PACE_STEP): no
    stream sits in one after that. So does a pause before a request is asked again ("too many requests" may say two
    minutes)."""

    def __init__(self, graph: Any, streams: int = 1, seconds: float = 0.0, clock: Callable[[], float] = time.monotonic,
                 stop: threading.Event | None = None, log: logging.Logger | None = None):
        self.graph = graph
        self.streams = max(1, min(MAX_STREAMS, int(streams)))
        self.seconds = max(0.0, float(seconds))
        self.clock = clock
        self.stop = stop or threading.Event()
        self.log = log or logging.getLogger(__name__)
        self.began = clock()
        self.timed_out = False      # its time was used up while there was more to read
        self.most = 1               # the most streams that read at once
        self.one_at_a_time = False  # "too many requests" was answered: one stream at a time from then on
        self._throttled_before = getattr(graph, "throttled", 0)
        self._lock = threading.Lock()
        self._turn = threading.Lock()   # (one at a time: the stream that holds it asks)

    def took(self) -> float:
        """Seconds since the downloader was made, by its clock."""
        return self.clock() - self.began

    def time_left(self) -> bool:
        return not self.seconds or self.took() < self.seconds

    def throttled(self) -> bool:
        """Was a request of the client answered "too many requests" since the downloader was made? From then on it
        reads one stream at a time (said in the log once)."""
        if not self.one_at_a_time and getattr(self.graph, "throttled", 0) > self._throttled_before:
            with self._lock:
                if not self.one_at_a_time:
                    self.one_at_a_time = True
                    self.log.info("Microsoft answered 'too many requests': the rest of this scan's reading goes on one "
                                  "stream at a time")
        return self.one_at_a_time

    def streams_now(self) -> int:
        """How many streams a download that starts now may use."""
        return 1 if self.throttled() else self.streams

    def pages(self, chains: list[Chain]) -> Iterator[tuple[Chain, Page]]:
        """The pages of ``chains`` as they arrive: (its chain, a page). Several chains are read at once, by up to
        ``streams`` threads, unless it is one at a time already - then one after the other, in the order given (the
        threads, too, take them in that order). Close it when done with it (contextlib.closing): that ends the
        threads."""
        if len(chains) > 1 and self.streams > 1 and not self.throttled():
            yield from self._at_once(chains)
            return
        for chain in chains:
            with contextlib.closing(self._read(chain)) as pages:
                yield from pages

    def _ask(self, chain: Chain) -> bool:
        """May the next page of ``chain`` be asked for? (No: ``chain.stopped`` says why.)"""
        if self.stop.is_set():
            raise OperationCancelled()
        if chain.max_pages and chain.pages >= chain.max_pages:
            chain.stopped = "pages"
        elif not self.time_left():
            chain.stopped = "time"
            self.timed_out = True
        return not chain.stopped

    def _read(self, chain: Chain, halt: threading.Event | None = None) -> Iterator[tuple[Chain, Page]]:
        """The pages of one chain. ``halt``: it is read by a stream of its own - which ends when that is set, and takes
        its turn before its next request once it is one stream at a time."""
        listing = iter(self.graph.get_pages(chain.path, chain.params, max_pages=chain.max_pages))
        turn = False
        try:
            while True:
                if halt is not None:
                    if halt.is_set():
                        return
                    if not turn and self.throttled():
                        turn = self._take_turn(halt)
                        if not turn:
                            return
                if not self._ask(chain):
                    return
                try:
                    with self._pausing(halt):
                        page = next(listing)
                except StopIteration:
                    chain.ended = True
                    return
                except PauseEnded:  # (its pause - for the pace, or to ask again - outlasted the download: not sent)
                    if self.stop.is_set():
                        raise OperationCancelled() from None
                    if halt is None or not halt.is_set():
                        chain.stopped = "time"
                        self.timed_out = True
                    return
                chain.pages += 1
                chain.ended = page_more(page) is False
                yield chain, page
                if chain.ended:
                    return
        finally:
            if turn:
                self._turn.release()
            close = getattr(listing, "close", None)
            if close is not None:
                close()

    def _pausing(self, halt: threading.Event | None) -> contextlib.AbstractContextManager:
        """While a page is asked for: a pause - for the pace, or before it is asked again - ends once the download is
        stopped or ended (``halt``) or its time is used up (GraphClient.pauses_end - a client without it, a test's fake,
        has no pace anyway)."""
        ends = getattr(self.graph, "pauses_end", None)
        if ends is None:
            return contextlib.nullcontext()
        return ends(lambda: self.stop.is_set() or (halt is not None and halt.is_set()) or not self.time_left())

    def _take_turn(self, halt: threading.Event) -> bool:
        """Wait until no other stream asks (False: the download ended meanwhile)."""
        while not self._turn.acquire(timeout=0.05):
            if halt.is_set():
                return False
            if self.stop.is_set():
                raise OperationCancelled()
        return True

    def _at_once(self, chains: list[Chain]) -> Iterator[tuple[Chain, Page]]:
        # (a few pages fetched ahead at most: what waits for the caller stays small - a page is a few MB)
        out: queue.Queue = queue.Queue(maxsize=2 * self.streams)
        halt = threading.Event()
        waiting = list(chains)
        started: list[threading.Thread] = []
        fresh_token = getattr(self.graph, "fresh_token", None)
        if fresh_token is not None:  # (renewed here if it is due, not by one of the streams)
            fresh_token()
        try:
            for n in range(min(self.streams, len(chains))):
                thread = threading.Thread(target=self._stream, args=(waiting, out, halt), name=f"graph-stream-{n + 1}",
                                          daemon=True)
                thread.start()
                started.append(thread)
            self.most = max(self.most, len(started))
            running = len(started)
            while running:
                item = out.get()
                if item is _END:
                    running -= 1
                elif isinstance(item, BaseException):
                    raise item
                else:
                    yield item
        finally:
            halt.set()
            for thread in started:   # (a request on its way is awaited: it ends within the client's timeout)
                thread.join()

    def _stream(self, waiting: list[Chain], out: queue.Queue, halt: threading.Event) -> None:
        """One stream: the chains not started yet, one after the other, page by page into ``out`` - and what went wrong,
        if anything, for the caller's thread to raise."""
        try:
            while not halt.is_set():
                with self._lock:
                    if not waiting:
                        return
                    chain = waiting.pop(0)
                with contextlib.closing(self._read(chain, halt)) as pages:
                    for item in pages:
                        if not self._put(out, item, halt):
                            return
        except BaseException as exc:  # noqa: BLE001 - it comes out on the caller's thread
            self._put(out, exc, halt)
        finally:
            self._put(out, _END, halt)

    @staticmethod
    def _put(out: queue.Queue, item: Any, halt: threading.Event) -> bool:
        """Hand ``item`` to the caller's thread - unless the download ended meanwhile (False)."""
        while not halt.is_set():
            try:
                out.put(item, timeout=0.05)
                return True
            except queue.Full:
                continue
        return False
