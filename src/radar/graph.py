"""Small Microsoft Graph client: paging, throttling/retry handling and readable errors - and a download that pages
several chains of one listing at once (Downloader)."""
from __future__ import annotations

import contextlib
import dataclasses
import email.utils
import logging
import queue
import threading
from collections import Counter
import time
from datetime import timezone
from typing import Any, Callable, Iterator

from urllib.parse import urlsplit

import requests

from . import __version__
from .auth import AuthManager
from .plugin_api import OperationCancelled

log = logging.getLogger(__name__)

GRAPH = "https://graph.microsoft.com"
GRAPH_HOST = "graph.microsoft.com"
RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRIES = 5
BURST_SECONDS = 10   # the span Graph's limits for its log endpoints are counted in
# chains of requests a download reads at once at most: measured on a tenant's sign-in log, 4 at once were the fastest
# (470 sign-ins a second, one alone 120-180); 6 were answered "too many requests" and ended slower than 2
MAX_STREAMS = 4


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


def _retry_after(resp: requests.Response, attempt: int) -> float:
    """How long to wait before asking again: what Graph says (seconds, or an HTTP date), else a growing pause. A
    value that is neither counts as none - it never ends the request."""
    value = resp.headers.get("Retry-After")
    if value:
        try:
            return min(120.0, max(1.0, float(value)))
        except ValueError:
            try:
                parsed = email.utils.parsedate_to_datetime(value)
            except (TypeError, ValueError, IndexError):
                parsed = None
            if parsed:
                if parsed.tzinfo is None:  # "-0000": UTC, said without saying it (not this PC's local time)
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return min(120.0, max(1.0, parsed.timestamp() - time.time()))
    return min(60.0, 2.0 ** attempt)


class GraphClient:
    """Asks Microsoft Graph. It may be asked from several threads at once (a Downloader's streams): what it counts is
    counted under a lock, the token comes from AuthManager.get_token (which holds a lock of its own, and so does the
    token cache under it), and its one requests.Session is shared - requests' connection pool hands each request a
    connection of its own (up to 10 per host, more than MAX_STREAMS), and RADAR's requests carry no cookies. (A session
    for each stream was not taken: whatever stands in for the session - the tests' fakes of Graph - would be passed
    by.)"""

    def __init__(self, auth: AuthManager, stop_event: threading.Event | None = None,
                 timeout: tuple[float, float] = (15, 180)):
        self._auth = auth
        self._stop = stop_event or threading.Event()
        self._timeout = timeout
        self._session = requests.Session()
        self._session.headers["User-Agent"] = f"RADAR/{__version__}"
        # what was asked of Graph through this client (one scan of a plugin has one): requests by what they ask for,
        # how many of them Graph answered with "too many requests", and the seconds waited before asking again
        self.asked: Counter[str] = Counter()
        self.throttled, self.waited = 0, 0.0
        self._times: list[float] = []   # when each request went out (Graph limits how many there may be in a short time)
        self._counting = threading.Lock()   # (the counters above, from several streams at once)

    @staticmethod
    def _what(url: str) -> str:
        """What a request asks for, in a word or two: 'auditLogs/signIns', 'users' (no ids, no parameters)."""
        parts = [p for p in urlsplit(url).path.split("/") if p][1:]   # (without the version)
        named = [p for p in parts if not any(ch.isdigit() for ch in p) and "(" not in p]
        if named[:1] == ["auditLogs"] or named[:1] == ["identity"] or named[:1] == ["reports"] or named[:1] == ["policies"] or named[:1] == ["roleManagement"]:
            return "/".join(named[:2])
        return named[0] if named else "?"

    def busiest(self) -> int:
        """The most requests that went out within any BURST_SECONDS."""
        with self._counting:
            times = list(self._times)
        most, first = 0, 0
        for last, at in enumerate(times):
            while at - times[first] > BURST_SECONDS:
                first += 1
            most = max(most, last - first + 1)
        return most

    def usage(self) -> str:
        """What this client asked of Graph, for the log ('' when nothing)."""
        with self._counting:
            asked, throttled, waited = Counter(self.asked), self.throttled, self.waited
        total = sum(asked.values())
        if not total:
            return ""
        calls = ", ".join(f"{what} {n:,}" for what, n in asked.most_common())
        text = f"{total:,} request{'s' if total != 1 else ''} to Microsoft Graph ({calls})"
        if total > 1:
            text += f"; at most {self.busiest():,} within {BURST_SECONDS} seconds"
        if throttled:
            text += f", {throttled:,} of them answered with 'too many requests' ({waited:.0f} s waited)"
        return text

    def fresh_token(self) -> None:
        """Get the token now, on this thread - before several streams ask at once: it is renewed five minutes before it
        runs out (AuthManager.get_token), so the streams of a download that takes less than that use it as it is and
        none of them has to renew it (only an answer 401 would make one)."""
        self._auth.get_token()

    def _sleep(self, seconds: float) -> None:
        if self._stop.wait(seconds):
            raise OperationCancelled()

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
        attempt = 0
        refreshed = False
        force_refresh = False
        while True:
            if self._stop.is_set():
                raise OperationCancelled()
            token = self._auth.get_token(force_refresh=force_refresh)
            force_refresh = False
            with self._counting:  # (the time taken under the lock: the list stays in order with several streams)
                self.asked[self._what(url)] += 1
                self._times.append(time.monotonic())
            try:
                resp = self._session.get(url, params=params, timeout=self._timeout,
                                         headers={"Authorization": f"Bearer {token}"})
            except requests.RequestException as exc:
                attempt += 1
                if attempt > MAX_RETRIES:
                    raise GraphError(0, "network", str(exc), url) from exc
                log.info("Network error (%s), retry %d", exc.__class__.__name__, attempt)
                self._sleep(min(60.0, 2.0 ** attempt))
                continue
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code == 401 and not refreshed:
                refreshed = force_refresh = True
                continue
            if resp.status_code == 429:
                with self._counting:
                    self.throttled += 1
            if resp.status_code in RETRY_STATUS and attempt < MAX_RETRIES:
                attempt += 1
                delay = _retry_after(resp, attempt)
                if resp.status_code == 429:
                    with self._counting:
                        self.waited += delay
                log.info("Graph %s, retrying in %.0fs (attempt %d)", resp.status_code, delay, attempt)
                self._sleep(delay)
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
    after it, ``max_pages`` at most. What became of it is filled in by the download: ``started`` - its first page was
    asked for; ``ended`` - Graph had nothing more, it was read to its end. Otherwise it stopped with more to read, for
    the reason ``stopped`` names: "time" (the download's time was used up) or "pages" (its page limit)."""

    path: str
    params: dict[str, str]
    max_pages: int | None = None
    pages: int = 0
    started: bool = False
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
    goes on one stream at a time: a stream takes its turn before its next request and keeps it until its chain ends."""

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
                chain.started = True
                try:
                    page = next(listing)
                except StopIteration:
                    chain.ended = True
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
