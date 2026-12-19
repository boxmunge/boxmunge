# SPDX-License-Identifier: Apache-2.0
"""One read-only app stream per provider, shared by authorized subscribers."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import asyncio
import secrets
import threading
import time

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sse import frame
from boxmunge.app_event_parser import EventParser
from boxmunge.log import log_operation, log_warning

RING_SIZE = 256
RING_AGE = 300.0
MAX_PROVIDERS = 128
# Root worker keeps its 256 MiB ceiling; replay cannot consume all of it.
MAX_RING_BYTES = 64 * 1024 * 1024
IDLE_GRACE = 30.0
HEALTHY_SECONDS = 5.0


class AppEventHub:
    def __init__(self, relay, *, clock=time.monotonic):
        self.relay, self.clock = relay, clock
        self.epoch, self.sequence = secrets.token_hex(8), 0
        self.lock = threading.RLock()
        self.providers, self.closed, self.buffered = {}, False, 0
        # Per project, bumped on every published event: apid's app data
        # cache treats a bump as "the app changed" (live_state.app_cache).
        self.generations = {}
        self.loop, self.executor, self.io_thread = None, None, None
        self.loop_lock = threading.Lock()

    def generation(self, project):
        with self.lock:
            return self.generations.get(project, 0)

    def identifier(self, sequence):
        return f"app1.{self.epoch}.{sequence}"

    def parse_cursor(self, values):
        if not values:
            return None
        if len(values) != 1 or len(values[0]) > 96:
            raise ActionError(ErrorCode.INVALID_PARAMS, "Send one valid app event resume id.")
        import re
        match = re.fullmatch(r"app1\.([0-9a-f]{16})\.(0|[1-9][0-9]{0,15})", values[0])
        if match is None:
            # Older fleet snapshots used a SHA256 id. They request a fresh
            # snapshot, never an unvalidated sequence or cross-provider read.
            if re.fullmatch(r"[0-9a-f]{64}", values[0]):
                return None
            raise ActionError(ErrorCode.INVALID_PARAMS, "Invalid app event resume id. Reopen without Last-Event-ID.")
        if match[1] != self.epoch:
            return None
        sequence = int(match[2])
        if sequence > self.sequence:
            raise ActionError(ErrorCode.INVALID_PARAMS, "App event resume id is ahead of this stream. Reopen without it.")
        return sequence

    def subscribe(self, allowed, last_ids=None):
        with self.lock:
            after = self.parse_cursor(last_ids)
        return Subscription(self, allowed, after)

    def attach(self, subscriber, specs):
        stopping, starting = {}, []
        with self.lock:
            if self.closed:
                raise ActionError(ErrorCode.UNAVAILABLE, "App event service is stopping; reconnect shortly.")
            now = self.clock()
            for name, provider in list(self.providers.items()):
                provider.trim(now)
                if not provider.subscribers and not provider.running and (not provider.ring or len(self.providers) >= MAX_PROVIDERS):
                    self.buffered -= sum(len(raw) for _, _, raw in provider.ring)
                    del self.providers[name]
            if len(self.providers) + len(specs.keys() - self.providers.keys()) > MAX_PROVIDERS:
                raise ActionError(ErrorCode.UNAVAILABLE, "App event service is at its 128-provider limit. Close an unused project stream and retry.")
            for name in subscriber.projects - specs.keys():
                provider = self.providers.get(name)
                if provider:
                    provider.subscribers.discard(subscriber)
                    if not provider.subscribers:
                        stopping[provider] = False
            for name, spec in specs.items():
                provider = self.providers.get(name)
                if provider is None:
                    provider = self.providers[name] = Provider(self, name, spec)
                if provider.spec != spec:
                    # Deployment changed the declaration. Preserve the ring,
                    # stop its old reader, then reconnect under the new limits.
                    stopping[provider] = True
                    provider.spec = spec
                provider.subscribers.add(subscriber)
                provider.cancel_idle_stop()
                if not provider.running or provider in stopping:
                    starting.append(provider)
            subscriber.projects = set(specs)
        for provider, force in stopping.items():
            provider.stop(only_unused=not force)
        for provider in starting:
            provider.start()

    def detach(self, subscriber):
        stopping = []
        with self.lock:
            for name in subscriber.projects:
                provider = self.providers.get(name)
                if provider:
                    provider.subscribers.discard(subscriber)
                    if not provider.subscribers:
                        stopping.append(provider)
            subscriber.projects = set()
        for provider in stopping:
            provider.defer_stop()

    def io_loop(self):
        with self.loop_lock:
            if self.closed:
                raise RuntimeError("App event service is closed")
            if self.loop is None:
                self.loop = asyncio.new_event_loop()
                self.executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="app-event-connect")
                def run():
                    asyncio.set_event_loop(self.loop)
                    self.loop.run_forever()
                self.io_thread = threading.Thread(target=run, daemon=True, name="app-events-io")
                self.io_thread.start()
            return self.loop

    def close(self):
        with self.lock:
            self.closed = True
            providers = list(self.providers.values())
        for provider in providers:
            provider.stop()
        with self.loop_lock:
            if self.loop is not None:
                async def finish():
                    tasks = [task for task in asyncio.all_tasks() if task is not asyncio.current_task()]
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    await self.loop.shutdown_asyncgens()
                asyncio.run_coroutine_threadsafe(finish(), self.loop).result(timeout=3)
                self.executor.shutdown(wait=True, cancel_futures=True)
                self.loop.call_soon_threadsafe(self.loop.stop)
                self.io_thread.join(timeout=3)
                if self.io_thread.is_alive():
                    raise RuntimeError("App event I/O did not stop")
                self.loop.close()
                self.loop = None


class Provider:
    def __init__(self, hub, project, spec):
        self.hub, self.project, self.spec = hub, project, spec
        self.subscribers, self.ring = set(), deque()
        self.floor, self.drops, self.warned = hub.sequence, 0, float("-inf")
        self.running, self.thread, self.connection, self.task = False, None, None, None
        self.stop_event, self.lifecycle = threading.Event(), threading.Lock()
        self.idle_stop = None

    def cancel_idle_stop(self):
        def cancel():
            if self.idle_stop is not None:
                self.idle_stop.cancel()
                self.idle_stop = None
        if self.hub.loop is not None:
            self.hub.loop.call_soon_threadsafe(cancel)

    def defer_stop(self):
        def schedule():
            with self.hub.lock:
                if not self.subscribers and not self.hub.closed and self.idle_stop is None:
                    self.idle_stop = self.hub.loop.call_later(IDLE_GRACE, lambda: self.stop(only_unused=True))
        if self.hub.loop is not None:
            self.hub.loop.call_soon_threadsafe(schedule)

    def trim(self, now, *, reserve=0):
        while self.ring and (len(self.ring) > RING_SIZE - reserve or now - self.ring[0][1] > RING_AGE):
            self.evict()

    def evict(self):
        self.floor, _, raw = self.ring.popleft()
        self.hub.buffered -= len(raw)

    def publish(self, name, value, *, control=False):
        # Called while holding the hub lock, including by drop flushing.
        self.hub.generations[self.project] = self.hub.generations.get(self.project, 0) + 1
        sequence, now = self.hub.sequence + 1, self.hub.clock()
        raw = frame(f"app.{self.project}.{name}", value, self.hub.identifier(sequence))
        self.trim(now, reserve=1)
        if self.hub.buffered + len(raw) > MAX_RING_BYTES:
            while self.hub.buffered + len(raw) > MAX_RING_BYTES:
                candidates = [provider for provider in self.hub.providers.values() if provider.ring]
                if not candidates:
                    return
                min(candidates, key=lambda provider: provider.ring[0][0]).evict()
        self.hub.sequence = sequence
        self.ring.append((sequence, now, raw))
        self.hub.buffered += len(raw)
        for subscriber in self.subscribers:
            subscriber.ready.set()

    def drop(self):
        first = self.drops == 0
        self.drops += 1
        if first:
            for subscriber in self.subscribers:
                subscriber.ready.set()
        return self.flush_drops()

    def flush_drops(self):
        now = self.hub.clock()
        if self.drops and now - self.warned >= 1:
            count, self.drops, self.warned = self.drops, 0, now
            self.publish("dropped", {"project": self.project, "count": count}, control=True)
            return count

    def log_drops(self, count):
        if count:
            # Called outside the hub lock; never log an app payload or each event.
            log_warning("app-events", f"Dropped {count} app events; inspect the provider's event size, JSON and rate limits.",
                        self.hub.relay.paths, project=self.project)

    def start(self):
        with self.lifecycle:
            if self.running or self.hub.closed:
                return
            loop = self.hub.io_loop()
            self.stop_event = threading.Event()
            self.running = True
            self.thread = asyncio.run_coroutine_threadsafe(self._run(), loop)

    def stop(self, *, only_unused=False):
        self.cancel_idle_stop()
        with self.lifecycle:
            with self.hub.lock:
                if only_unused and self.subscribers:
                    return
                self.stop_event.set()
            if self.connection is not None:
                self.connection.close()
            loop = self.hub.loop
            if self.task is not None and loop is not None and loop.is_running():
                try:
                    loop.call_soon_threadsafe(self.task.cancel)
                except RuntimeError:
                    pass  # service shutdown already closed the loop

    async def _run(self):
        with self.lifecycle:
            self.task = asyncio.current_task()
        backoff = 0.25
        try:
            while not self.stop_event.is_set():
                connection = None
                connected_at = None
                try:
                    connection = await self.hub.relay.open_events(self.project, self.spec)
                    with self.lifecycle:
                        self.connection = connection
                        if self.stop_event.is_set():
                            connection.close()
                            return
                    with self.hub.lock:
                        self.publish("snapshot", {"project": self.project, "reload": True, "reason": "connected"}, control=True)
                    connected_at = self.hub.clock()
                    log_operation("app-events", "App event stream connected.", self.hub.relay.paths, project=self.project)
                    parser = EventParser(self.spec["max_event_bytes"])
                    tokens, previous = float(self.spec["max_rate"]), self.hub.clock()
                    async for chunk in connection.chunks():
                        if self.stop_event.is_set():
                            return
                        for name, value, refusal in parser.feed(chunk):
                            dropped = None
                            with self.hub.lock:
                                now = self.hub.clock()
                                tokens = min(self.spec["max_rate"], tokens + max(0, now - previous) * self.spec["max_rate"])
                                previous = now
                                if refusal or tokens < 1:
                                    dropped = self.drop()
                                else:
                                    tokens -= 1
                                    self.publish(name, value)
                            self.log_drops(dropped)
                        # Yield the shared loop, bounding a hostile provider's
                        # parse throughput without one thread per provider.
                        await asyncio.sleep(len(chunk) / (2 * 1024**2))
                except Exception:
                    if not self.stop_event.is_set():
                        log_warning("app-events", "App event stream ended; retrying with backoff. Check the declared listener and signing keys.",
                                    self.hub.relay.paths, project=self.project)
                finally:
                    if connection is not None:
                        connection.close()
                        log_operation("app-events", "App event connection ended.", self.hub.relay.paths, project=self.project)
                    with self.lifecycle:
                        self.connection = None
                if connected_at is not None and self.hub.clock() - connected_at >= HEALTHY_SECONDS:
                    backoff = 0.25
                await asyncio.sleep(backoff)
                backoff = min(30, backoff * 2)
        finally:
            with self.lifecycle:
                self.running = False
                with self.hub.lock:
                    restart = bool(self.subscribers) and not self.hub.closed
            log_operation("app-events", "App event stream closed.", self.hub.relay.paths, project=self.project)
            if restart:
                self.start()


class Subscription:
    def __init__(self, hub, allowed, after):
        self.hub, self.allowed, self.after = hub, allowed, after
        self.projects, self.markers, self.started = set(), set(), False
        self.ready, self.closed = threading.Event(), False
        self.next_due = float("inf")
        try:
            self.refresh()
        except BaseException:
            self.close()
            raise

    def refresh(self):
        specs = self.hub.relay.event_specs(self.allowed())
        added = specs.keys() - self.projects
        self.hub.attach(self, specs)
        if self.started or self.after is None:
            self.markers.update(added)
        self.started = True
        self.ready.set()

    def poll(self):
        if self.closed or not self.ready.is_set() and self.hub.clock() < self.next_due:
            return []
        # Current grants are checked before copying any candidate payload.
        allowed = self.allowed()
        if self.projects - allowed:
            self.hub.attach(self, {name: self.hub.providers[name].spec for name in self.projects & allowed})
        with self.hub.lock:
            self.ready.clear()
            now = self.hub.clock()
            result, markers, deadlines, warnings = [], [], [], []
            after = self.after
            for name in sorted(self.projects):
                provider = self.hub.providers.get(name)
                if provider is None:
                    continue
                provider.trim(now)
                warnings.append((provider, provider.flush_drops()))
                if provider.drops:
                    deadlines.append(provider.warned + 1)
                if after is None or after < provider.floor:
                    markers.append(frame(f"app.{name}.snapshot", {"project": name, "reload": True, "reason": "resume_unavailable"}))
                    continue
                if name in self.markers:
                    markers.append(frame(f"app.{name}.snapshot", {"project": name, "reload": True, "reason": "connected"}))
                result.extend((seq, raw) for seq, _, raw in provider.ring if seq > after)
            self.markers.clear()
            self.after = self.hub.sequence
            self.next_due = min(deadlines, default=float("inf"))
            output = markers + [raw for _, raw in sorted(result)]
        for provider, count in warnings:
            provider.log_drops(count)
        return output

    def close(self):
        if not self.closed:
            self.closed = True
            self.hub.detach(self)
