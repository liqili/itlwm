#!/usr/bin/env python3
"""How long after boot (or after Wi-Fi comes back) Ventura 13.7.8 can see AirDrop peers through the ventura kext,
compared with a Mac whose Wi-Fi chip is Apple's. A timing model, not a run of the driver.

Why this matters on 13.7.8 only: IO80211AWDLPeerManager stores the sync role from the chip's availability-window
start (event 41) and drops every received AWDL action frame, with no log, while it is 0
(AirportAWDLLegacy.cpp, -itlawstart). So until the driver posts its first AW start, macOS adds no peer: the iPhone
isn't "Posted" to wifip2pd, its data is "Peer not found", and AirDrop can't list or reach it. Sonoma and later don't
gate on it. A real Mac's chip posts AW starts as soon as macOS turns AWDL on.

The driver posts an AW start only while its scheduler runs (ItlIwx.cpp, itlAWDLAwStart: `scheduled`, and a station
channel). The scheduler starts (awdlSchedSpTick) only when all of these hold, each read from the source below:
  - the listener is up on its own channel and the Mac is joined to a Wi-Fi network (`!stationChannel` returns early);
  - macOS's AirDrop channel is the listener's, or the listener's substitutes for it (otherwise "paused");
  - the settle rule (-itlschedsafe): AWDL sync on for kAwdlSchedSettleUS, macOS's plan received, no listener move
    in the last kAwdlSchedSettleUS;
  - the start delay (itlschedstartdelay, default 3 s), counted from the first tick with a station channel;
  - its tick (the coex task, every kAwdlCoexTxPeriodMS when idle), then the AW-start timer's next poll.
After a firmware generation change in which it had run (a join, Wi-Fi off/on, a crash), it starts over: settle and
the start delay again.

What the model takes from the code: those constants and rules (checked against the source at each run, so a change
there fails here). What it assumes, printed with the results: when macOS turns AWDL on and joins Wi-Fi after boot,
when the iPhone opens AirDrop, how often the listener hears one of the iPhone's frames, and that everything above the
driver (BLE, wifip2pd, mDNS, sharingd) takes the same time as on a real Mac. So the numbers it gives are the delay
the driver adds over a real Mac, not the total time the iPhone takes.

usage: python3 tests/awdl_legacy_startup_model.py [--runs N] [--seed S]
"""
import argparse
import random
import re
import statistics
from pathlib import Path

root = Path(__file__).resolve().parents[1]
hal = (root / 'itlwm/hal_iwx/ItlIwx.cpp').read_text()
legacy = (root / 'AirportItlwm/AirportAWDLLegacy.cpp').read_text()


def const_us(name):
    m = re.search(r'\b%s\s*=\s*(\d+)ULL' % name, hal)
    assert m, 'ItlIwx.cpp: %s not found; update the model' % name
    return int(m.group(1))


def body(text, start, end):
    a = text.index(start)
    return text[a:text.index(end, a)]


# ---- The driver's rules, from the source.
SETTLE = const_us('kAwdlSchedSettleUS') / 1e6
m = re.search(r'delayS\) \* 1000000ULL : (\d+)ULL;', hal)
assert m, 'ItlIwx.cpp: the default itlschedstartdelay changed shape; update the model'
START_DELAY = int(m.group(1)) / 1e6
m = re.search(r'constexpr uint32_t kAwdlCoexTxPeriodMS = (\d+);', hal)
assert m
TICK = int(m.group(1)) / 1e3
MOVE_SETTLE = const_us('kAwdlCoexMoveSettleUS') / 1e6
MOVE_QUIET = const_us('kAwdlCoexMoveQuietUS') / 1e6

aw_start = body(hal, 'bool itlAWDLAwStart(uint8_t *out, uint64_t *nextInUS)', '\n}\n')
for gate in ('!scheduled', '!itlAWDLSyncOn', '!awdlSchedSpStation', '*nextInUS = 100000;'):
    assert gate in aw_start, 'itlAWDLAwStart no longer has %r; update the model' % gate
tick = body(hal, 'awdlSchedSpTick(struct iwx_softc *sc)\n{', '\n}\n')
for gate in ('!stationChannel', 'kAwdlSchedSettleUS', 'awdlSchedSpNextUS = now + awdlSchedStartDelayUS',
             'const bool pause = awdlSchedMacChan && want && want != awdlCoexChannel && !substituted',
             'awdlSchedSpNextUS = 0;', 'awdlSchedSettledAtUS = 0;'):
    assert gate in tick, 'awdlSchedSpTick no longer has %r; update the model' % gate
# -itlawdlnostation: with no station, the coex task adds the listener on its own and AW starts follow its own clock.
for gate in ('const bool standalone = !scheduled && awdlCoexStandaloneLive && awdlCoexAdded;',
             '!(scheduled || standalone)', 'standalone ? ItlAWDL::ownClock() : awdlSchedPlanClockNow'):
    assert gate in aw_start, 'itlAWDLAwStart no longer has %r; update the model' % gate
assert 'awdlCoexNoStation && awdlCoexProbe && awdlCoexWant && up && ic->ic_state <= IEEE80211_S_SCAN' in hal
fire = body(legacy, 'static void itlLegacyAwFire(', '\n}\n')
assert 'uint64_t next = 100000;' in fire and 'if (next < 2000)' in fire
AW_POLL = 0.1                      # the AW-start timer's poll while refused (itlAWDLAwStart's 100000 us)
FIRST_TIMER = 0.1                  # setTimeoutMS(100) at the first watchdog tick
assert 'gLegacyAwTimer->setTimeoutMS(100);' in legacy
m = re.search(r'#define kWatchDogTimerPeriod (\d+)', (root / 'AirportItlwm/AirportItlwm.hpp').read_text())
WATCHDOG = int(m.group(1)) / 1e3


def next_tick(t, period, phase):
    """The first tick of a periodic source (period, phase) at or after t."""
    if t <= phase:
        return phase
    n = -(-(t - phase) // period)
    return phase + n * period


class Driver:
    """When the ventura kext posts its first AW start in one window of AWDL being on, and the gaps after it."""

    def __init__(self, rng):
        self.rng = rng
        self.tick_phase = rng.uniform(0, TICK)
        self.poll_phase = rng.uniform(0, AW_POLL)

    def first_aw_start(self, awdl_on, joined, plan_at, last_move, channel_ok, gen_start):
        """The time of the first AW start, or None if the scheduler can't start.

        awdl_on: macOS turned AWDL sync on. joined: the station has a channel (None: never). plan_at: macOS's plan
        reached the driver. last_move: the listener's last channel move. channel_ok: when macOS's channel and the
        listener's agree (None: never). gen_start: the start of this firmware generation (a join or Wi-Fi off/on)."""
        if joined is None or channel_ok is None:
            return None
        listener = awdl_on + TICK                    # the listener is added by the coex task once AWDL is on
        station_ready = max(joined, listener, gen_start)
        first_station_tick = next_tick(station_ready, TICK, self.tick_phase)
        delay_done = first_station_tick + START_DELAY
        settled = max(awdl_on + SETTLE, plan_at, last_move + SETTLE)
        ready = max(delay_done, settled, channel_ok)
        start = next_tick(ready, TICK, self.tick_phase)
        start += self.rng.uniform(0.02, 0.15)        # the handle's context add and its first session (why 8)
        return next_tick(start, AW_POLL, self.poll_phase)


def native_first_aw_start(awdl_on, rng):
    """A real Mac: the chip posts AW starts once AWDL is on, every extended AW (~65 ms)."""
    return awdl_on + rng.uniform(0.0, 0.066)


def first_heard(after, rng, hear_p, frame_every=0.11):
    """The first of the iPhone's AWDL frames the listener hears at or after `after` (its frames come every ~110 ms;
    the listener is on the iPhone's channel for a fraction hear_p of them)."""
    t = after + rng.uniform(0, frame_every)
    while rng.random() > hear_p:
        t += frame_every
    return t


SCENARIOS = {
    # name: (description, function rng -> dict of the macOS side's times, in s after the kext loads)
    'cold boot, Wi-Fi joins first': (
        'Wi-Fi joins 6-15 s after the kext loads, before login; AWDL on 2-10 s after the join, when sharingd starts',
        lambda r: (lambda j: dict(joined=j, awdl_on=j + r.uniform(2, 10)))(r.uniform(6, 15))),
    'cold boot, AWDL first': (
        'AWDL on 5-12 s after the kext loads; Wi-Fi joins 0-8 s after that (a slow DHCP or a hidden network)',
        lambda r: (lambda a: dict(awdl_on=a, joined=a + r.uniform(0, 8)))(r.uniform(5, 12))),
    'cold boot, router country moves the listener': (
        'as "Wi-Fi joins first", but the join changes the country (router advertises DE): macOS moves AirDrop from '
        '149 to 44 at the join, and the listener follows at its next tick (149 unusable in DE, so no 60 s settle)',
        lambda r: (lambda j: dict(joined=j, awdl_on=j - r.uniform(0, 3), country_move=True))(r.uniform(6, 15))),
    'Wi-Fi off and on': (
        'the menu-bar toggle: a new firmware generation, the station rejoins 2-5 s later, AWDL sync back 0.5-2 s '
        'after Wi-Fi is on',
        lambda r: dict(gen_start=0.0, joined=r.uniform(2, 5), awdl_on=r.uniform(0.5, 2))),
    'firmware restart while running': (
        'a firmware fault: new generation at 0, the station is back 1-3 s later, AWDL sync stays on',
        lambda r: dict(gen_start=0.0, joined=r.uniform(1, 3), awdl_on=-60.0, restart=True)),
    'Mac idle, AWDL off then on': (
        'the scheduler already ran this generation; macOS had turned AWDL off while idle and turns it on again when '
        'the iPhone asks (-itlschedawdloff: the scheduler idles, AW starts resume at the next poll)',
        lambda r: dict(gen_start=-600.0, joined=-590.0, awdl_on=0.0, running=True)),
    'no Wi-Fi network': (
        'AWDL on, never joined (away from home, or Wi-Fi on with no known network)',
        lambda r: dict(awdl_on=r.uniform(5, 12), joined=None)),
    'no Wi-Fi network, -itlawdlnostation': (
        'as "no Wi-Fi network", with the standalone listener: the coex task adds it at its next tick once macOS has '
        'AWDL on and no scan runs (scans 0-3 s long, assumed), then AW starts follow its own clock',
        lambda r: dict(awdl_on=r.uniform(5, 12), joined=None, standalone=True, scan_left=r.uniform(0, 3) * (r.random() < 0.3))),
}


def run(name, maker, rng, runs, hear_p, open_after):
    """Returns the delays the driver adds over a real Mac, the runs that never saw a peer, the AW-start gaps after a
    fault, and the delays a driver that posts AW starts from AWDL on (without the scheduler) would add."""
    added, never, gaps, proposed = [], 0, [], []
    for _ in range(runs):
        s = maker(rng)
        awdl_on, joined = s['awdl_on'], s.get('joined')
        gen_start = s.get('gen_start', 0.0)
        plan_at = max(awdl_on, 0.0) + rng.uniform(0.2, 1.0)
        last_move = -1e9
        channel_ok = max(awdl_on, 0.0)
        if s.get('country_move'):
            # macOS replans 44 when the router's country arrives (the join); the listener moves at its next tick.
            last_move = next_tick(joined, TICK, rng.uniform(0, TICK))
            channel_ok = last_move
        if s.get('restart'):
            plan_at = 0.0
        d = Driver(rng)
        if s.get('standalone'):
            # The coex task's next tick with no scan running, the listener's add and TX station (a few firmware
            # commands), then the AW-start timer's next poll.
            listener_up = next_tick(awdl_on + s["scan_left"], TICK, d.tick_phase) + rng.uniform(0.02, 0.2)
            ours = next_tick(listener_up, AW_POLL, d.poll_phase)
        elif s.get('running'):
            # Already started: itlAWDLAwStart refuses only while sync is off, and the timer polls every 100 ms.
            ours = next_tick(awdl_on, AW_POLL, d.poll_phase)
        else:
            ours = d.first_aw_start(awdl_on, joined, plan_at, last_move, channel_ok, gen_start)
        # The variant: AW starts from the listener's own clock as soon as AWDL is on and the listener is up, whatever
        # the scheduler and the station do (not what the driver does today).
        early = next_tick(max(awdl_on, gen_start) + TICK, AW_POLL, d.poll_phase)
        native = native_first_aw_start(max(awdl_on, gen_start), rng)
        if s.get('restart'):
            # A real Mac's chip never stops; ours posts none from the fault until the scheduler is back.
            gaps.append(ours - gen_start)
            native = None
        # The iPhone opens AirDrop `open_after` s after AWDL is on (or after the event); its AWDL is up ~0.3-1 s later.
        base = max(awdl_on, gen_start)
        iphone_up = base + open_after + rng.uniform(0.3, 1.0)
        # The same iPhone frames and the same luck for all three, so the differences are the driver's alone.
        heard = rng.random()

        def seen(after):
            return first_heard(after, random.Random(heard), hear_p)
        seen_native = seen(max(iphone_up, native if native is not None else iphone_up))
        proposed.append(seen(max(iphone_up, early)) - seen_native)
        if ours is None:
            never += 1
            continue
        added.append(seen(max(iphone_up, ours)) - seen_native)
    return added, never, gaps, proposed


def describe(values):
    if not values:
        return 'n/a'
    q = statistics.quantiles(values, n=20)
    return 'median %.1f s, 90%% %.1f s, max %.1f s' % (statistics.median(values), q[17], max(values))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--runs', type=int, default=20000)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--hear', type=float, default=0.5,
                        help="fraction of the iPhone's frames the listener is on-channel for (assumed)")
    args = parser.parse_args()
    rng = random.Random(args.seed)
    print('Driver rules read from the source: settle %.1f s, start delay %.1f s, scheduler tick %.0f ms, AW-start '
          'poll %.0f ms, watchdog %.1f s; listener moves between two usable channels wait %.0f s (+%.0f s quiet)'
          % (SETTLE, START_DELAY, TICK * 1e3, AW_POLL * 1e3, WATCHDOG, MOVE_SETTLE, MOVE_QUIET))
    print('Assumed: listener hears %.0f%% of the iPhone\'s frames; Apple\'s stack above the driver takes the same '
          'time as on a real Mac, so only the added delay is shown.\n' % (args.hear * 100))
    for open_after, label in ((0.0, 'iPhone opens AirDrop as soon as AWDL is on'),
                              (10.0, 'iPhone opens AirDrop 10 s later')):
        print('== %s' % label)
        for name, (text, maker) in SCENARIOS.items():
            added, never, gaps, proposed = run(name, maker, rng, args.runs, args.hear, open_after)
            print('%-46s today: %s%s' % (
                name, describe(added),
                '; never sees a peer in %d of %d runs' % (never, args.runs) if never else ''))
            print('%-46s AW start from AWDL on: %s' % ('', describe(proposed)))
            if gaps:
                print('%-46s no AW start for %s after the fault (a real Mac: none)' % ('', describe(gaps)))
        print()
    print('Scenarios (the macOS side is assumed):')
    for name, (text, _) in SCENARIOS.items():
        print('  %s: %s' % (name, text))


if __name__ == '__main__':
    main()
