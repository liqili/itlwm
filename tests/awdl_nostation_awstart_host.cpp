// Host harness for tests/awdl_nostation_awstart.py: the real itlAWDLAwStart, itlAWDLAwEnd and itlAWDLClockState
// from ItlIwx.cpp, driven the way AirportAWDLLegacy.cpp's AW timer drives them on Ventura (end first, then start,
// next timeout clamped to 2-200 ms), with the -itlawdlnostation listener up and no scheduler. Checks the posted
// events against the clock the legacy sync frames use while the scheduler doesn't run.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <initializer_list>
#include <AWDLPeerProbe.hpp>
#include <AWDLElection.hpp>
#include <AWDLLocalSchedule.hpp>

static uint64_t simNowUS;
static uint64_t awdlUptimeUS() { return simNowUS; }

// The globals the cut functions read, as ItlIwx.cpp declares them.
static bool awdlSchedHandle, awdlSchedHandleOff, awdlSchedHandleAdded;
static int awdlSchedHandleGen = -1;
static int awdlCoexGeneration = -1;
static bool awdlSchedSp, awdlSchedSpOff;
static uint32_t awdlSchedSpStation;
static bool awdlCoexAdded, awdlCoexMultiActive, awdlCoexAddrKnown, awdlCoexStandaloneLive;
static uint32_t awdlCoexChannel, awdlCoexStandaloneAwStarts;
static uint8_t awdlCoexAddr[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
volatile uint32_t itlAWDLPlanVersion, itlAWDLSyncOn;
uint8_t itlAWDLPlanChannels[16];
static uint8_t awdlSchedPlanLast[16];
static bool awdlSchedAwStart, awdlSchedAwEnd;
static uint32_t awdlSchedAwStartServed, awdlSchedAwStartRefused, awdlSchedAwStartRepeat;
static uint32_t awdlSchedAwStartLastEaw;
static bool awdlSchedAwStartHaveLast;
static bool awdlSchedAwOpen;
static uint32_t awdlSchedAwOpenEaw;
static ItlAWDL::Clock awdlSchedAwOpenClock = ItlAWDL::ownClock();
static bool awdlSchedAwOpenOwn;
static uint64_t awdlSchedAwEndBcnSince;
static ItlAWDL::Clock awdlSchedPlanClockNow = ItlAWDL::ownClock();
static uint32_t awdlSchedAwEndServed, awdlSchedAwEndLate, awdlSchedAwEndClockMoved;
static bool awdlSchedClock;
static ItlAWDL::ElectionResult awdlSchedElectionNow;
static uint64_t awdlSchedElectionRunUS;

// DRIVER_IMPLEMENTATIONS

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { ++failures; printf("FAIL %s:%d: ", __func__, __LINE__); \
    printf(__VA_ARGS__); printf("\n"); } } while (0)

static uint32_t rd32be(const uint8_t *p) { return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]; }
static uint32_t rd32le(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16le(const uint8_t *p) { return uint16_t(p[0] | p[1] << 8); }

static void reset()
{
    awdlSchedHandle = awdlSchedHandleOff = awdlSchedHandleAdded = false;
    awdlSchedHandleGen = -1;
    awdlCoexGeneration = 3;
    awdlSchedSp = awdlSchedSpOff = false;
    awdlSchedSpStation = 0;
    awdlCoexAdded = awdlCoexMultiActive = awdlCoexAddrKnown = awdlCoexStandaloneLive = true;
    awdlCoexChannel = 149;
    awdlCoexStandaloneAwStarts = 0;
    itlAWDLPlanVersion = 0;
    itlAWDLSyncOn = 1;
    memset(itlAWDLPlanChannels, 0, sizeof(itlAWDLPlanChannels));
    memset(awdlSchedPlanLast, 0, sizeof(awdlSchedPlanLast));
    awdlSchedAwStart = awdlSchedAwEnd = true;   // -itlawstart -itlawend, as the X1C8 boots
    awdlSchedAwStartServed = awdlSchedAwStartRefused = awdlSchedAwStartRepeat = 0;
    awdlSchedAwStartHaveLast = false;
    awdlSchedAwOpen = false;
    awdlSchedAwEndBcnSince = 0;
    awdlSchedPlanClockNow = ItlAWDL::ownClock();
    awdlSchedAwEndServed = awdlSchedAwEndLate = awdlSchedAwEndClockMoved = 0;
    awdlSchedClock = false;
    memset(&awdlSchedElectionNow, 0, sizeof(awdlSchedElectionNow));
    awdlSchedElectionRunUS = 0;
}

struct Post { bool start; uint64_t at; uint8_t ev[40]; };
static Post posts[4096];
static unsigned postCount;

// AirportAWDLLegacy.cpp's AW timer tick (end, then start), with the timer firing `lateUS` after its deadline
// (negative: early). Returns the next timeout as that timer clamps it.
static uint64_t legacyTick()
{
    uint64_t next = 100000;
    uint8_t end[40], start[36];
    if (itlAWDLAwEnd(end, sizeof(end)) && postCount < 4096) {
        posts[postCount].start = false;
        posts[postCount].at = simNowUS;
        memcpy(posts[postCount++].ev, end, sizeof(end));
    }
    if (itlAWDLAwStart(start, &next) && postCount < 4096) {
        posts[postCount].start = true;
        posts[postCount].at = simNowUS;
        memcpy(posts[postCount++].ev, start, sizeof(start));
    }
    if (next < 2000)
        next = 2000;
    if (next > 200000)
        next = 200000;
    return next;
}

static uint32_t rng = 12345;
static int jitterUS()   // timer lateness: mostly 0-3 ms late, 1 in 8 ticks 1 ms early
{
    rng = rng * 1103515245u + 12345u;
    const uint32_t r = (rng >> 8) % 8000;
    return r < 1000 ? -1000 : int(r % 3000);
}

static void run(uint64_t untilUS)
{
    while (simNowUS < untilUS) {
        const uint64_t next = legacyTick();
        const int j = jitterUS();
        simNowUS += uint64_t(int64_t(next) + j > 1000 ? int64_t(next) + j : 1000);
    }
}

// The legacy sync frame at `t` while itlAWDLClockState says no (AirportAWDLLegacy.cpp: epoch 0, initial AW 0).
static bool syncAt(uint64_t t, uint16_t *counter, uint16_t *downTU)
{
    ItlAWDL::ElectionAdvert advert{};
    ItlAWDL::Clock clock = ItlAWDL::ownClock();
    const uint64_t saved = simNowUS;
    simNowUS = t;
    const bool elect = itlAWDLClockState(&advert, &clock);
    simNowUS = saved;
    if (elect)
        return false;
    ItlAWDL::SyncPrefix settings = {149, 149, 0, 0, 16, 110, 0x1800, 16, 16, 0, 3, 3, 3, 3, {}};
    memcpy(settings.master, awdlCoexAddr, 6);
    uint8_t sync[73];
    size_t length = 0;
    if (ItlAWDL::buildLocalFixedSchedule(settings, 0, t, 0, sync, sizeof(sync), &length) != ItlAWDL::BuildResult::Ready)
        return false;
    *counter = rd16le(sync + 29);
    *downTU = rd16le(sync + 1);
    return true;
}

// Every start: one per extended AW in order, at the boundary of our own clock, seq = eaw x 4, us as master and top
// master, the expected channel; every end closes the start before it, 64 TU later; the sync frames sent during the
// AW count the same AWs.
static void checkStandaloneRun(const char *name, uint64_t from, uint64_t until, uint32_t (*channelFor)(uint32_t eaw))
{
    const ItlAWDL::Clock own = ItlAWDL::ownClock();
    unsigned starts = 0, ends = 0, syncChecked = 0;
    uint32_t lastEaw = 0;
    bool haveLast = false, open = false;
    uint32_t openTs = 0;
    uint64_t worstLateUS = 0;
    for (unsigned i = 0; i < postCount; ++i) {
        const Post &p = posts[i];
        if (p.at < from || p.at >= until)
            continue;
        if (!p.start) {
            if (!starts)
                continue;   // closes a start from before the window
            ++ends;
            CHECK(open, "%s: AW end at %llu with no AW open", name, (unsigned long long)p.at);
            CHECK(rd32be(p.ev + 4) == openTs + uint32_t(ItlAWDL::kClockEawUS),
                  "%s: AW end %u, start %u", name, rd32be(p.ev + 4), openTs);
            open = false;
            continue;
        }
        ++starts;
        CHECK(!open || (i && !posts[i - 1].start), "%s: start at %llu with the last AW not closed", name,
              (unsigned long long)p.at);
        const uint32_t eaw = ItlAWDL::clockEawAt(own, p.at, nullptr);
        const uint64_t boundary = ItlAWDL::clockEawStart(own, eaw);
        if (haveLast && p.at - boundary > worstLateUS)   // the first one may start mid-AW
            worstLateUS = p.at - boundary;
        const uint16_t seq = rd16le(p.ev);
        CHECK(seq == uint16_t(eaw * 4), "%s: seq %u at eaw %u", name, seq, eaw);
        if (haveLast)
            CHECK(eaw == lastEaw + 1, "%s: eaw %u after %u (skipped or repeated)", name, eaw, lastEaw);
        haveLast = true;
        lastEaw = eaw;
        CHECK(rd32be(p.ev + 0x14) == uint32_t(boundary), "%s: start time %u, boundary %llu", name,
              rd32be(p.ev + 0x14), (unsigned long long)boundary);
        CHECK(!memcmp(p.ev + 8, awdlCoexAddr, 6) && !memcmp(p.ev + 0x0e, awdlCoexAddr, 6),
              "%s: master/top master not our address", name);
        const uint32_t ch = rd32le(p.ev + 0x1c), flags = rd32le(p.ev + 0x20);
        const uint32_t want = channelFor(eaw);
        CHECK(ch == want, "%s: eaw %u channel %u, want %u", name, eaw, ch, want);
        const uint32_t wantFlags = !want ? 0 : 0x2 | (want <= 14 ? 0x8u : 0x10u);
        CHECK(flags == wantFlags, "%s: channel %u flags 0x%x", name, ch, flags);
        CHECK(rd32le(p.ev + 0x18) == 1, "%s: version", name);
        open = true;
        openTs = rd32be(p.ev + 0x14);
        // The sync frames sent 1, 20 and 60 ms into this AW: same AW numbers, same end.
        for (uint64_t into : {1000ull, 20000ull, 60000ull}) {
            uint16_t counter = 0, down = 0;
            const uint64_t t = boundary + into;
            if (!syncAt(t, &counter, &down)) {
                CHECK(false, "%s: the sync frame at %llu uses the election clock", name, (unsigned long long)t);
                continue;
            }
            ++syncChecked;
            CHECK(counter == uint16_t(seq + into / (16 * 1024)), "%s: sync counter %u, AW start seq %u, %llu us in",
                  name, counter, seq, (unsigned long long)into);
            const uint64_t endTU = (boundary + ItlAWDL::kClockEawUS) / 1024, nowTU = t / 1024;
            CHECK(down == endTU - nowTU, "%s: sync down counter %u TU, AW ends in %llu TU", name, down,
                  (unsigned long long)(endTU - nowTU));
        }
    }
    const unsigned expected = unsigned((until - from) / ItlAWDL::kClockEawUS);
    CHECK(starts + 1 >= expected && starts <= expected + 1, "%s: %u starts in %llu ms, want about %u", name, starts,
          (unsigned long long)((until - from) / 1000), expected);
    CHECK(ends + 1 >= starts, "%s: %u ends for %u starts", name, ends, starts);
    CHECK(worstLateUS <= 4100, "%s: a start posted %llu us after its boundary", name, (unsigned long long)worstLateUS);
    printf("%s: %u AW starts, %u ends, %u sync frames compared, worst %llu us after the boundary\n", name, starts, ends,
           syncChecked, (unsigned long long)worstLateUS);
}

static uint32_t listenerChannel(uint32_t) { return 149; }
static const uint8_t kPlan[16] = {6, 149, 149, 0, 149, 149, 149, 0, 6, 149, 149, 0, 149, 149, 149, 0};
static uint32_t planChannel(uint32_t eaw) { return kPlan[eaw % 16]; }

static void caseNoPlan()
{
    reset();
    postCount = 0;
    simNowUS = 7300123;   // boot + 7.3 s, mid-AW
    run(simNowUS + 3000000);
    checkStandaloneRun("no plan", 7300123, simNowUS, listenerChannel);
    CHECK(awdlCoexStandaloneAwStarts == awdlSchedAwStartServed, "standalone counter %u, served %u",
          awdlCoexStandaloneAwStarts, awdlSchedAwStartServed);
    CHECK(awdlSchedAwStartRefused == 0, "refused %u", awdlSchedAwStartRefused);
    CHECK(itlAWDLAwStartFollowing == 0, "following");
    CHECK(awdlSchedAwEndClockMoved == 0, "AW ends counted a clock move %u times", awdlSchedAwEndClockMoved);
}

static void casePlan()
{
    reset();
    postCount = 0;
    memcpy(itlAWDLPlanChannels, kPlan, 16);
    itlAWDLPlanVersion = 2;
    simNowUS = 20000000;
    run(simNowUS + 2000000);
    checkStandaloneRun("macOS plan", 20000000, simNowUS, planChannel);
    // A plan write in progress (odd version): the listener's channel, never a torn copy.
    postCount = 0;
    itlAWDLPlanVersion = 3;
    const uint64_t from = simNowUS;
    run(simNowUS + 500000);
    checkStandaloneRun("plan being written", from, simNowUS, listenerChannel);
}

static void caseRefusals()
{
    struct { const char *name; void (*set)(); } cases[] = {
        {"listener not live", [] { awdlCoexStandaloneLive = false; }},
        {"listener removed", [] { awdlCoexAdded = false; }},
        {"macOS has AWDL off", [] { itlAWDLSyncOn = 0; }},
        {"own-channel mode off", [] { awdlCoexMultiActive = false; }},
        {"address unknown", [] { awdlCoexAddrKnown = false; }},
        {"-itlawstart off", [] { awdlSchedAwStart = false; }},
    };
    for (auto &c : cases) {
        reset();
        postCount = 0;
        c.set();
        simNowUS = 5000000;
        run(simNowUS + 500000);
        unsigned starts = 0;
        for (unsigned i = 0; i < postCount; ++i)
            starts += posts[i].start;
        CHECK(starts == 0, "%s: %u AW starts posted", c.name, starts);
        CHECK(awdlCoexStandaloneAwStarts == 0, "%s: standalone counter %u", c.name, awdlCoexStandaloneAwStarts);
    }
}

// An associated Mac with the scheduler running: unchanged by the flag (the scheduler's clock, its election's
// master, macOS's slot from the scheduler's plan), even with a stale standalone flag.
static ItlAWDL::Clock electionClock()
{
    return ItlAWDL::Clock{50000000ull + 23456, 900, ItlAWDL::kClockEawUS};   // a peer's clock: other numbers, other phase
}

static void setScheduled(bool following)
{
    awdlSchedHandle = awdlSchedHandleAdded = true;
    awdlSchedHandleGen = awdlCoexGeneration;
    awdlSchedSp = true;
    awdlSchedSpStation = 6;
    awdlSchedClock = true;
    awdlSchedPlanClockNow = electionClock();
    awdlSchedElectionNow.following = following;
    static const uint8_t sync[6] = {0x0a, 1, 2, 3, 4, 5}, master[6] = {0x0a, 9, 9, 9, 9, 9};
    memcpy(awdlSchedElectionNow.sync, sync, 6);
    memcpy(awdlSchedElectionNow.master, master, 6);
    awdlSchedElectionNow.clockValid = true;
    awdlSchedElectionNow.clock = electionClock();
    for (unsigned i = 0; i < 16; ++i)
        awdlSchedPlanLast[i] = i % 4 ? 149 : 6;
}

static void caseScheduledUnchanged()
{
    reset();
    awdlCoexStandaloneLive = false;
    setScheduled(true);
    postCount = 0;
    simNowUS = 60000000;
    run(simNowUS + 1000000);
    unsigned starts = 0;
    for (unsigned i = 0; i < postCount; ++i) {
        if (!posts[i].start)
            continue;
        ++starts;
        const Post &p = posts[i];
        const uint32_t eaw = ItlAWDL::clockEawAt(electionClock(), p.at, nullptr);
        CHECK(rd16le(p.ev) == uint16_t(eaw * 4), "scheduled: seq on the election clock");
        CHECK(rd32be(p.ev + 0x14) == uint32_t(ItlAWDL::clockEawStart(electionClock(), eaw)), "scheduled: start time");
        CHECK(!memcmp(p.ev + 8, awdlSchedElectionNow.sync, 6), "scheduled: master is the sync peer");
        CHECK(!memcmp(p.ev + 0x0e, awdlSchedElectionNow.master, 6), "scheduled: top master is the election root");
        CHECK(rd32le(p.ev + 0x1c) == awdlSchedPlanLast[eaw % 16], "scheduled: channel from the scheduler's plan");
    }
    CHECK(starts >= 14, "scheduled: %u starts in 1 s", starts);
    CHECK(itlAWDLAwStartFollowing == 1, "scheduled: following");
    CHECK(awdlCoexStandaloneAwStarts == 0, "scheduled: counted as standalone");
    // The scheduler wins over a standalone flag that hasn't been cleared yet.
    awdlCoexStandaloneLive = true;
    const unsigned before = postCount;
    run(simNowUS + 300000);
    CHECK(awdlCoexStandaloneAwStarts == 0, "scheduled + stale standalone flag: %u standalone starts",
          awdlCoexStandaloneAwStarts);
    for (unsigned i = before; i < postCount; ++i)
        if (posts[i].start)
            CHECK(!memcmp(posts[i].ev + 8, awdlSchedElectionNow.sync, 6), "scheduled + stale flag: master");
}

// Leaving a network: the scheduler stops (station channel 0 first, then its session), the standalone listener comes
// up a few coex ticks later. Then joining again. How long macOS goes without an AW start each way, and whether the
// sync frames and AW starts ever disagree on the clock while both are sent.
static void caseLeaveAndJoin()
{
    reset();
    awdlCoexStandaloneLive = false;
    setScheduled(false);
    awdlSchedElectionRunUS = 1;
    postCount = 0;
    simNowUS = 90000000;
    for (uint64_t stop = simNowUS + 1000000; simNowUS < stop;) {
        awdlSchedElectionRunUS = simNowUS;   // the election runs every tick while scheduled
        run(simNowUS + 10000);
    }
    // Leave: iwx_newstate_task removes the station's listener, and the scheduler's handle with it (the handle leaves
    // with the listener's binding). The scheduler's tick returns early from then on without clearing its station
    // channel or plan clock, and the last election stays recent for a second.
    const uint64_t leaveAt = simNowUS;
    awdlSchedHandleAdded = false;
    awdlCoexAdded = false;
    run(simNowUS + 113000);              // the coex task's next tick adds the standalone listener
    awdlCoexAdded = true;
    awdlCoexStandaloneLive = true;
    const uint64_t standaloneAt = simNowUS;
    run(simNowUS + 2000000);
    uint64_t firstOwn = 0, lastScheduled = 0;
    for (unsigned i = 0; i < postCount; ++i) {
        if (!posts[i].start)
            continue;
        if (posts[i].at < leaveAt)
            lastScheduled = posts[i].at;
        else if (!firstOwn)
            firstOwn = posts[i].at;
    }
    CHECK(firstOwn >= standaloneAt, "leave: an AW start before the standalone listener was up");
    CHECK(firstOwn && firstOwn - standaloneAt <= ItlAWDL::kClockEawUS + 4100, "leave: first own AW start %llu us "
          "after the listener", (unsigned long long)(firstOwn - standaloneAt));
    // The sync frames switch to our own clock when the election is 1 s old (itlAWDLClockState); AW starts switch as
    // soon as the listener is live. The window where both are sent on different clocks:
    uint64_t mismatchUS = 0;
    for (unsigned i = 0; i < postCount; ++i) {
        if (!posts[i].start || posts[i].at < standaloneAt)
            continue;
        uint16_t counter = 0, down = 0;
        if (!syncAt(posts[i].at + 1000, &counter, &down))
            mismatchUS = posts[i].at + 1000 - standaloneAt;
    }
    CHECK(mismatchUS == 0, "leave: sync frames on the old election clock %llu ms after the standalone listener's "
          "AW starts began on our own", (unsigned long long)(mismatchUS / 1000));
    checkStandaloneRun("after leaving", standaloneAt, simNowUS, listenerChannel);
    printf("leave: last scheduled AW start %llu ms before leaving, first own %llu ms after it (listener up %llu ms "
           "after it); sync frames on the old election clock for %llu ms after the listener came up\n",
           (unsigned long long)((leaveAt - lastScheduled) / 1000), (unsigned long long)((firstOwn - leaveAt) / 1000),
           (unsigned long long)((standaloneAt - leaveAt) / 1000), (unsigned long long)(mismatchUS / 1000));
    CHECK(awdlSchedAwEndClockMoved == 0, "leave: AW ends counted a clock move %u times", awdlSchedAwEndClockMoved);

    // Join: the standalone listener goes before auth; the scheduler starts after its settle and start delays.
    postCount = 0;
    const uint64_t joinAt = simNowUS;
    awdlCoexStandaloneLive = false;
    awdlCoexAdded = false;
    run(simNowUS + 500000);              // auth, assoc, RUN; the station's listener is added
    awdlCoexAdded = true;
    run(simNowUS + 6000000);             // settle 3 s + start delay 3 s
    setScheduled(false);
    awdlSchedElectionRunUS = simNowUS;
    const uint64_t schedAt = simNowUS;
    run(simNowUS + 500000);
    unsigned during = 0, after = 0;
    for (unsigned i = 0; i < postCount; ++i) {
        if (!posts[i].start)
            continue;
        if (posts[i].at < schedAt)
            ++during;
        else
            ++after;
    }
    CHECK(during == 0, "join: %u AW starts while neither the standalone listener nor the scheduler ran", during);
    CHECK(after >= 6, "join: %u AW starts once scheduled", after);
    printf("join: no AW starts for %llu ms (station joining, scheduler not started yet), as without the flag\n",
           (unsigned long long)((schedAt - joinAt) / 1000));
}

int main()
{
    caseNoPlan();
    casePlan();
    caseRefusals();
    caseScheduledUnchanged();
    caseLeaveAndJoin();
    if (failures) {
        printf("%d failures\n", failures);
        return 1;
    }
    printf("OK\n");
    return 0;
}
