// Host checks for the listener move waits (AWDLListenerWidth.hpp): same-channel widening gets a short settle and
// a short gap in the data; moves between channels keep the 60 s / 30 s waits (#68).
#include <AWDLListenerWidth.hpp>
#include <cassert>
#include <cstdio>
using namespace ItlAWDL;

int main() {
    unsigned cases = 0;
    const uint64_t S = 60000000, Q = 30000000, now = 1000000000;
    // A move between channels: 60 s stable and 30 s without data, as before.
    assert(moveWait(false, now, now - 10000000, 0, S, Q) == MoveWait::Settle);
    assert(moveWait(false, now, now - S, now - 5000000, S, Q) == MoveWait::DataQuiet);
    assert(moveWait(false, now, now - S, now - Q, S, Q) == MoveWait::None);
    cases += 3;
    // Widening 44/20 -> 44/80 with AirDrop data every few seconds: the old rule never let it through.
    assert(moveWait(false, now, now - 600000000, now - 3000000, S, Q) == MoveWait::DataQuiet);
    // The widening rule: 3 s stable, then the first 2 s gap.
    assert(moveWait(true, now, now - 1000000, 0, S, Q) == MoveWait::WidenSettle);
    assert(moveWait(true, now, now - kWidenSettleUS, now - 500000, S, Q) == MoveWait::WidenQuiet);
    assert(moveWait(true, now, now - kWidenSettleUS, now - kWidenQuietUS, S, Q) == MoveWait::None);
    assert(moveWait(true, now, now - kWidenSettleUS, 0, S, Q) == MoveWait::None);
    cases += 5;
    assert(moveWaitName(MoveWait::None)[0] == 'n' && moveWaitName(MoveWait::WidenQuiet)[0] == 'w');
    ++cases;

    // 2026-12-07 boot: the router's country (DE) made macOS drop 149 for 44; the listener stayed on 149 and the
    // scheduler paused. macOS sent on awdl0 every few seconds, so the 30 s quiet never came. Replayed for 300 s with
    // a send every 4 s: the old hold never lets the move through; skipped while paused for 44, it goes at once.
    {
        uint64_t heldOld = 0, heldNew = 0;
        const uint64_t boot = now, choiceSince = boot;
        for (uint64_t t = boot; t < boot + 300000000; t += 113000) {   // coex ticks
            const uint64_t lastData = t - (t - boot) % 4000000;
            const bool oldHeld = moveWait(false, t, choiceSince, lastData, S, Q) != MoveWait::None;
            const bool newHeld = !moveForMacOS(true, 44, 44) && oldHeld;
            heldOld += oldHeld ? 113000 : 0;
            heldNew += newHeld ? 113000 : 0;
        }
        assert(heldOld >= 299000000 && heldNew == 0);
        std::printf("listener 149 -> 44 for macOS, sends every 4 s: held %llu s before, %llu s now\n",
                    (unsigned long long)(heldOld / 1000000), (unsigned long long)(heldNew / 1000000));
        // Only for macOS's own channel while paused: another choice, or no pause, keeps the waits.
        assert(!moveForMacOS(true, 149, 44) && !moveForMacOS(false, 44, 44) && !moveForMacOS(true, 0, 0));
        cases += 4;
    }

    // After a drain timeout (the 12-03 stall: a router reconnect, then a widening whose queue didn't drain, left
    // listener TX off for the boot): rebuild once the move lands or is called off untouched, never when the
    // firmware state is unknown, and only a few times per generation.
    assert(rebuildAfterDrain(true, MoveEnd::Moved, 0));
    assert(rebuildAfterDrain(true, MoveEnd::Untouched, 0));
    assert(!rebuildAfterDrain(false, MoveEnd::Moved, 0));
    assert(!rebuildAfterDrain(true, MoveEnd::PhyUncertain, 0));
    assert(!rebuildAfterDrain(true, MoveEnd::MacFailed, 0));
    assert(!rebuildAfterDrain(true, MoveEnd::PeerRemoveFailed, 0));
    assert(!rebuildAfterDrain(true, MoveEnd::ListenerChanged, 0));
    assert(rebuildAfterDrain(true, MoveEnd::Moved, kDrainRebuildsPerGeneration - 1));
    assert(!rebuildAfterDrain(true, MoveEnd::Moved, kDrainRebuildsPerGeneration));
    cases += 9;

    // Channel overlap rules (#26, #113, PR #21): any 20/40/80 MHz station in the same 80 MHz block with another
    // primary returns 1; a 160 MHz station covering the candidate's 160 MHz group returns 2; same primary at <= 80 MHz
    // or another block returns 0.
    assert(stationChannelOverlap(false, 157, false, 149) == 0);
    assert(stationChannelOverlap(true, 149, false, 149) == 0);
    assert(stationChannelOverlap(true, 44, false, 44) == 0);
    assert(stationChannelOverlap(true, 157, false, 149) == 1);
    assert(stationChannelOverlap(true, 153, false, 149) == 1);
    assert(stationChannelOverlap(true, 161, false, 149) == 1);
    assert(stationChannelOverlap(true, 36, false, 44) == 1);
    assert(stationChannelOverlap(true, 48, false, 44) == 1);
    assert(stationChannelOverlap(true, 36, false, 149) == 0);
    assert(stationChannelOverlap(true, 165, false, 149) == 0);
    assert(stationChannelOverlap(true, 6, false, 149) == 0);
    assert(stationChannelOverlap(true, 36, true, 44) == 2);
    assert(stationChannelOverlap(true, 64, true, 44) == 2);
    assert(stationChannelOverlap(true, 44, true, 44) == 2);
    assert(stationChannelOverlap(true, 36, true, 149) == 0);
    assert(stationChannelOverlap(true, 6, true, 6) == 0);
    cases += 16;

    printf("awdl_listener_width: %u cases passed\n", cases);
    return 0;
}
