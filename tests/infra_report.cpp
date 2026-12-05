// Host checks for ItlInfraReport.hpp: the traffic class to access category mapping, the sync role posts (event 46)
// and the roam result (event 80). Bookkeeping only; no IO80211 or radio.
#include <ItlInfraReport.hpp>
#include <cassert>
#include <cstdio>
using namespace ItlInfra;

int main()
{
    unsigned cases = 0;
    // mbuf traffic classes BE 0, BK 1, VI 2, VO 3 are IO80211's categories; anything else is BE.
    assert(acForTrafficClass(0) == 0 && acForTrafficClass(1) == 1 && acForTrafficClass(2) == 2 &&
           acForTrafficClass(3) == 3 && acForTrafficClass(4) == 0 && acForTrafficClass(0xffffffffu) == 0);
    ++cases;

    // Role: posted once per change, again after AWDL comes back, never while inactive.
    {
        SyncRole r;
        assert(r.update(false, true) == 0);
        assert(r.update(true, false) == SyncRole::kMaster);
        assert(r.update(true, false) == 0);
        assert(r.update(true, true) == SyncRole::kSlave);
        assert(r.update(true, true) == 0);
        assert(r.update(false, true) == 0 && r.posted == 0);
        assert(r.update(true, true) == SyncRole::kSlave);
        assert(r.posts == 3);
        ++cases;
    }

    const uint8_t oldAp[6] = {2, 0, 0, 0, 0, 1}, newAp[6] = {2, 0, 0, 0, 0, 2}, other[6] = {2, 0, 0, 0, 0, 3};
    const uint64_t t = 50000000;
    uint32_t status = 123;
    // No roam yet: nothing to post.
    {
        Roam r;
        assert(!r.update(0, nullptr, true, oldAp, false, t, &status) && status == 123);
        ++cases;
    }
    // A roam finished between two checks: success at once.
    {
        Roam r;
        assert(r.update(1, newAp, true, newAp, false, t, &status) && status == 0 && r.ok == 1);
        assert(!r.update(1, newAp, true, newAp, false, t + 1000000, &status));
        ++cases;
    }
    // Still on the old access point right after the roam began: wait; then down; then up on the new one.
    {
        Roam r;
        status = 123;
        assert(!r.update(1, newAp, true, oldAp, false, t, &status) && status == 123);
        assert(!r.update(1, newAp, false, nullptr, false, t + 1000000, &status));
        assert(r.update(1, newAp, true, newAp, false, t + 2000000, &status) && status == 0);
        ++cases;
    }
    // Back to scanning: failed.
    {
        Roam r;
        assert(!r.update(1, newAp, false, nullptr, false, t, &status));
        assert(r.update(1, newAp, false, nullptr, true, t + 1000000, &status) && status == Roam::kFailed &&
               r.failed == 1);
        ++cases;
    }
    // Ended up on another access point after leaving: failed. Without leaving, it's the old one still: waits.
    {
        Roam r;
        assert(!r.update(1, newAp, true, other, false, t, &status));
        assert(!r.update(1, newAp, false, nullptr, false, t + 1, &status));
        assert(r.update(1, newAp, true, other, false, t + 2, &status) && status == Roam::kFailed);
        ++cases;
    }
    // Neither: timed out after 10 s; a new roam starts over.
    {
        Roam r;
        assert(!r.update(1, newAp, false, nullptr, false, t, &status));
        assert(!r.update(1, newAp, false, nullptr, false, t + Roam::kTimeoutUS - 1, &status));
        assert(r.update(1, newAp, false, nullptr, false, t + Roam::kTimeoutUS, &status) && status == Roam::kTimedOut);
        assert(!r.update(2, oldAp, true, newAp, false, t + Roam::kTimeoutUS + 1, &status));
        assert(r.update(2, oldAp, true, oldAp, false, t + Roam::kTimeoutUS + 2, &status) && status == 0);
        assert(r.ok == 1 && r.timedOut == 1);
        ++cases;
    }
    printf("infra report: %u cases passed\n", cases);
    return 0;
}
