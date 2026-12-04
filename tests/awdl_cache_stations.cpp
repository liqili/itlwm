// Host checks for the stations that follow macOS's peer cache (AWDLCacheStations.hpp). Bookkeeping only; no
// firmware, IO80211 or radio.
#include <AWDLCacheStations.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
using namespace ItlAWDL;

static PeerSlot slots[kMaxPeerSlots];
static void resetSlots() {
    for (auto &s : slots)
        s = PeerSlot{};
}
static void give(unsigned i, const uint8_t *mac) {
    slots[i].added = true;
    memcpy(slots[i].addr, mac, 6);
}

int main() {
    unsigned cases = 0;
    const uint8_t phone[6] = {0x06, 0x11, 0x22, 0x33, 0x44, 0x55}, pad[6] = {0x0a, 1, 2, 3, 4, 5};
    const uint8_t group[6] = {0x33, 0x33, 0, 0, 0, 1}, empty[6] = {};
    const uint64_t t = 100000000;

    // A cached peer with a station: marked cached, nothing wanted.
    {
        resetSlots();
        CacheStations c{};
        give(1, phone);
        c.cached(slots, 3, phone, t);
        assert(slots[1].macCached && !slots[1].uncachedUS && c.wanting() == 0 && c.adds == 1);
        ++cases;
    }
    // A cached peer without one: wanted, oldest first; claim() on its station add marks it and drops the want.
    {
        resetSlots();
        CacheStations c{};
        c.cached(slots, 3, pad, t + 5);
        c.cached(slots, 3, phone, t);
        assert(c.wanting() == 2);
        CacheStations::Want *w = c.next(slots, 3, t + 10);
        assert(w && !memcmp(w->addr, phone, 6));
        give(0, phone);
        c.claim(slots[0]);
        assert(slots[0].macCached && c.wanting() == 1);
        // A station added by another path (ADDBA) for a wanted peer: next() marks it and drops the want.
        give(2, pad);
        assert(!c.next(slots, 3, t + 20) && slots[2].macCached && c.wanting() == 0);
        ++cases;
    }
    // Group, empty or null addresses are ignored.
    {
        resetSlots();
        CacheStations c{};
        c.cached(slots, 3, group, t);
        c.cached(slots, 3, empty, t);
        c.cached(slots, 3, nullptr, t);
        c.uncached(slots, 3, group, t);
        assert(c.wanting() == 0 && c.adds == 0 && c.deletes == 0);
        ++cases;
    }
    // Wants expire after their lifetime; a full table drops the oldest.
    {
        resetSlots();
        CacheStations c{};
        c.cached(slots, 3, phone, t);
        assert(!c.next(slots, 3, t + CacheStations::kWantLifetimeUS + 1) && c.wantsExpired == 1);
        for (unsigned i = 0; i < CacheStations::kWants + 1; ++i) {
            uint8_t m[6] = {0x06, 0, 0, 0, 0, uint8_t(i + 1)};
            c.cached(slots, 3, m, t + i);
        }
        assert(c.wanting() == CacheStations::kWants);
        const uint8_t first[6] = {0x06, 0, 0, 0, 0, 1}, second[6] = {0x06, 0, 0, 0, 0, 2};
        assert(!c.findWant(first) && c.findWant(second));
        ++cases;
    }
    // Delete: due only after the grace, with no data since; data after the delete cancels it.
    {
        resetSlots();
        CacheStations c{};
        give(0, phone);
        c.cached(slots, 1, phone, t);
        slots[0].dataRxUS = t + 1000;
        c.uncached(slots, 1, phone, t + 2000);
        assert(!slots[0].macCached && slots[0].uncachedUS == t + 2000);
        assert(!c.removalDue(slots[0], t + 2000 + CacheStations::kGraceUS - 1));
        assert(c.removalDue(slots[0], t + 2000 + CacheStations::kGraceUS));
        // A second delete doesn't restart the grace.
        c.uncached(slots, 1, phone, t + 3000);
        assert(slots[0].uncachedUS == t + 2000);
        slots[0].dataTxUS = t + 4000;
        assert(!c.removalDue(slots[0], t + 2000 + CacheStations::kGraceUS) && !slots[0].uncachedUS && c.cancels == 1);
        ++cases;
    }
    // Delete then add again: cancelled, cached again.
    {
        resetSlots();
        CacheStations c{};
        give(0, phone);
        c.uncached(slots, 1, phone, t);
        c.cached(slots, 1, phone, t + 100);
        assert(slots[0].macCached && !slots[0].uncachedUS && c.cancels == 1);
        assert(!c.removalDue(slots[0], t + CacheStations::kGraceUS * 2));
        ++cases;
    }
    // Delete of a peer without a station drops its want; delete of an unknown peer changes nothing else.
    {
        resetSlots();
        CacheStations c{};
        c.cached(slots, 3, phone, t);
        c.uncached(slots, 3, phone, t + 1);
        c.uncached(slots, 3, pad, t + 2);
        assert(c.wanting() == 0 && c.deletes == 2);
        for (const auto &s : slots)
            assert(!s.uncachedUS && !s.macCached);
        ++cases;
    }
    // Slots beyond the usable count aren't touched; a slot without a station is never due.
    {
        resetSlots();
        CacheStations c{};
        give(4, phone);
        c.cached(slots, 3, phone, t);
        assert(!slots[4].macCached && c.wanting() == 1);
        PeerSlot empty{};
        empty.uncachedUS = 1;
        assert(!c.removalDue(empty, t));
        ++cases;
    }
    // A slot being added (ADD_STA in flight) belongs to its peer.
    {
        resetSlots();
        CacheStations c{};
        slots[0].adding = true;
        memcpy(slots[0].addr, phone, 6);
        c.cached(slots, 1, phone, t);
        assert(slots[0].macCached && c.wanting() == 0);
        ++cases;
    }
    printf("AWDL cache stations: %u cases passed\n", cases);
    return 0;
}
