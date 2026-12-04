// Host checks for the peer cache requests and indications (AWDLPeerCache.hpp). No IO80211 or radio.
#include <AWDLPeerCache.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
using namespace ItlAWDL;

int main() {
    unsigned cases = 0;
    const uint8_t phone[6] = {0x06, 0x11, 0x22, 0x33, 0x44, 0x55}, mac2[6] = {0x02, 1, 2, 3, 4, 5};
    const uint8_t group[6] = {0x33, 0x33, 0, 0, 0, 1}, empty[6] = {};
    uint8_t out[PeerCacheRequests::kPeers][6];

    // A data peer is asked for at once, then not again within a second, then again after it.
    {
        static PeerCacheRequests c{};
        const DataPeer peers[1] = {{{0x06, 0x11, 0x22, 0x33, 0x44, 0x55}, 0, 0}};
        assert(c.due(peers, 1, 5000000, out, 12) == 1 && !memcmp(out[0], phone, 6));
        assert(c.due(peers, 1, 5400000, out, 12) == 0);
        assert(c.due(peers, 1, 6000000, out, 12) == 1);
        assert(c.asks == 2);
        ++cases;
    }

    // Once IO80211 says the peer was cached already, it isn't asked for again.
    {
        static PeerCacheRequests c{};
        const DataPeer peers[1] = {{{0x06, 0x11, 0x22, 0x33, 0x44, 0x55}, 0, 0}};
        assert(c.due(peers, 1, 1000000, out, 12) == 1);
        c.answered(phone, 0);   // not cached before this call (IO80211 sent its add)
        assert(c.due(peers, 1, 2000000, out, 12) == 1);
        c.answered(phone, 1);
        assert(c.alreadyCached == 1);
        assert(c.due(peers, 1, 9000000, out, 12) == 0);
        ++cases;
    }

    // An add request queues add indication 1 with the request's version and peer; posting it marks the peer cached.
    {
        static PeerCacheRequests c{};
        const DataPeer peers[1] = {{{0x06, 0x11, 0x22, 0x33, 0x44, 0x55}, 0, 0}};
        assert(c.due(peers, 1, 1000000, out, 12) == 1);
        assert(c.requested(PeerCacheRequests::kOpAdd, 7, phone));
        PeerCacheRequests::Indication in;
        assert(c.next(&in) && in.opcode == PeerCacheRequests::kOpAddIndication && in.version == 7 &&
               !memcmp(in.mac, phone, 6));
        assert(!c.next(&in) && c.posted == 1);
        assert(c.due(peers, 1, 5000000, out, 12) == 0);   // cached: no more asks
        // A delete request: indication 3, and the peer is asked for again at the next tick while data flows.
        assert(c.requested(PeerCacheRequests::kOpDelete, 7, phone));
        assert(c.next(&in) && in.opcode == PeerCacheRequests::kOpDeleteIndication);
        assert(c.due(peers, 1, 5000001, out, 12) == 1);
        // An update (opcode 6) completes like an add, with indication 1, and leaves the peer cached.
        assert(c.requested(PeerCacheRequests::kOpUpdate, 7, phone));
        assert(c.next(&in) && in.opcode == PeerCacheRequests::kOpAddIndication && !memcmp(in.mac, phone, 6));
        assert(c.due(peers, 1, 9000000, out, 12) == 0);
        ++cases;
    }

    // The maximum peer cache size answered to IO80211: the usable slots, at least 1, at most its 8.
    {
        assert(PeerCacheRequests::cacheMaximum(0) == 1 && PeerCacheRequests::cacheMaximum(1) == 1);
        assert(PeerCacheRequests::cacheMaximum(5) == 5 && PeerCacheRequests::cacheMaximum(8) == 8);
        assert(PeerCacheRequests::cacheMaximum(11) == 8 && PeerCacheRequests::cacheMaximum(12) == 8);
        ++cases;
    }

    // Indications are not queued for anything but add and delete, nor without a peer; the 464-byte control buffer
    // has version, opcode and address where IO80211 reads them, and zeros elsewhere.
    {
        static PeerCacheRequests c{};
        assert(!c.requested(PeerCacheRequests::kOpAddIndication, 1, phone));
        assert(!c.requested(PeerCacheRequests::kOpDeleteIndication, 1, phone));
        assert(!c.requested(9, 1, phone) && !c.requested(PeerCacheRequests::kOpAdd, 1, nullptr));
        assert(c.head == c.tail);
        assert(c.requested(PeerCacheRequests::kOpDelete, 1, mac2));
        PeerCacheRequests::Indication in;
        assert(c.next(&in));
        uint8_t control[PeerCacheRequests::kControlBytes];
        memset(control, 0xaa, sizeof(control));
        PeerCacheRequests::control(in, control);
        uint32_t version, opcode;
        memcpy(&version, control, 4);
        memcpy(&opcode, control + 4, 4);
        assert(sizeof(control) == 464 && version == 1 && opcode == 3 && !memcmp(control + 8, mac2, 6));
        for (size_t i = 14; i < sizeof(control); ++i)
            assert(control[i] == 0);
        ++cases;
    }

    // A full queue loses the newest indication and counts it; the order of the others is kept.
    {
        static PeerCacheRequests c{};
        for (unsigned i = 0; i < PeerCacheRequests::kIndications; ++i)
            assert(c.requested(PeerCacheRequests::kOpAdd, i, phone));
        assert(!c.requested(PeerCacheRequests::kOpAdd, 99, phone) && c.dropped == 1);
        PeerCacheRequests::Indication in;
        for (unsigned i = 0; i < PeerCacheRequests::kIndications; ++i)
            assert(c.next(&in) && in.version == i);
        assert(!c.next(&in));
        ++cases;
    }

    // Group and empty addresses are never asked for; a peer that stops sending is forgotten and, when it comes back,
    // is asked for again even if it was cached (IO80211 answers "already cached" then).
    {
        static PeerCacheRequests c{};
        DataPeer peers[3] = {};
        memcpy(peers[0].addr, group, 6);
        memcpy(peers[1].addr, empty, 6);
        memcpy(peers[2].addr, phone, 6);
        assert(c.due(peers, 3, 1000000, out, 12) == 1 && !memcmp(out[0], phone, 6));
        c.answered(phone, 1);
        assert(c.due(peers, 0, 2000000, out, 12) == 0 && c.forgotten == 1 && !c.find(phone));
        assert(c.due(peers + 2, 1, 3000000, out, 12) == 1);
        ++cases;
    }

    // At most `max` asks per tick; the rest wait for the next one. More peers than slots never overrun.
    {
        static PeerCacheRequests c{};
        DataPeer peers[20] = {};
        for (unsigned i = 0; i < 20; ++i) {
            memcpy(peers[i].addr, mac2, 6);
            peers[i].addr[5] = uint8_t(i + 10);
        }
        assert(c.due(peers, 3, 1000000, out, 2) == 2);
        assert(c.due(peers, 3, 1000001, out, 2) == 1 && !memcmp(out[0], peers[2].addr, 6));
        assert(c.due(peers, 20, 3000000, out, 12) == 12);   // the 12 slots, no more
        ++cases;
    }

    // A full queue: full() says so before the 17th request, that request is refused and counted as lost, and
    // posting one indication makes room again.
    {
        static PeerCacheRequests c{};
        for (unsigned i = 0; i < PeerCacheRequests::kIndications; ++i) {
            assert(!c.full());
            assert(c.requested(PeerCacheRequests::kOpAdd, 1, phone));
        }
        assert(c.full());
        assert(!c.requested(PeerCacheRequests::kOpAdd, 1, mac2) && c.dropped == 1);
        PeerCacheRequests::Indication in;
        assert(c.next(&in) && !c.full());
        assert(c.requested(PeerCacheRequests::kOpDelete, 1, mac2) && c.full());
        ++cases;
    }

    // Activity times: each given once, again only when newer; none for an untracked peer or one with no data yet.
    {
        static PeerCacheRequests c{};
        DataPeer d = {{0x06, 0x11, 0x22, 0x33, 0x44, 0x55}, 0, 0};
        uint64_t rx = 9, tx = 9;
        assert(!c.activity(d, &rx, &tx) && rx == 0 && tx == 0);   // not seen by due() yet
        assert(c.due(&d, 1, 1000000, out, 12) == 1);
        assert(!c.activity(d, &rx, &tx));   // tracked, no data either way
        d.rxUS = 900000;
        d.txUS = 950000;
        assert(c.activity(d, &rx, &tx) && rx == 900000 && tx == 950000);
        assert(!c.activity(d, &rx, &tx) && rx == 0 && tx == 0);   // nothing newer
        d.rxUS = 1200000;
        assert(c.activity(d, &rx, &tx) && rx == 1200000 && tx == 0);
        d.txUS = 800000;   // older than what was given: not given again
        assert(!c.activity(d, &rx, &tx));
        assert(c.rxGiven == 2 && c.txGiven == 1);
        // Forgotten and seen again: given afresh.
        assert(c.due(&d, 0, 3000000, out, 12) == 0 && !c.find(d.addr));
        assert(c.due(&d, 1, 4000000, out, 12) == 1);
        assert(c.activity(d, &rx, &tx) && rx == 1200000 && tx == 800000);
        ++cases;
    }

    // The data peers list: a peer with a station comes first, one without is added after it, a peer in both keeps
    // the newer times, and nothing is added past `max`.
    {
        DataPeer list[2] = {};
        unsigned n = addDataPeer(list, 0, 2, phone, 100, 0);
        assert(n == 1 && !memcmp(list[0].addr, phone, 6) && list[0].rxUS == 100);
        n = addDataPeer(list, n, 2, mac2, 0, 300);
        assert(n == 2 && !memcmp(list[1].addr, mac2, 6) && list[1].txUS == 300);
        n = addDataPeer(list, n, 2, phone, 50, 200);   // already listed: older rx kept as 100, newer tx taken
        assert(n == 2 && list[0].rxUS == 100 && list[0].txUS == 200);
        const uint8_t third[6] = {0x0a, 9, 9, 9, 9, 9};
        assert(addDataPeer(list, n, 2, third, 1, 1) == 2);
        ++cases;
    }

    // Recent data: either direction within the window counts; none, too old, or a time after now does not.
    {
        assert(recentData(1000000, 0, 2500000, 2000000));
        assert(recentData(0, 1000000, 3000000, 2000000));
        assert(!recentData(0, 0, 3000000, 2000000));
        assert(!recentData(500000, 900000, 3000000, 2000000));
        assert(!recentData(4000000, 0, 3000000, 2000000));
        ++cases;
    }

    printf("AWDL peer cache: %u cases passed (host only)\n", cases);
    return 0;
}
