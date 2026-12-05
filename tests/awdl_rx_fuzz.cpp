// A bounded, deterministic fuzz of every header parser that reads bytes a peer sent over the air (action frames,
// data frames, Block Ack frames, A-MSDUs) or macOS handed in (the master indication). Valid frames of each kind are
// mutated: bytes flipped or set to edge values, TLV lengths rewritten, frames cut short or lengthened. Each input is
// copied to the heap at exactly its length, so ASan stops a read one byte past it, and UBSan halts on undefined
// behavior. Besides memory safety, the parsers' own promises are checked: output untouched on failure, results that
// agree between parsers walking the same TLVs, and frameTlvProblem and masterIndicationWellFormed against their
// documented rules. Fixed seeds, so a failure repeats.
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <AWDLFrameParser.hpp>
#include <AWDLDataFrame.hpp>
#include <AWDLElection.hpp>
#include <AWDLPeerSchedule.hpp>
#include <AWDLObservation.hpp>
#include <AWDLRegulatory.hpp>
#include <AWDLServiceMerge.hpp>
#include <AWDLPeerProbe.hpp>
#include <AWDLBlockAck.hpp>
#include <AWDLAmsdu.hpp>
#include <AWDLFrameDump.hpp>

extern "C" const char *__ubsan_default_options() { return "halt_on_error=1:print_stacktrace=1"; }

using namespace ItlAWDL;

namespace {
uint64_t state = 0x9e3779b97f4a7c15ULL;
uint32_t next()
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return uint32_t(state >> 32);
}

const uint8_t kOwn[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
const uint8_t kPeer[6] = {0x06, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
const uint8_t kHardware[6] = {0x00, 0x1b, 0x21, 0x01, 0x02, 0x03};
const uint8_t kBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
constexpr size_t kCapacity = 1600;

struct Frame {
    uint8_t bytes[kCapacity];
    size_t length;
};

size_t putTLV(uint8_t *f, size_t at, uint8_t type, size_t n, const uint8_t *value)
{
    f[at] = type;
    f[at + 1] = uint8_t(n);
    f[at + 2] = uint8_t(n >> 8);
    for (size_t i = 0; i < n; ++i)
        f[at + 3 + i] = value ? value[i] : uint8_t(next());
    return at + 3 + n;
}

// A sync frame as a Mac sends it: sync parameters, channel sequence, election v2, version, service parameters,
// data path state with the country code.
Frame actionSeed()
{
    Frame s = {};
    uint8_t *f = s.bytes;
    f[0] = 0xd0;
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, kPeer, 6);
    memcpy(f + 16, kBssid, 6);
    const uint8_t fixed[] = {0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10, 0x00, 0x00};
    memcpy(f + 24, fixed, sizeof(fixed));
    uint8_t sync[31] = {};
    sync[0] = 149, sync[1] = 10, sync[3] = 149, sync[5] = 16, sync[7] = 110, sync[15] = 4, sync[27] = 4;
    memcpy(sync + 21, kPeer, 6);
    sync[29] = 0x34, sync[30] = 0x12;
    size_t at = putTLV(f, 40, 4, sizeof(sync), sync);
    uint8_t sequence[41] = {15, 3, 0, 3, 0xff, 0xff};
    static const uint8_t channels[4][2] = {{6, 81}, {149, 124}, {44, 116}, {0, 0}};
    for (unsigned k = 0; k < 16; ++k) {
        sequence[6 + 2 * k] = channels[k % 4][0];
        sequence[7 + 2 * k] = channels[k % 4][1];
    }
    at = putTLV(f, at, 18, sizeof(sequence), sequence);
    uint8_t election[40] = {};
    memcpy(election, kPeer, 6);
    memcpy(election + 6, kPeer, 6);
    election[16] = 1, election[20] = 60, election[24] = 60, election[28] = 7, election[36] = 9;
    at = putTLV(f, at, 24, sizeof(election), election);
    const uint8_t version[2] = {0x3e, 0x01};
    at = putTLV(f, at, 21, sizeof(version), version);
    const uint8_t service[9] = {0, 0, 0, 0x22, 0x11, 0, 0, 0, 0};
    at = putTLV(f, at, 6, sizeof(service), service);
    const uint8_t dataPath[8] = {0, 0, 'U', 'S', 0, 0, 0, 0};
    at = putTLV(f, at, 12, sizeof(dataPath), dataPath);
    at = putTLV(f, at, 7, 22, nullptr);
    s.length = at;
    return s;
}

// An AWDL data frame carrying one IPv6/UDP packet, built by the driver's own sender.
Frame dataSeed()
{
    uint8_t eth[14 + 40 + 8 + 24] = {};
    memcpy(eth, kOwn, 6);
    memcpy(eth + 6, kPeer, 6);
    eth[12] = 0x86, eth[13] = 0xdd;
    uint8_t *ip = eth + 14;
    ip[0] = 0x60, ip[5] = 8 + 24, ip[6] = 17, ip[7] = 255;
    ip[8] = 0xfe, ip[9] = 0x80, ip[24] = 0xfe, ip[25] = 0x80;
    ip[40 + 5] = 8 + 24;
    Frame s = {};
    const BuildResult built = buildDataFrameFromEthernet(eth, sizeof(eth), kPeer, 0x123, s.bytes, kCapacity, &s.length);
    assert(built == BuildResult::Ready);
    return s;
}

// Block Ack setup and teardown addressed to us: a request, an answer and a DELBA.
Frame blockAckSeed(uint8_t action)
{
    Frame s = {};
    uint8_t *f = s.bytes;
    f[0] = 0xd0;
    memcpy(f + 4, kOwn, 6);
    memcpy(f + 10, kPeer, 6);
    memcpy(f + 16, kBssid, 6);
    f[24] = 3, f[25] = action, f[26] = 5;
    if (action == 0) {
        f[27] = 0x02 | 3 << 2, f[28] = 0x10, f[31] = 0x10;   // immediate, TID 3, window 64
        s.length = 33;
    } else if (action == 1) {
        f[29] = 0x02 | 3 << 2, f[30] = 0x10;
        s.length = 33;
    } else {
        f[26] = 0, f[27] = 0x08 | 3 << 4;
        s.length = 30;
    }
    return s;
}

// A QoS data frame holding two A-MSDU subframes from the peer to us.
Frame amsduSeed()
{
    Frame s = {};
    uint8_t *f = s.bytes;
    f[0] = 0x88;
    memcpy(f + 4, kOwn, 6);
    memcpy(f + 10, kPeer, 6);
    memcpy(f + 16, kBssid, 6);
    f[24] = 0x80;
    size_t at = kAmsduQosHeader;
    for (unsigned n = 0; n < 2; ++n) {
        memcpy(f + at, kOwn, 6);
        memcpy(f + at + 6, kPeer, 6);
        const size_t body = n ? 41 : 30;
        f[at + 12] = 0, f[at + 13] = uint8_t(body);
        at += kAmsduSubHeader + body;
        if (!n)
            at += amsduPad(kAmsduSubHeader + body);
    }
    s.length = at;
    return s;
}

// Mutations biased to what parsers get wrong: TLV lengths, edges, truncation.
void mutate(Frame &f)
{
    static const uint8_t edges[] = {0, 1, 2, 3, 0x7f, 0x80, 0xfe, 0xff};
    const unsigned operations = 1 + next() % 4;
    for (unsigned op = 0; op < operations; ++op) {
        switch (next() % 7) {
        case 0:
            if (f.length)
                f.bytes[next() % f.length] ^= uint8_t(1U << (next() % 8));
            break;
        case 1:
            if (f.length)
                f.bytes[next() % f.length] = edges[next() % sizeof(edges)];
            break;
        case 2: {   // a TLV's length: rewritten to an edge or near its real value
            size_t at = 40, starts[64], n = 0;
            while (at + 3 <= f.length && n < 64) {
                starts[n++] = at;
                at += 3 + (size_t(f.bytes[at + 1]) | size_t(f.bytes[at + 2]) << 8);
            }
            if (!n)
                break;
            const size_t tlv = starts[next() % n];
            const size_t old = size_t(f.bytes[tlv + 1]) | size_t(f.bytes[tlv + 2]) << 8;
            static const int deltas[] = {-3, -1, 1, 2, 3};
            const size_t value = next() % 2 ? old + size_t(deltas[next() % 5]) :
                                 next() % 2 ? f.length - tlv - 3 + (next() % 3) - 1 : edges[next() % sizeof(edges)] |
                                 (next() % 4 ? 0 : 0xff00);
            f.bytes[tlv + 1] = uint8_t(value), f.bytes[tlv + 2] = uint8_t(value >> 8);
            break;
        }
        case 3:   // cut short
            if (f.length)
                f.length = next() % 2 ? next() % (f.length + 1) : f.length - 1 - next() % (f.length < 4 ? f.length : 4);
            break;
        case 4: {   // lengthened with random or zero bytes
            const size_t extra = 1 + next() % 12;
            const bool zero = next() % 2;
            for (size_t i = 0; i < extra && f.length < kCapacity; ++i)
                f.bytes[f.length++] = zero ? 0 : uint8_t(next());
            break;
        }
        case 5:   // a TLV type changed to one a parser looks for
            if (f.length > 40) {
                static const uint8_t types[] = {0, 2, 4, 5, 6, 12, 18, 21, 24};
                size_t at = 40, starts[64], n = 0;
                while (at + 3 <= f.length && n < 64) {
                    starts[n++] = at;
                    at += 3 + (size_t(f.bytes[at + 1]) | size_t(f.bytes[at + 2]) << 8);
                }
                if (n)
                    f.bytes[starts[next() % n]] = types[next() % sizeof(types)];
            }
            break;
        default:   // a random byte
            if (f.length)
                f.bytes[next() % f.length] = uint8_t(next());
            break;
        }
    }
}

// frameTlvProblem's rules, as its comment states them.
unsigned tlvProblem(const uint8_t *f, size_t length, size_t *where)
{
    *where = 0;
    if (length < 40)
        return 1;
    bool seen[256] = {};
    for (size_t at = 40; at < length;) {
        *where = at;
        if (length - at < 3)
            return 2;
        const size_t count = size_t(f[at + 1]) | size_t(f[at + 2]) << 8;
        if (count > length - at - 3)
            return 1;
        const uint8_t type = f[at];
        if (type == 4 || type == 5 || type == 18 || type == 24) {
            if (seen[type])
                return 3;
            seen[type] = true;
        }
        if (type == 18 && count != 41)
            return 4;
        at += 3 + count;
    }
    *where = 0;
    return 0;
}

// masterIndicationWellFormed's rule: complete TLVs ending exactly at the end, one of them election v2 of 28+ bytes.
bool indicationRule(const uint8_t *f, size_t length)
{
    bool election = false;
    size_t at = 0;
    while (at + 3 <= length) {
        const size_t count = size_t(f[at + 1]) | size_t(f[at + 2]) << 8;
        if (at + 3 + count > length)
            return false;
        election |= f[at] == 24 && count >= 28;
        at += 3 + count;
    }
    return length && at == length && election;
}

struct Coverage {
    unsigned actionValid, captured, trimmed, dataValid, election, sync, slots, country, sui, sound, indication,
        addba, answer, delba, amsdu;
};

void runParsers(const uint8_t *p, size_t n, Coverage &c)
{
    // parseAction: the output is untouched on failure, and a second run gives the same answer.
    ActionFrame a, b;
    memset(&a, 0xa5, sizeof(a));
    const ParseResult result = parseAction(p, n, &a);
    if (result != ParseResult::Valid) {
        for (size_t i = 0; i < sizeof(a); ++i)
            assert(reinterpret_cast<const uint8_t *>(&a)[i] == 0xa5);
    } else {
        ++c.actionValid;
        assert(parseAction(p, n, &b) == ParseResult::Valid && b.hasSync == a.hasSync && b.awPeriod == a.awPeriod &&
               b.subtype == a.subtype && !memcmp(b.masterAddress, a.masterAddress, 6));
    }
    // With an FCS the frame is the captured bytes less 4.
    size_t frameLength = ~size_t(0);
    if (parseCapturedAction(p, n, true, &b, &frameLength) == ParseResult::Valid) {
        assert(n >= 4 && frameLength <= n - 4);
        ++c.captured;
    }
    (void)parseCapturedAction(p, n, false, &b, &frameLength);
    // Zero padding: only zeros come off, and what is left parses.
    const size_t trimmed = trimZeroPadding(p, n);
    assert(trimmed <= n);
    if (trimmed < n) {
        for (size_t i = trimmed; i < n; ++i)
            assert(!p[i]);
        assert(parseAction(p, trimmed, &b) == ParseResult::Valid);
        ++c.trimmed;
    }

    // Data frames: every view stays inside the frame, and the Ethernet copy is exactly header plus packet.
    for (int fcs = 0; fcs < 2; ++fcs) {
        DataFrameView view;
        if (parseDataFrame(p, n, fcs, &view) != ParseResult::Valid)
            continue;
        ++c.dataValid;
        const uint8_t *end = p + n - (fcs ? 4 : 0);
        assert(view.source >= p && view.source + 6 <= end && view.destination >= p && view.destination + 6 <= end);
        assert(view.ip.bytes >= p && view.ip.length <= size_t(end - view.ip.bytes));
        uint8_t ethernet[kCapacity];
        size_t written = 0;
        assert(copyDataEthernet(view, ethernet, sizeof(ethernet), &written) == BuildResult::Ready &&
               written == 14 + view.ip.length);
    }
    (void)hasOuterDataHeader(p, n);

    // The election TLV, read three ways over the same walk.
    ElectionView election;
    uint32_t metric = 0, counter = 0, id = 0;
    uint8_t version = 0;
    const bool haveElection = electionFromAction(p, n, &election);
    if (n >= 40) {
        assert(haveElection == templateSelfElection(p + 40, n - 40, &metric, &counter));
        assert(haveElection == templateSelfElectionId(p + 40, n - 40, &id));
        if (haveElection) {
            assert(metric == election.selfMetric && counter == election.selfCounter && id == election.electionId);
            ++c.election;
        }
    } else {
        assert(!haveElection);
    }
    (void)electionVersionFromAction(p, n, &version);

    // The peer's schedule: on success, values the scheduler can use; on failure, untouched.
    PeerSyncInfo sync;
    memset(&sync, 0xa5, sizeof(sync));
    bool badSequence = false;
    if (peerSyncFromAction(p, n, &sync, &badSequence)) {
        assert(sync.presenceMode == 4 && sync.awPeriodTU >= 8 && sync.awPeriodTU <= 64);
        for (unsigned k = 0; k < kPeerSeqEntries; ++k)
            assert(sync.channels[k] <= 177);
        ++c.sync;
    } else {
        for (size_t i = 0; i < sizeof(sync); ++i)
            assert(reinterpret_cast<const uint8_t *>(&sync)[i] == 0xa5);
    }
    PeerSlots slots;
    if (peerSlotsFromAction(p, n, &slots)) {
        assert(slots.channel6 + slots.channel149 + slots.channel44 + slots.channel36 + slots.off + slots.other == 16);
        ++c.slots;
    }
    uint16_t country = 0;
    if (peerCountryFromAction(p, n, &country)) {
        assert(countryNoticeUsable(country, kMccSourceWifi));
        ++c.country;
    }
    uint16_t sui = 0;
    c.sui += readServiceUpdateIndicator(p, n, &sui);

    // TLV bookkeeping.
    uint32_t counts[256] = {};
    countActionTLVs(counts, p, n);
    uint32_t total = 0;
    for (uint32_t v : counts)
        total += v;
    assert(n < 40 ? !total : total <= (n - 40) / 3);
    uint32_t digest = 0, bytes = 0;
    (void)digestActionTLVs(p, n, uint8_t(next()), &digest, &bytes);
    size_t where = 1, expectedWhere = 2;
    const unsigned problem = frameTlvProblem(p, n, &where);
    assert(problem == tlvProblem(p, n, &expectedWhere) && where == expectedWhere);
    c.sound += !problem;
    (void)frameDumpIsSync(p, n);
    ObservedCounts observed = {};
    (void)observeAction(observed, p, n, kOwn);
    AirCounts air = {};
    observeAir(air, p, n, kOwn, kHardware);
    (void)containsAddress(p, n, kPeer);

    // macOS's master indication bytes, and the TLVs built from them.
    const bool indication = masterIndicationWellFormed(p, n);
    assert(indication == indicationRule(p, n));
    c.indication += indication;
    uint8_t built[kCapacity];
    size_t builtLength = ~size_t(0);
    if (buildMasterIndicationTLVs(p, n, kOwn, built, sizeof(built), &builtLength))
        assert(builtLength <= sizeof(built));

    // Block Ack frames to us.
    AddbaRequest request;
    if (parseAddbaRequest(p, n, kOwn, &request)) {
        assert(request.tid < 8);
        ++c.addba;
    }
    AddbaAnswer answer;
    if (parseAddbaAnswer(p, n, kOwn, &answer)) {
        assert(answer.tid < 16);
        ++c.answer;
    }
    bool peerWasSender = false;
    uint8_t tid = 0;
    if (parseDelba(p, n, kOwn, &peerWasSender, &tid)) {
        assert(tid < 16);
        ++c.delba;
    }
    (void)isAddbaFrame(p, n);
    (void)isDelbaFrame(p, n);

    // A-MSDUs.
    (void)amsduCandidate(p, n);
    c.amsdu += amsduWellFormed(p, n, 8);
}
}  // namespace

int main()
{
    const Frame seeds[] = {actionSeed(), dataSeed(), blockAckSeed(0), blockAckSeed(1), blockAckSeed(2), amsduSeed()};
    // Each seed is what its parser takes, before any mutation.
    {
        ActionFrame a;
        PeerSyncInfo sync;
        ElectionView election;
        uint16_t country = 0, sui = 0;
        DataFrameView view;
        AddbaRequest request;
        AddbaAnswer answer;
        bool peerWasSender = false;
        uint8_t tid = 0;
        size_t where = 0;
        const Frame &action = seeds[0];
        assert(parseAction(action.bytes, action.length, &a) == ParseResult::Valid && a.hasSync);
        assert(peerSyncFromAction(action.bytes, action.length, &sync) && sync.channels[1] == 149);
        assert(electionFromAction(action.bytes, action.length, &election) && election.electionId == 7);
        assert(peerCountryFromAction(action.bytes, action.length, &country));
        assert(readServiceUpdateIndicator(action.bytes, action.length, &sui) && sui == 0x1122);
        assert(frameTlvProblem(action.bytes, action.length, &where) == 0);
        assert(masterIndicationWellFormed(action.bytes + 40, action.length - 40));
        assert(parseDataFrame(seeds[1].bytes, seeds[1].length, false, &view) == ParseResult::Valid);
        assert(parseAddbaRequest(seeds[2].bytes, seeds[2].length, kOwn, &request) && request.tid == 3);
        assert(parseAddbaAnswer(seeds[3].bytes, seeds[3].length, kOwn, &answer) && answer.tid == 3);
        assert(parseDelba(seeds[4].bytes, seeds[4].length, kOwn, &peerWasSender, &tid) && tid == 3);
        assert(amsduWellFormed(seeds[5].bytes, seeds[5].length, 8));
    }

    Coverage c = {};
    const unsigned perSeed = 30000;
    unsigned runs = 0;
    for (const Frame &seed : seeds) {
        for (unsigned i = 0; i < perSeed; ++i) {
            Frame f = seed;
            mutate(f);
            // Exactly the frame's bytes; a read past them is a heap overflow ASan reports.
            uint8_t *heap = static_cast<uint8_t *>(malloc(f.length ? f.length : 1));
            memcpy(heap, f.bytes, f.length);
            runParsers(heap, f.length, c);
            // The template parsers also take the TLVs alone (as macOS hands them over).
            if (f.length > 40) {
                uint8_t *tlvs = static_cast<uint8_t *>(malloc(f.length - 40));
                memcpy(tlvs, f.bytes + 40, f.length - 40);
                ElectionView e;
                uint8_t version = 0;
                (void)electionFromTLVs(tlvs, f.length - 40, &e);
                (void)electionVersionFromTLVs(tlvs, f.length - 40, &version);
                const bool indication = masterIndicationWellFormed(tlvs, f.length - 40);
                assert(indication == indicationRule(tlvs, f.length - 40));
                c.indication += indication;
                free(tlvs);
            }
            free(heap);
            ++runs;
        }
    }
    // Every parser was reached with inputs it accepts, not only ones it refuses.
    const unsigned reached[] = {c.actionValid, c.captured, c.trimmed, c.dataValid, c.election, c.sync, c.slots,
                                c.country, c.sui, c.sound, c.indication, c.addba, c.answer, c.delba, c.amsdu};
    for (unsigned n : reached)
        assert(n > 20);
    printf("AWDL RX parser fuzz: %u mutated frames; accepted: action %u, data %u, election %u, schedule %u, "
           "country %u, Block Ack %u/%u/%u, A-MSDU %u, zero padding trimmed %u: passed\n", runs, c.actionValid,
           c.dataValid, c.election, c.sync, c.country, c.addba, c.answer, c.delba, c.amsdu, c.trimmed);
    return 0;
}
