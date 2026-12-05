// Host checks for the -itlawdlframedump ring (AWDLFrameDump.hpp).
#include <AWDLFrameDump.hpp>
#include <AWDLFrameBuilder.hpp>
#include <AWDLLocalSchedule.hpp>
#include <AWDLPeerProbe.hpp>
#include <cstring>
#include <cassert>
#include <cstdio>
#include <vector>
using namespace ItlAWDL;

static std::vector<uint8_t> syncFrame(size_t length, uint8_t subtype, uint8_t tag)
{
    std::vector<uint8_t> f(length, tag);
    f[0] = 0xd0;
    f[24] = 0x7f; f[25] = 0x00; f[26] = 0x17; f[27] = 0xf2; f[28] = 0x08; f[29] = 0x10; f[30] = subtype;
    return f;
}

int main()
{
    unsigned cases = 0;
    // Only PSF and MI frames count as sync frames.
    auto mi = syncFrame(300, 3, 0xa1), psf = syncFrame(80, 0, 0xa2), other = syncFrame(80, 6, 0xa3);
    assert(frameDumpIsSync(mi.data(), mi.size()) && frameDumpIsSync(psf.data(), psf.size()));
    assert(!frameDumpIsSync(other.data(), other.size()) && !frameDumpIsSync(mi.data(), 31));
    auto data = mi;
    data[0] = 0x08;
    assert(!frameDumpIsSync(data.data(), data.size()));
    cases += 5;

    static FrameDump d;
    uint8_t out[kFrameDumpEntries * (kFrameDumpHeader + kFrameDumpBytes)];
    assert(frameDumpSerialize(d, out, sizeof(out)) == 0);
    // The gap: a second frame within 100 ms is skipped and counted.
    assert(frameDumpNote(d, 1000000, mi.data(), mi.size(), 149));
    assert(!frameDumpNote(d, 1050000, psf.data(), psf.size(), 149) && d.skipped == 1);
    assert(frameDumpNote(d, 1100000, psf.data(), psf.size(), 6));
    size_t n = frameDumpSerialize(d, out, sizeof(out));
    assert(n == 2 * kFrameDumpHeader + 300 + 80);
    // Header: uptime ms, length, channel, cut; then the bytes.
    assert(out[0] == (1000 & 0xff) && out[1] == (1000 >> 8) && out[4] == (300 & 0xff) && out[5] == (300 >> 8));
    assert(out[6] == 149 && out[7] == 0 && out[kFrameDumpHeader + 1] == 0xa1);
    assert(out[kFrameDumpHeader + 300 + 6] == 6 && out[kFrameDumpHeader + 300 + kFrameDumpHeader + 1] == 0xa2);
    cases += 7;
    // A long frame is cut to kFrameDumpBytes and marked.
    auto big = syncFrame(1200, 3, 0xb0);
    assert(frameDumpNote(d, 1300000, big.data(), big.size(), 149));
    n = frameDumpSerialize(d, out, sizeof(out));
    assert(out[n - kFrameDumpBytes - kFrameDumpHeader + 7] == 1);
    assert(out[n - kFrameDumpBytes - kFrameDumpHeader + 4] == (kFrameDumpBytes & 0xff));
    cases += 3;
    // The ring keeps the newest kFrameDumpEntries, oldest first.
    for (unsigned i = 0; i < 20; ++i) {
        auto f = syncFrame(64, 0, uint8_t(i));
        assert(frameDumpNote(d, 2000000 + i * 200000ULL, f.data(), f.size(), 149));
    }
    n = frameDumpSerialize(d, out, sizeof(out));
    assert(n == kFrameDumpEntries * (kFrameDumpHeader + 64));
    assert(out[kFrameDumpHeader + 1] == uint8_t(20 - kFrameDumpEntries));
    assert(out[n - 64 + 1] == 19);
    cases += 3;
    // An entry that doesn't fit whole is left out; nothing is written past the capacity.
    uint8_t small[kFrameDumpHeader + 64 + 10];
    assert(frameDumpSerialize(d, small, sizeof(small)) == kFrameDumpHeader + 64);
    // Empty or null frames aren't kept.
    assert(!frameDumpNote(d, 9000000, nullptr, 10, 0) && !frameDumpNote(d, 9000000, mi.data(), 0, 0));
    cases += 2;
    // Our own frames: the large ring keeps every one (no gap), whole, and the newest 64.
    {
        static FrameDumpTx tx;
        auto longMi = syncFrame(1500, 3, 0xc0);
        for (unsigned i = 0; i < 70; ++i)
            assert(frameDumpNote(tx, 5000000 + i * 10ULL, longMi.data(), longMi.size(), 0, 0));
        assert(tx.skipped == 0 && tx.next == 70);
        static uint8_t big[kFrameDumpTxEntries * (kFrameDumpHeader + kFrameDumpTxBytes)];
        const size_t m = frameDumpSerialize(tx, big, sizeof(big));
        assert(m == kFrameDumpTxEntries * (kFrameDumpHeader + 1500));
        assert(big[7] == 0 && big[4] == (1500 & 0xff) && big[5] == (1500 >> 8));   // not cut
        cases += 3;
    }

    // frameTlvProblem on hand-made frames: sound, past the end, left over, repeated core TLV, sequence length.
    {
        std::vector<uint8_t> f = syncFrame(40, 3, 0);
        auto tlv = [&f](uint8_t type, size_t n) {
            f.push_back(type); f.push_back(uint8_t(n)); f.push_back(uint8_t(n >> 8));
            f.insert(f.end(), n, 0x11);
        };
        tlv(4, 73); tlv(24, 40); tlv(18, 41); tlv(2, 120);
        size_t at = 99;
        assert(frameTlvProblem(f.data(), f.size(), &at) == 0 && at == 0);
        auto over = f;
        over[over.size() - 120 - 2] = 200;   // the service TLV claims 200 bytes
        assert(frameTlvProblem(over.data(), over.size(), &at) == 1 && at == over.size() - 123);
        auto left = f;
        left.push_back(7); left.push_back(0);
        assert(frameTlvProblem(left.data(), left.size(), &at) == 2 && at == f.size());
        auto twice = f;
        twice.push_back(18); twice.push_back(41); twice.push_back(0);
        twice.insert(twice.end(), 41, 0);
        assert(frameTlvProblem(twice.data(), twice.size()) == 3);
        auto shortSeq = syncFrame(40, 0, 0);
        shortSeq.push_back(18); shortSeq.push_back(40); shortSeq.push_back(0);
        shortSeq.insert(shortSeq.end(), 40, 0);
        assert(frameTlvProblem(shortSeq.data(), shortSeq.size()) == 4);
        assert(frameTlvProblem(f.data(), 39) == 1 && frameTlvProblem(nullptr, 100) == 1);
        cases += 6;
    }

    // Frames from the driver's own builders pass, with and without unavailable (0) entries in the schedule
    // (buildLocalFixedSchedule's sync TLV, extendWithPeerTLVs's TLV 18, buildLocalFrame around them).
    {
        const uint8_t own[6] = {2, 1, 2, 3, 4, 5};
        const uint8_t plans[2][16] = {
            {149, 149, 149, 149, 149, 149, 36, 36, 36, 149, 149, 149, 149, 149, 36, 36},
            {149, 0, 149, 0, 0, 0, 0, 0, 6, 0, 149, 0, 0, 0, 0, 0}};   // an idle plan with fix B (entry 0 never 0)
        for (const auto &plan : plans) {
            SyncPrefix five = {149, 149, 0, 0, 16, 110, 0x1000, 16, 16, 0, 3, 3, 3, 3, {2, 1, 2, 3, 4, 5}};
            uint8_t sync[73];
            size_t syncLen = 0;
            assert(buildLocalFixedSchedule(five, 0, 123456, 0, sync, sizeof(sync), &syncLen, plan) ==
                   BuildResult::Ready);
            uint8_t tl[600] = {};
            size_t tlen = 0;
            const uint8_t first[4] = {6, 1, 0, 0x11};
            memcpy(tl, first, 4);
            tlen = 4;
            tl[tlen] = 24; tl[tlen + 1] = 40; tl[tlen + 2] = 0; tl[tlen + 3 + 24] = 65;
            tlen += 43;
            tl[tlen] = 2; tl[tlen + 1] = 100; tl[tlen + 2] = 0;   // a service TLV
            tlen += 103;
            assert(extendWithPeerTLVs(tl, &tlen, sizeof(tl), own, 149, 128, false, plan));
            for (uint8_t subtype : {uint8_t(0), uint8_t(3)}) {
                LocalFrame lf = {{2, 1, 2, 3, 4, 5}, {255, 255, 255, 255, 255, 255}, subtype, 7, 1, 1, sync, syncLen,
                                 tl, tlen};
                uint8_t frame[900];
                size_t n = 0;
                assert(buildLocalFrame(lf, frame, sizeof(frame), &n) == BuildResult::Ready);
                assert(frameDumpIsSync(frame, n) && frameTlvProblem(frame, n) == 0);
            }
        }
        cases += 1;
    }

    // The newest entry takes the stamped header bytes only when it holds that frame (source and sequence).
    {
        FrameDumpTx d{};
        uint8_t f[80] = {};
        f[0] = 0xd0; f[10] = 2; f[22] = 0x70; f[24] = 0x7f; f[40] = 4; f[41] = 6; f[43] = 149; f[46] = 149;
        assert(!frameDumpRestampLast(d, f, sizeof(f)));
        assert(frameDumpNote(d, 1000, f, sizeof(f), 0, 0));
        uint8_t g[80];
        memcpy(g, f, sizeof(g));
        g[32] = 0x55; g[43] = 6; g[46] = 6; g[60] = 0x99;
        assert(frameDumpRestampLast(d, g, sizeof(g)));
        const auto &e = d.entry[0];
        assert(e.bytes[32] == 0x55 && e.bytes[43] == 6 && e.bytes[46] == 6 && e.bytes[60] == 0);
        g[22] = 0x80;
        assert(!frameDumpRestampLast(d, g, sizeof(g)));
        g[22] = 0x70; g[11] = 9;
        assert(!frameDumpRestampLast(d, g, sizeof(g)));
        cases += 1;
    }

    printf("awdl_frame_dump: %u cases passed\n", cases);
    return 0;
}
