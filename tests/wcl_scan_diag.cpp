// Host checks for the scan diagnostic (WCLScanDiag.hpp). No firmware or radio.
#include <WCLScanDiag.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
using namespace ItlAWDL;

// A beacon (0x80) or probe response (0x50): 24-byte header, 12 fixed bytes, then the elements.
static std::vector<uint8_t> frame(uint8_t subtype, const char *ssid, bool ratesFirst = false) {
    std::vector<uint8_t> f(24 + 12, 0);
    f[0] = subtype;
    if (ratesFirst) {   // an element before the SSID, which the parser must step over
        const uint8_t rates[] = {1, 2, 0x82, 0x84};
        f.insert(f.end(), rates, rates + sizeof(rates));
    }
    const size_t n = strlen(ssid);
    f.push_back(0);
    f.push_back(uint8_t(n));
    f.insert(f.end(), ssid, ssid + n);
    const uint8_t ds[] = {3, 1, 6};
    f.insert(f.end(), ds, ds + sizeof(ds));
    return f;
}

static bool contains(const char *text, const char *part) { return strstr(text, part) != nullptr; }

int main() {
    unsigned cases = 0;
    static ScanDiag d{};
    const char *hotspot = "Phone hotspot";   // the name asked for
    const auto beaconHot = frame(0x80, hotspot), probeHot = frame(0x50, hotspot, true), other = frame(0x80, "home");

    // The SSID element is found after the fixed fields, also behind another element.
    {
        const uint8_t *ssid = nullptr;
        size_t len = 0;
        assert(ScanDiag::frameSsid(probeHot.data(), probeHot.size(), &ssid, &len) && len == strlen(hotspot) &&
               !memcmp(ssid, hotspot, len));
        assert(!ScanDiag::frameSsid(probeHot.data(), 30, &ssid, &len));   // too short for the fixed fields
        auto cut = beaconHot;
        cut.resize(24 + 12 + 2 + 3);   // the SSID element claims more bytes than are there
        assert(!ScanDiag::frameSsid(cut.data(), cut.size(), &ssid, &len));
        ++cases;
    }

    // A scan by name on channel 6 alone: two of the hotspot's frames heard, one passed to macOS, home heard on 36.
    {
        uint8_t channels[32] = {};
        channels[6 / 8] |= 1U << (6 % 8);
        d.begin(7, 1, reinterpret_cast<const uint8_t *>(hotspot), strlen(hotspot), channels, true, 1000);
        d.noteHeard(6, beaconHot.data(), beaconHot.size());
        d.noteHeard(6, probeHot.data(), probeHot.size());
        d.noteHeard(36, other.data(), other.size());
        d.notePassed(6, reinterpret_cast<const uint8_t *>(hotspot), strlen(hotspot));
        d.finish(0, 1450);
        char text[4096];
        d.text(text, sizeof(text));
        assert(contains(text, "#7 t1 n13 ch1 450ms st0: [6] c6 h2/2 p1/1 c36 h1/0 p0/0"));
        ++cases;
    }

    // A broadcast scan afterwards is matched against the last name: the hotspot heard on 6 but never passed.
    {
        d.begin(8, 2, nullptr, 0, nullptr, false, 2000);
        d.noteHeard(6, beaconHot.data(), beaconHot.size());
        d.noteHeard(11, other.data(), other.size());
        d.notePassed(11, reinterpret_cast<const uint8_t *>("home"), 4);
        d.finish(0, 3200);
        char text[4096];
        d.text(text, sizeof(text));
        assert(contains(text, "#8 t2 n0 (last name) chall0 1200ms st0: c6 h1/1 p0/0 c11 h1/0 p1/0"));
        assert(contains(text, "#7 ") && strstr(text, "#7 ") < strstr(text, "#8 "));   // oldest first
        ++cases;
    }

    // Nothing is counted outside a scan, and a finish without a scan adds no line.
    {
        const uint32_t before = d.ringNext;
        d.noteHeard(6, beaconHot.data(), beaconHot.size());
        d.notePassed(6, nullptr, 0);
        d.finish(0, 4000);
        assert(d.ringNext == before && d.heard[6] == 1);   // still the finished scan's count
        ++cases;
    }

    // The ring keeps the last eight scans; the text never overruns its buffer.
    {
        for (uint32_t i = 0; i < 20; ++i) {
            d.begin(100 + i, 2, nullptr, 0, nullptr, false, i);
            for (unsigned c = 1; c < 197; ++c)
                d.noteHeard(c, other.data(), other.size());
            d.finish(0, i + 1);
        }
        char small[64];
        const size_t n = d.text(small, sizeof(small));
        assert(n < sizeof(small) && strlen(small) == n);
        char text[ScanDiag::kRing * ScanDiag::kLine];
        d.text(text, sizeof(text));
        assert(contains(text, "#112 ") && contains(text, "#119 ") && !contains(text, "#111 "));
        ++cases;
    }

    // Out-of-range channels are counted apart, not written past the arrays.
    {
        d.begin(200, 2, nullptr, 0, nullptr, false, 0);
        d.noteHeard(500, beaconHot.data(), beaconHot.size());
        d.notePassed(197, nullptr, 0);
        d.finish(0, 1);
        char text[4096];
        d.text(text, sizeof(text));
        assert(contains(text, "#200 ") && contains(text, "other h1 p1"));
        ++cases;
    }

    printf("wcl_scan_diag: %u cases passed\n", cases);
    return 0;
}
