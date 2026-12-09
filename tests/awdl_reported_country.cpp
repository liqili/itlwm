// Host test for the country the Tahoe/Sequoia controller reports to macOS (ItlAWDL::reportedCountry,
// called from AirportItlwmV2.cpp getCOUNTRY_CODE). Each case is a situation seen on the X1C8.
#include <AWDLRegulatory.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
using namespace ItlAWDL;

static bool is(const char out[3], const char *want) { return out[0] == want[0] && out[1] == want[1] && out[2] == 0; }

int main() {
    char out[3];
    // A joined router's elements after the fixed fields: SSID "mysolaris-5G", supported rates, then
    // (optionally) Country DE with one subband triplet, then RSN.
    const uint8_t withDE[] = {
        0, 12, 'm','y','s','o','l','a','r','i','s','-','5','G',
        1, 4, 0x8c, 0x12, 0x98, 0x24,
        7, 6, 'D','E',' ', 36, 4, 23,
        48, 2, 1, 0,
    };
    // The same router with no Country element: what the X1C8 and the iMac both see now (country "--").
    const uint8_t noCountry[] = {
        0, 12, 'm','y','s','o','l','a','r','i','s','-','5','G',
        1, 4, 0x8c, 0x12, 0x98, 0x24,
        48, 2, 1, 0,
    };

    // 1. Joined to a router that advertises DE: macOS is told DE (so it plans AirDrop on 44 like the peers),
    //    even though the firmware says US.
    reportedCountry("", true, withDE, sizeof(withDE), "US", "", out);
    assert(is(out, "DE"));

    // 2. Joined, but the router advertises no country (today's case): falls back to the firmware's US.
    reportedCountry("", true, noCountry, sizeof(noCountry), "US", "", out);
    assert(is(out, "US"));

    // 3. Not joined: the router's element is ignored even if present.
    reportedCountry("", false, withDE, sizeof(withDE), "US", "", out);
    assert(is(out, "US"));

    // 4. itlwm_cc wins over everything, lower case folded.
    reportedCountry("nz", true, withDE, sizeof(withDE), "US", "", out);
    assert(is(out, "NZ"));

    // 5. Firmware has no country (ZZ): macOS's own country is used, then ZZ if macOS has none either.
    reportedCountry("", true, noCountry, sizeof(noCountry), "ZZ", "NZ", out);
    assert(is(out, "NZ"));
    reportedCountry("", false, nullptr, 0, "ZZ", "", out);
    assert(is(out, "ZZ"));

    // 6. Joined with no element list at all (ni_rsnie_tlv null), and an oversize length: firmware's country.
    reportedCountry("", true, nullptr, 0, "US", "", out);
    assert(is(out, "US"));
    reportedCountry("", true, withDE, 5000, "US", "", out);
    assert(is(out, "US"));

    // 7. A truncated element list never reads past its end and falls back.
    reportedCountry("", true, withDE, 22, "US", "", out);   // cut inside the Country element
    assert(is(out, "US"));

    // 8. No firmware country available: empty, terminated.
    reportedCountry("", false, nullptr, 0, nullptr, "", out);
    assert(out[0] == 0 && out[1] == 0 && out[2] == 0);

    // 9. The change notice (noteReportedCountryChange) fires only when the answer differs from what macOS
    //    last read. Simulate: macOS read US before joining, then the Mac joins a DE router.
    char lastRead[3] = {'U', 'S', 0};
    reportedCountry("", true, withDE, sizeof(withDE), "US", "", out);
    assert(memcmp(out, lastRead, 2) != 0);   // -> COUNTRY_CODE_CHANGED posted, macOS re-reads DE
    memcpy(lastRead, out, 3);
    reportedCountry("", true, withDE, sizeof(withDE), "US", "", out);
    assert(memcmp(out, lastRead, 2) == 0);   // no repeat notice while nothing changes
    reportedCountry("", false, withDE, sizeof(withDE), "US", "", out);
    assert(memcmp(out, lastRead, 2) != 0);   // leaving the network -> notice, back to US

    puts("awdl_reported_country: ok");
    return 0;
}
