#include <AWDLCapabilities.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>

// 13.7.8's TLV 7 value from an HT answer (IO80211PeerManager::getHtCapabilityIE, IO80211AWDLPeerManager::
// buildEnhDataRateTlv): it keeps the 28 bytes from hc_id at +380, counts them up to the last nonzero byte, plus one
// (+408), and writes two zero bytes and then that many bytes from hc_cap (+382).
static unsigned legacyEnhDataRateValue(const uint8_t *answer, uint8_t *out) {
    uint8_t kept[28];
    memcpy(kept, answer + 4, sizeof(kept));
    unsigned count = 0;
    for (unsigned i = 0; i < sizeof(kept); ++i)
        if (kept[i]) count = i + 1;
    out[0] = out[1] = 0;
    for (unsigned i = 0; i < count; ++i) out[2 + i] = i + 2 < sizeof(kept) ? kept[i + 2] : 0;
    return count + 2;
}

int main() {
    using namespace ItlAWDL;
    uint8_t answer[kHtCapabilitySize];
    uint8_t value[40];

    // The controller's old answer (hc_id and hc_cap 0x62 only), as the iMac's wifip2pd received it, 2026-12-06:
    // no MCS map after the A-MPDU byte, and every frame failed to parse.
    memset(answer, 0, sizeof(answer));
    answer[4] = 45;
    answer[6] = 0x62;
    const uint8_t old[] = {0, 0, 0x62, 0, 0};
    assert(legacyEnhDataRateValue(answer, value) == sizeof(old) && !memcmp(value, old, sizeof(old)));

    // Two streams: the same TLV 7 our own frames carry (AWDLFrameBuilder.hpp).
    fillHtCapability(answer, 1, true);
    assert(answer[0] == 1 && answer[1] == 0 && answer[4] == 45 && answer[5] == 26);
    const uint8_t two[] = {0, 0, 0x6f, 0, 0x1b, 0xff, 0xff, 0, 0};
    assert(legacyEnhDataRateValue(answer, value) == sizeof(two) && !memcmp(value, two, sizeof(two)));

    // One stream: MCS 0 to 7 only.
    fillHtCapability(answer, 1, false);
    const uint8_t one[] = {0, 0, 0x6f, 0, 0x1b, 0xff, 0, 0};
    assert(legacyEnhDataRateValue(answer, value) == sizeof(one) && !memcmp(value, one, sizeof(one)));
    for (unsigned i = 11; i < kHtCapabilitySize; ++i) assert(!answer[i]);

    // VHT: the element the stack copies (TLV 17), MCS 0 to 9 on the card's streams and none on the rest.
    uint8_t vht[kVhtCapabilitySize];
    fillVhtCapability(vht, 1, true);
    const uint8_t element2[] = {191, 12, 0x30, 0x00, 0x80, 0x03, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0};
    assert(vht[0] == 1 && !memcmp(vht + 4, element2, sizeof(element2)) && !vht[18] && !vht[19]);
    fillVhtCapability(vht, 1, false);
    assert(vht[10] == 0xfe && vht[11] == 0xff && vht[14] == 0xfe && vht[15] == 0xff);

    puts("awdl_capabilities: ok");
    return 0;
}
