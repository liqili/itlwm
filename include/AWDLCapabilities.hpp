// The answers to the native stack's HT and VHT capability requests on awdl0, as the bytes of Apple's
// apple80211_ht_capability (32 bytes) and apple80211_vht_capability (20 bytes), version field included. The values
// are the AX211's own, as Sonoma's AirportItlwmSkywalkInterface answers them.
//
// 13.7.8 builds TLV 7 (enhanced data rate) of every AWDL frame from the HT answer. IO80211PeerManager::
// getHtCapabilityIE keeps the 28 bytes from hc_id on and counts them up to the last nonzero byte, plus one;
// IO80211AWDLPeerManager::buildEnhDataRateTlv writes two zero bytes, then that many bytes from hc_cap on. wifip2pd
// reads the TLV as junk (2), HT capability info (2), A-MPDU parameters (1) and the receive MCS map. An answer with no
// MCS set (the controller's old one) gave a 5-byte TLV with no map: wifip2pd logged "Failed to parse event[48]" for
// every frame from us, so it never recorded us as a peer, and the peer's kernel dropped all our data.
#pragma once
#include <stdint.h>
#include <string.h>

namespace ItlAWDL {

static const unsigned kHtCapabilitySize = 32;
static const unsigned kVhtCapabilitySize = 20;

inline void putLe32(uint8_t *out, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out[i] = uint8_t(value >> (8 * i));
}

inline void fillHtCapability(uint8_t *out, uint32_t version, bool twoStreams) {
    memset(out, 0, kHtCapabilitySize);
    putLe32(out, version);
    out[4] = 45;    // hc_id: HT Capabilities.
    out[5] = 26;    // hc_len.
    // LDPC, 20/40 MHz, SM power save off, short GI at 20 and 40 MHz.
    out[6] = 0x6f;
    out[7] = 0x00;
    out[8] = 0x1b;  // Maximum A-MPDU 64 KB, minimum spacing 8 us.
    // MCS 0 to 15 (two spatial streams), or 0 to 7 on one.
    out[9] = 0xff;
    out[10] = twoStreams ? 0xff : 0x00;
}

inline void fillVhtCapability(uint8_t *out, uint32_t version, bool twoStreams) {
    memset(out, 0, kVhtCapabilitySize);
    putLe32(out, version);
    // The stack copies the 14 bytes after the version: a VHT Capabilities element.
    uint8_t *element = out + 4;
    element[0] = 191;
    element[1] = 12;
    // Max MPDU 3895, 80 MHz only, RX LDPC, short GI at 80 MHz, max A-MPDU exponent 7.
    putLe32(element + 2, 0x00000010U | 0x00000020U | (7U << 23));
    // MCS 0 to 9 on streams 1 and 2 (stream 1 only on one), none on the others, for receive and transmit. An
    // all-zero map would claim MCS 0 to 7 on all eight streams.
    const uint8_t streams = twoStreams ? 0xfa : 0xfe;
    element[6] = streams;
    element[7] = 0xff;
    element[10] = streams;
    element[11] = 0xff;
}

}  // namespace ItlAWDL
