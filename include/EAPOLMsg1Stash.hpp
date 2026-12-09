// The stash for a 4-way handshake Message 1 that arrived before the supplicant's PMK
// (WPA2-Enterprise plan G5), kept apart so the host tests run the same code.
//
// The AP sends Message 1 milliseconds after EAP-Success, while the PMK reaches the driver only after
// eapolclient -> airportd -> WCL. Without a PMK the driver cannot answer, and the join waits for the
// AP's retransmission, which some access points send only a few times. So the last Message 1 is kept
// for two seconds and answered the moment a matching PMK is installed.
#ifndef EAPOL_MSG1_STASH_HPP
#define EAPOL_MSG1_STASH_HPP

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace ItlEAPOL {

struct Msg1Stash {
    static const size_t kMaxFrame = 256;      // a Message 1's fixed header plus its Key Data
    static const uint32_t kLifetimeMs = 2000; // the AP retransmits within ~1 s; answer only while fresh

    // Zero on construction: in the kernel this lives in the zero-allocated ieee80211com, and
    // the host tests construct it directly.
    uint8_t frame[kMaxFrame] = {};
    uint8_t bssid[6] = {};
    uint16_t length = 0;
    uint32_t stampMs = 0;
    bool valid = false;

    void clear()
    {
        valid = false;
        length = 0;
        memset(frame, 0, sizeof(frame));
    }

    // Keep the newest Message 1 only; a frame that doesn't fit is refused, and the old stash stays.
    bool stash(const uint8_t *bytes, uint16_t frameLength, const uint8_t *peerBssid, uint32_t nowMs)
    {
        if (!bytes || !peerBssid || frameLength > kMaxFrame)
            return false;
        memcpy(frame, bytes, frameLength);
        memcpy(bssid, peerBssid, sizeof(bssid));
        length = frameLength;
        stampMs = nowMs;
        valid = true;
        return true;
    }

    // Hand the frame over exactly once, to the same BSS, and only while it is fresh. The caller
    // answers it through ieee80211_recv_4way_msg1; taking it clears the stash.
    bool take(const uint8_t *peerBssid, uint32_t nowMs, const uint8_t **bytes, uint16_t *frameLength)
    {
        if (!valid || !peerBssid || !bytes || !frameLength)
            return false;
        if (memcmp(bssid, peerBssid, sizeof(bssid)) != 0)
            return false;
        if (nowMs - stampMs > kLifetimeMs) {
            clear();
            return false;
        }
        *bytes = frame;
        *frameLength = length;
        valid = false;
        return true;
    }
};

}

#endif
