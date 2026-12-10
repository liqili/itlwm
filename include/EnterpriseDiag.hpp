// Enterprise (802.1X) join diagnostics (WPA2-Enterprise plan G8). Pure counts and a formatter, kept
// apart so the host tests run the same code. Counts only: never keys, identities or SSIDs.
#ifndef ENTERPRISE_DIAG_HPP
#define ENTERPRISE_DIAG_HPP

#include <stddef.h>
#include <stdint.h>
#ifdef KERNEL
#include <libkern/libkern.h>   // snprintf; the kernel build's -nostdinc leaves no stdio.h to include
#else
#include <stdio.h>
#endif

namespace ItlEnterprise {

// EAPOL packet types (802.1X-2010 table 11-1); index of the rx/tx counts below.
enum PacketType : uint8_t {
    PacketEAP = 0,
    PacketStart = 1,
    PacketLogoff = 2,
    PacketKey = 3
};

// What one received frame says happened. A frame sets its packet-type bit, and an EAP-Packet also
// sets its code bit (and the Identity bit when the EAP type is Identity).
enum Event : uint32_t {
    EventNone = 0,
    EventEapPacket = 1u << 0,
    EventStart = 1u << 1,
    EventLogoff = 1u << 2,
    EventKey = 1u << 3,
    EventRequestIdentity = 1u << 4,
    EventResponseIdentity = 1u << 5,
    EventSuccess = 1u << 6,
    EventFailure = 1u << 7
};

// A received EAP-Request/Identity or EAP-Packet/EAP-Success means a full EAP run is starting or
// finished: any PMK cached for this BSS before it is stale (plan G6).
constexpr uint32_t kFullEapEvents = EventRequestIdentity | EventSuccess;

// frame: the EAPOL header and body as received (just past the Ethernet header). A frame that is
// shorter than its header or an unknown type reports nothing, so nothing is counted for it.
inline uint32_t rxEvents(const uint8_t *frame, size_t length)
{
    if (!frame || length < 4)
        return EventNone;
    switch (frame[1]) {
        case PacketEAP: {
            // EAP body: code, identifier, length(2), then the EAP type(s).
            const uint32_t type = EventEapPacket;
            if (length < 5)
                return type;
            const uint8_t code = frame[4];
            if (code == 1) {                      // Request
                if (length >= 9 && frame[8] == 1) // EAP type 1: Identity
                    return type | EventRequestIdentity;
            } else if (code == 2) {               // Response
                if (length >= 9 && frame[8] == 1)
                    return type | EventResponseIdentity;
            } else if (code == 4)
                return type | EventSuccess;
            else if (code == 5)
                return type | EventFailure;
            return type;
        }
        case PacketStart:
            return EventStart;
        case PacketLogoff:
            return EventLogoff;
        case PacketKey:
            return EventKey;
    }
    return EventNone;
}

// Everything one ioreg string, "ItlwmEnterprise", says about the enterprise join. The driver's
// glue fills it in as the join runs; text() renders it oldest facts first.
struct Diag {
    uint32_t rx[4] = {0, 0, 0, 0};   // received EAPOL frames, by packet type
    uint32_t tx[4] = {0, 0, 0, 0};   // sent EAPOL frames, by packet type
    uint32_t msg1NoPmk = 0;           // Message 1s that found no PMK
    uint32_t msg1Stashed = 0;        // of those, kept for replay
    uint32_t msg1Replayed = 0;       // answered once the PMK arrived
    uint32_t staleMarks = 0;         // cached PMKs marked unusable by a full EAP (G6)
    uint32_t keyInstalls = 0;        // key installs asked for
    uint32_t lastCipher = 0;         // last key install: cipher, length and result; never the key
    uint32_t lastKeyLength = 0;
    uint32_t lastKeyResult = 0;
    uint32_t akms = 0;               // AKM bits a PMK was cached under
    uint32_t authUpper = 0;          // the upper auth bits of the join this join runs under
    uint32_t portValid = 0;          // 4-way handshakes that finished here
    uint32_t lastDeauth = 0;         // last deauth reason seen

    void reset()
    {
        for (unsigned i = 0; i < 4; ++i) rx[i] = tx[i] = 0;
        msg1NoPmk = msg1Stashed = msg1Replayed = staleMarks = 0;
        keyInstalls = lastCipher = lastKeyLength = lastKeyResult = 0;
        akms = portValid = lastDeauth = 0;
    }

    // Count one received frame's events; true when it makes a cached PMK stale (the caller then
    // invalidates the PMKSA cache for the BSS).
    bool noteRx(uint32_t events)
    {
        if (!events)
            return false;
        if (events & EventEapPacket) rx[PacketEAP]++;
        if (events & EventStart) rx[PacketStart]++;
        if (events & EventLogoff) rx[PacketLogoff]++;
        if (events & EventKey) rx[PacketKey]++;
        if (events & kFullEapEvents) {
            ++staleMarks;
            return true;
        }
        return false;
    }

    // Count one sent frame (packet type from its EAPOL header, when the bytes are there).
    void noteTx(uint32_t events)
    {
        if (events & EventEapPacket) tx[PacketEAP]++;
        if (events & EventStart) tx[PacketStart]++;
        if (events & EventLogoff) tx[PacketLogoff]++;
        if (events & EventKey) tx[PacketKey]++;
    }

    void noteKeyInstall(uint32_t cipher, uint32_t length, uint32_t result, uint32_t akmsUsed)
    {
        ++keyInstalls;
        lastCipher = cipher;
        lastKeyLength = length;
        lastKeyResult = result;
        akms = akmsUsed;
    }

    void text(char *out, size_t size) const
    {
        if (!out || !size)
            return;
        snprintf(out, size,
                 "auth=%x rx pkts=%u start=%u logoff=%u key=%u tx pkts=%u key=%u msg1 nopmk=%u "
                 "stashed=%u replayed=%u stale=%u keys=%u last=%u/%u/%x akms=%x done=%u deauth=%u",
                 authUpper,
                 rx[PacketEAP], rx[PacketStart], rx[PacketLogoff], rx[PacketKey],
                 tx[PacketEAP], tx[PacketKey],
                 msg1NoPmk, msg1Stashed, msg1Replayed, staleMarks,
                 keyInstalls, lastCipher, lastKeyLength, lastKeyResult, akms, portValid, lastDeauth);
    }
};

}

#endif
