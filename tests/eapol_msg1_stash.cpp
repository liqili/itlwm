// The stash for a 4-way Message 1 that outran the supplicant's PMK
// (include/EAPOLMsg1Stash.hpp, plan G5; the kernel keeps the same code in ieee80211_pae_input.c).
#include <EAPOLMsg1Stash.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
using ItlEAPOL::Msg1Stash;

static const uint8_t kBss[6] = {1, 2, 3, 4, 5, 6};
static const uint8_t kOther[6] = {7, 8, 9, 10, 11, 12};

int main() {
    uint8_t frame[121];   // the fixed header plus a PMKID KDE
    for (unsigned i = 0; i < sizeof(frame); ++i) frame[i] = uint8_t(i);
    const uint8_t *bytes;
    uint16_t length;

    Msg1Stash stash;
    // Nothing stashed: nothing to hand over.
    assert(!stash.take(kBss, 1000, &bytes, &length));
    // Keep one, hand it over exactly once, to the same BSS.
    assert(stash.stash(frame, sizeof(frame), kBss, 1000));
    assert(stash.take(kBss, 1001, &bytes, &length) && length == sizeof(frame) &&
           memcmp(bytes, frame, length) == 0);
    assert(!stash.take(kBss, 1002, &bytes, &length) && "taken once");
    // Only the newest Message 1 survives: the AP retransmits with a fresh nonce layout,
    // and the answer must be built from what the AP sent last.
    assert(stash.stash(frame, 99, kBss, 2000));
    uint8_t newer[110];
    memset(newer, 0xAA, sizeof(newer));
    assert(stash.stash(newer, sizeof(newer), kBss, 2100));
    assert(stash.take(kBss, 2101, &bytes, &length) && length == sizeof(newer) &&
           bytes[0] == 0xAA);
    // Too big to keep: refused, and the old stash stays there for its BSS.
    assert(stash.stash(frame, sizeof(frame), kBss, 2500));
    assert(!stash.stash(frame, Msg1Stash::kMaxFrame + 1, kBss, 2600));
    assert(stash.take(kBss, 3001, &bytes, &length) && length == sizeof(frame));
    // A frame for another BSS is never this join's answer.
    assert(stash.stash(frame, sizeof(frame), kBss, 4000));
    assert(!stash.take(kOther, 4001, &bytes, &length) && "the stash stays for its BSS");
    assert(stash.take(kBss, 4001, &bytes, &length));
    // Two seconds: the AP's retransmissions stop before then, so an older frame is stale.
    assert(stash.stash(frame, sizeof(frame), kBss, 5000));
    assert(!stash.take(kBss, 7001, &bytes, &length) && "expired");
    assert(!stash.take(kBss, 7002, &bytes, &length) && "the expiry cleared it");
    // Exactly two seconds old is still answered; one millisecond over is not.
    assert(stash.stash(frame, sizeof(frame), kBss, 8000));
    assert(stash.take(kBss, 8000 + Msg1Stash::kLifetimeMs, &bytes, &length));
    assert(stash.stash(frame, sizeof(frame), kBss, 9000));
    assert(!stash.take(kBss, 9001 + Msg1Stash::kLifetimeMs, &bytes, &length));
    // Leaving clears it: a new join must not answer the old network's Message 1.
    assert(stash.stash(frame, sizeof(frame), kBss, 10000));
    stash.clear();
    assert(!stash.take(kBss, 10001, &bytes, &length));
    // Wraparound of the 32-bit millisecond clock reads as fresh, not as expired.
    assert(stash.stash(frame, sizeof(frame), kBss, 0xFFFFFF00u));
    assert(stash.take(kBss, 0x100u, &bytes, &length));   // 0x200 ms later, wrapped
    puts("eapol_msg1_stash: newest kept, once, same BSS, inside 2 s, cleared on leave (host)");
}
