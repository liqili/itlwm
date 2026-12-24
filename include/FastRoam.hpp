// Fast roaming for the station: 802.11r (Fast BSS Transition), 802.11k (radio measurement) and
// 802.11v (BSS transition management). Frame building, parsing and key derivation only, with the
// crypto passed in, so the host tests run the same code as the kext (itl80211/.../ieee80211_fastroam.c).
//
// What the driver does with it (docs/FAST-ROAMING.md):
//  - 802.11r: when the AP advertises a Mobility Domain element and FT-PSK or FT-802.1X, the first
//    association in the domain uses the FT AKM ("initial mobility domain association": MDE in the
//    association request, PMK-R0/PMK-R1/PTK from the FT key hierarchy, MDE+FTE in 4-way message 2).
//    net80211's own roam (background scan, then switch to a better AP of the same network) then
//    moves to an AP of the same domain with FT authentication (algorithm 2) and a Reassociation
//    Request carrying the FTE MIC; the keys come in the Reassociation Response, so no 4-way
//    handshake and, on 802.1X, no new EAP login.
//  - 802.11k: the association request carries RM Enabled Capabilities when the AP has them; the
//    driver answers beacon (from its scan cache) and link measurement requests and asks the AP for
//    its neighbour report once the link is up.
//  - 802.11v: the association request says BSS Transition when the AP supports it; a BSS
//    Transition Management Request starts a roam scan, the driver answers with the target it picked
//    (or "no suitable candidate") and moves there.
//
// Key hierarchy (IEEE 802.11-2020 12.7.1.7), SHA-256 AKMs only (FT-802.1X 00-0F-AC:3, FT-PSK :4),
// checked against hostapd's wpa_derive_pmk_r0/wpa_derive_pmk_r1/wpa_pmk_r1_to_ptk/wpa_ft_mic:
//   R0-Key-Data = KDF-384(XXKey, "FT-R0", SSIDlen || SSID || MDID || R0KHlen || R0KH-ID || S0KH-ID)
//   PMK-R0 = R0-Key-Data[0..32), PMKR0Name = Truncate-128(SHA-256("FT-R0N" || R0-Key-Data[32..48)))
//   PMK-R1 = KDF-256(PMK-R0, "FT-R1", R1KH-ID || S1KH-ID)
//   PMKR1Name = Truncate-128(SHA-256("FT-R1N" || PMKR0Name || R1KH-ID || S1KH-ID))
//   PTK = KDF-384(PMK-R1, "FT-PTK", SNonce || ANonce || BSSID || STA-ADDR)  (KCK 16 | KEK 16 | TK 16)
//   MIC = AES-128-CMAC(KCK, STA-ADDR || BSSID || seq || RSNE || MDE || FTE with a zero MIC)
// XXKey is the PSK for FT-PSK and the second 256 bits of the MSK for FT-802.1X.
#ifndef ITL_FAST_ROAM_HPP
#define ITL_FAST_ROAM_HPP

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace ItlFastRoam {

enum : uint8_t {
    kElemSsid = 0, kElemTpcReport = 35, kElemMeasReq = 38, kElemMeasRep = 39, kElemRsn = 48,
    kElemNeighbor = 52, kElemMde = 54, kElemFte = 55, kElemRmCaps = 70, kElemExtCaps = 127,
    kElemRsnxe = 244,
};
enum : uint8_t { kCatRm = 5, kCatWnm = 10 };
enum : uint8_t {
    kRmMeasReq = 0, kRmMeasRep = 1, kRmLinkReq = 2, kRmLinkRep = 3, kRmNeighborReq = 4, kRmNeighborRep = 5,
};
enum : uint8_t { kWnmBtmQuery = 6, kWnmBtmReq = 7, kWnmBtmResp = 8 };
enum : uint8_t { kAkmFt8021x = 3, kAkmFtPsk = 4 };
enum : uint16_t { kAuthAlgFt = 2 };
enum : uint8_t {   // BSS Transition Management status codes (Table 9-428)
    kBtmAccept = 0, kBtmRejectUnspecified = 1, kBtmRejectNoCandidate = 7,
};

static const size_t kPmkLen = 32, kPmkNameLen = 16, kNonceLen = 32, kPtkLen = 48, kMaxR0kh = 48;
static const size_t kMaxIe = 2 + 255;

// The crypto the code needs, filled in by the kernel glue (net80211's crypto) or the tests
// (CommonCrypto). Every pointer must be set.
struct Crypto {
    // IEEE 802.11 KDF over HMAC-SHA-256: HMAC(key, i(LE16) || label || context || bits(LE16)).
    void (*kdf)(const uint8_t *key, size_t keyLen, const uint8_t *label, size_t labelLen,
                const uint8_t *context, size_t contextLen, uint8_t *out, size_t outLen);
    // SHA-256 over the concatenation of n parts.
    void (*sha256)(const uint8_t *const *parts, const size_t *lengths, size_t n, uint8_t out[32]);
    // AES-128-CMAC over the concatenation of n parts.
    void (*cmac)(const uint8_t key[16], const uint8_t *const *parts, const size_t *lengths, size_t n,
                 uint8_t out[16]);
    // RFC 3394 unwrap of length bytes (a multiple of 8, at least 24) into length - 8 bytes.
    bool (*unwrap)(const uint8_t kek[16], const uint8_t *in, size_t length, uint8_t *out);
};

// ---------------------------------------------------------------- elements

// The element with this ID in a list of elements, or null. A truncated list ends the search.
inline const uint8_t *findElement(const uint8_t *ies, size_t length, uint8_t id)
{
    size_t off = 0;
    while (ies && off + 2 <= length) {
        const size_t len = ies[off + 1];
        if (off + 2 + len > length)
            return nullptr;
        if (ies[off] == id)
            return ies + off;
        off += 2 + len;
    }
    return nullptr;
}

struct Mde {
    uint8_t mdid[2] = {};
    uint8_t capability = 0;   // bit 0: FT over the DS, bit 1: resource request protocol
};

inline bool parseMde(const uint8_t *element, Mde &out)
{
    if (!element || element[0] != kElemMde || element[1] != 3)
        return false;
    out.mdid[0] = element[2];
    out.mdid[1] = element[3];
    out.capability = element[4];
    return true;
}

inline size_t writeMde(uint8_t *out, const Mde &mde)
{
    out[0] = kElemMde; out[1] = 3;
    out[2] = mde.mdid[0]; out[3] = mde.mdid[1]; out[4] = mde.capability;
    return 5;
}

// An FTE with a 16-byte MIC (the SHA-256 AKMs). Subelements point into the parsed frame.
struct Fte {
    uint8_t micControl[2] = {};
    uint8_t mic[16] = {};
    uint8_t anonce[kNonceLen] = {};
    uint8_t snonce[kNonceLen] = {};
    uint8_t r1kh[6] = {};
    bool hasR1kh = false;
    uint8_t r0kh[kMaxR0kh] = {};
    uint8_t r0khLength = 0;
    const uint8_t *gtk = nullptr;    // GTK subelement body (Key Info, Key Length, RSC, Wrapped Key)
    uint8_t gtkLength = 0;
    const uint8_t *igtk = nullptr;   // IGTK subelement body (Key ID, IPN, Key Length, Wrapped Key)
    uint8_t igtkLength = 0;
};

static const size_t kFteFixed = 2 + 16 + kNonceLen + kNonceLen;   // 82

inline bool parseFte(const uint8_t *element, Fte &out)
{
    if (!element || element[0] != kElemFte || element[1] < kFteFixed)
        return false;
    const uint8_t *body = element + 2;
    const size_t length = element[1];
    out = Fte();
    memcpy(out.micControl, body, 2);
    memcpy(out.mic, body + 2, 16);
    memcpy(out.anonce, body + 18, kNonceLen);
    memcpy(out.snonce, body + 50, kNonceLen);
    size_t off = kFteFixed;
    while (off < length) {
        if (off + 2 > length || off + 2 + body[off + 1] > length)
            return false;
        const uint8_t id = body[off], len = body[off + 1];
        const uint8_t *data = body + off + 2;
        switch (id) {
        case 1:   // R1KH-ID
            if (len != 6) return false;
            memcpy(out.r1kh, data, 6);
            out.hasR1kh = true;
            break;
        case 2:   // GTK
            out.gtk = data; out.gtkLength = len;
            break;
        case 3:   // R0KH-ID
            if (len < 1 || len > kMaxR0kh) return false;
            memcpy(out.r0kh, data, len);
            out.r0khLength = len;
            break;
        case 4:   // IGTK
            out.igtk = data; out.igtkLength = len;
            break;
        default:  // OCI, BIGTK and the rest: not used
            break;
        }
        off += 2 + len;
    }
    return true;
}

// An FTE with the fixed fields and the R1KH-ID/R0KH-ID subelements; null pointers write zeros and
// leave the R1KH-ID out. Returns the element's size.
inline size_t writeFte(uint8_t *out, const uint8_t micControl[2], const uint8_t *mic,
                       const uint8_t *anonce, const uint8_t *snonce, const uint8_t *r1kh,
                       const uint8_t *r0kh, size_t r0khLength)
{
    uint8_t *p = out + 2;
    memcpy(p, micControl, 2); p += 2;
    if (mic) memcpy(p, mic, 16); else memset(p, 0, 16);
    p += 16;
    if (anonce) memcpy(p, anonce, kNonceLen); else memset(p, 0, kNonceLen);
    p += kNonceLen;
    if (snonce) memcpy(p, snonce, kNonceLen); else memset(p, 0, kNonceLen);
    p += kNonceLen;
    if (r1kh) {
        *p++ = 1; *p++ = 6;
        memcpy(p, r1kh, 6); p += 6;
    }
    *p++ = 3; *p++ = uint8_t(r0khLength);
    memcpy(p, r0kh, r0khLength); p += r0khLength;
    out[0] = kElemFte;
    out[1] = uint8_t(p - out - 2);
    return size_t(p - out);
}

// The RSNE the station sends on an FT association: one pairwise cipher, one FT AKM, an optional
// PMKID (PMKR0Name in FT authentication, PMKR1Name in the reassociation request and message 2) and,
// on an MFP-capable card, BIP as net80211's own RSNE writes it.
struct RsnParams {
    uint8_t groupCipher = 4;    // suite type under 00-0F-AC: 2 TKIP, 4 CCMP
    uint8_t pairwiseCipher = 4;
    uint8_t akm = kAkmFtPsk;
    uint16_t capabilities = 0;
    bool groupMgmtCipher = false;
};

inline size_t writeRsne(uint8_t *out, const RsnParams &p, const uint8_t *pmkid)
{
    uint8_t *q = out + 2;
    *q++ = 1; *q++ = 0;                                     // version 1
    *q++ = 0x00; *q++ = 0x0f; *q++ = 0xac; *q++ = p.groupCipher;
    *q++ = 1; *q++ = 0;
    *q++ = 0x00; *q++ = 0x0f; *q++ = 0xac; *q++ = p.pairwiseCipher;
    *q++ = 1; *q++ = 0;
    *q++ = 0x00; *q++ = 0x0f; *q++ = 0xac; *q++ = p.akm;
    *q++ = uint8_t(p.capabilities); *q++ = uint8_t(p.capabilities >> 8);
    if (pmkid) {
        *q++ = 1; *q++ = 0;
        memcpy(q, pmkid, kPmkNameLen); q += kPmkNameLen;
    }
    if (p.groupMgmtCipher) {
        if (!pmkid) { *q++ = 0; *q++ = 0; }
        *q++ = 0x00; *q++ = 0x0f; *q++ = 0xac; *q++ = 6;   // BIP-CMAC-128
    }
    out[0] = kElemRsn;
    out[1] = uint8_t(q - out - 2);
    return size_t(q - out);
}
static const size_t kMaxRsne = 2 + 2 + 4 + 2 + 4 + 2 + 4 + 2 + 2 + 16 + 4;   // 44

// The FT AKMs an RSNE offers (bit 0: FT-802.1X, bit 1: FT-PSK), and its first PMKID if wanted.
inline unsigned rsneFtAkms(const uint8_t *rsne, const uint8_t **pmkid = nullptr)
{
    if (pmkid) *pmkid = nullptr;
    if (!rsne || rsne[0] != kElemRsn || rsne[1] < 2 + 4 + 2)
        return 0;
    const uint8_t *p = rsne + 2, *end = rsne + 2 + rsne[1];
    p += 2 + 4;
    if (p + 2 > end) return 0;
    size_t n = size_t(p[0] | p[1] << 8); p += 2;
    if (size_t(end - p) < 4 * n) return 0;
    p += 4 * n;
    if (p + 2 > end) return 0;
    n = size_t(p[0] | p[1] << 8); p += 2;
    if (size_t(end - p) < 4 * n) return 0;
    unsigned akms = 0;
    for (size_t i = 0; i < n; ++i, p += 4)
        if (p[0] == 0x00 && p[1] == 0x0f && p[2] == 0xac)
            akms |= p[3] == kAkmFt8021x ? 1u : p[3] == kAkmFtPsk ? 2u : 0u;
    if (pmkid && p + 4 <= end) {
        p += 2;   // RSN capabilities
        const size_t count = size_t(p[0] | p[1] << 8);
        if (count >= 1 && p + 2 + kPmkNameLen <= end)
            *pmkid = p + 2;
    }
    return akms;
}

// The same RSNE without its PMKID list (an FT message 3 adds PMKR1Name to the beacon's RSNE).
// Returns false if the element is malformed. out must hold kMaxIe bytes.
inline bool rsneWithoutPmkid(const uint8_t *rsne, uint8_t *out, size_t *outLength)
{
    if (!rsne || rsne[0] != kElemRsn)
        return false;
    const uint8_t *body = rsne + 2, *end = rsne + 2 + rsne[1], *p = body + 2 + 4;
    for (int list = 0; list < 2; ++list) {
        if (p + 2 > end) { memcpy(out, rsne, 2 + rsne[1]); *outLength = 2 + rsne[1]; return true; }
        const size_t n = size_t(p[0] | p[1] << 8);
        if (size_t(end - p - 2) < 4 * n) return false;
        p += 2 + 4 * n;
    }
    if (p + 2 > end) { memcpy(out, rsne, 2 + rsne[1]); *outLength = 2 + rsne[1]; return true; }
    p += 2;   // capabilities
    const uint8_t *afterCaps = p;
    if (p + 2 > end) { memcpy(out, rsne, 2 + rsne[1]); *outLength = 2 + rsne[1]; return true; }
    const size_t count = size_t(p[0] | p[1] << 8);
    if (size_t(end - p - 2) < kPmkNameLen * count) return false;
    const uint8_t *tail = p + 2 + kPmkNameLen * count;
    size_t length = size_t(afterCaps - body);
    memcpy(out + 2, body, length);
    if (tail < end) {   // a group management cipher follows: keep an empty PMKID list before it
        out[2 + length] = 0; out[3 + length] = 0;
        memcpy(out + 4 + length, tail, size_t(end - tail));
        length += 2 + size_t(end - tail);
    }
    out[0] = kElemRsn;
    out[1] = uint8_t(length);
    *outLength = 2 + length;
    return true;
}

// ---------------------------------------------------------------- key hierarchy

struct R0 {
    uint8_t pmkR0[kPmkLen] = {};
    uint8_t pmkR0Name[kPmkNameLen] = {};
};

inline bool deriveR0(const Crypto &c, const uint8_t xxkey[kPmkLen], const uint8_t *ssid, size_t ssidLength,
                     const uint8_t mdid[2], const uint8_t *r0kh, size_t r0khLength, const uint8_t s0kh[6],
                     R0 &out)
{
    if (ssidLength > 32 || r0khLength < 1 || r0khLength > kMaxR0kh)
        return false;
    uint8_t context[1 + 32 + 2 + 1 + kMaxR0kh + 6];
    size_t n = 0;
    context[n++] = uint8_t(ssidLength);
    memcpy(context + n, ssid, ssidLength); n += ssidLength;
    memcpy(context + n, mdid, 2); n += 2;
    context[n++] = uint8_t(r0khLength);
    memcpy(context + n, r0kh, r0khLength); n += r0khLength;
    memcpy(context + n, s0kh, 6); n += 6;
    uint8_t data[kPmkLen + 16];
    c.kdf(xxkey, kPmkLen, reinterpret_cast<const uint8_t *>("FT-R0"), 5, context, n, data, sizeof(data));
    memcpy(out.pmkR0, data, kPmkLen);
    const uint8_t *parts[2] = {reinterpret_cast<const uint8_t *>("FT-R0N"), data + kPmkLen};
    const size_t lengths[2] = {6, 16};
    uint8_t hash[32];
    c.sha256(parts, lengths, 2, hash);
    memcpy(out.pmkR0Name, hash, kPmkNameLen);
    memset(data, 0, sizeof(data));
    return true;
}

inline void deriveR1(const Crypto &c, const R0 &r0, const uint8_t r1kh[6], const uint8_t s1kh[6],
                     uint8_t pmkR1[kPmkLen], uint8_t pmkR1Name[kPmkNameLen])
{
    uint8_t context[12];
    memcpy(context, r1kh, 6);
    memcpy(context + 6, s1kh, 6);
    c.kdf(r0.pmkR0, kPmkLen, reinterpret_cast<const uint8_t *>("FT-R1"), 5, context, 12, pmkR1, kPmkLen);
    const uint8_t *parts[4] = {reinterpret_cast<const uint8_t *>("FT-R1N"), r0.pmkR0Name, r1kh, s1kh};
    const size_t lengths[4] = {6, kPmkNameLen, 6, 6};
    uint8_t hash[32];
    c.sha256(parts, lengths, 4, hash);
    memcpy(pmkR1Name, hash, kPmkNameLen);
}

inline void derivePtk(const Crypto &c, const uint8_t pmkR1[kPmkLen], const uint8_t snonce[kNonceLen],
                      const uint8_t anonce[kNonceLen], const uint8_t bssid[6], const uint8_t sta[6],
                      uint8_t ptk[kPtkLen])
{
    uint8_t context[2 * kNonceLen + 12];
    memcpy(context, snonce, kNonceLen);
    memcpy(context + kNonceLen, anonce, kNonceLen);
    memcpy(context + 2 * kNonceLen, bssid, 6);
    memcpy(context + 2 * kNonceLen + 6, sta, 6);
    c.kdf(pmkR1, kPmkLen, reinterpret_cast<const uint8_t *>("FT-PTK"), 6, context, sizeof(context), ptk, kPtkLen);
}

// The FTE MIC over STA || BSSID || seq || RSNE || MDE || FTE (its MIC zeroed) [|| RSNXE].
inline bool ftMic(const Crypto &c, const uint8_t kck[16], const uint8_t sta[6], const uint8_t bssid[6],
                  uint8_t seq, const uint8_t *rsne, const uint8_t *mde, const uint8_t *fte,
                  const uint8_t *rsnxe, uint8_t mic[16])
{
    if (!rsne || !mde || !fte || fte[1] < kFteFixed)
        return false;
    static const uint8_t zero[16] = {};
    const uint8_t *parts[9] = {sta, bssid, &seq, rsne, mde, fte, zero, fte + 4 + 16, rsnxe};
    const size_t lengths[9] = {6, 6, 1, size_t(2 + rsne[1]), size_t(2 + mde[1]), 4, 16,
                               size_t(fte[1] - 2 - 16), rsnxe ? size_t(2 + rsnxe[1]) : 0};
    c.cmac(kck, parts, lengths, rsnxe ? 9 : 8, mic);
    return true;
}

// ---------------------------------------------------------------- group keys from an FTE

struct GroupKey {
    uint8_t id = 0;
    uint8_t length = 0;
    uint8_t key[32] = {};
    uint8_t rsc[8] = {};     // GTK: receive sequence counter; IGTK: IPN in the first six bytes
};

// GTK subelement: Key Info (2) | Key Length (1) | RSC (8) | Wrapped Key.
inline bool unwrapGtk(const Crypto &c, const uint8_t kek[16], const uint8_t *sub, size_t length, GroupKey &out)
{
    if (!sub || length < 11 + 24)
        return false;
    const size_t wrapped = length - 11;
    if (wrapped % 8 || wrapped > 8 + 40)
        return false;
    const uint8_t keyLength = sub[2];
    if (keyLength < 5 || keyLength > 32 || keyLength > wrapped - 8)
        return false;
    uint8_t plain[40];
    if (!c.unwrap(kek, sub + 11, wrapped, plain))
        return false;
    out = GroupKey();
    out.id = sub[0] & 3;
    out.length = keyLength;
    memcpy(out.key, plain, keyLength);
    memcpy(out.rsc, sub + 3, 8);
    memset(plain, 0, sizeof(plain));
    return true;
}

// IGTK subelement: Key ID (2) | IPN (6) | Key Length (1) | Wrapped Key (24).
inline bool unwrapIgtk(const Crypto &c, const uint8_t kek[16], const uint8_t *sub, size_t length, GroupKey &out)
{
    if (!sub || length != 9 + 24 || sub[8] != 16)
        return false;
    const uint16_t id = uint16_t(sub[0] | sub[1] << 8);
    if (id != 4 && id != 5)
        return false;
    uint8_t plain[16];
    if (!c.unwrap(kek, sub + 9, 24, plain))
        return false;
    out = GroupKey();
    out.id = uint8_t(id);
    out.length = 16;
    memcpy(out.key, plain, 16);
    memcpy(out.rsc, sub + 2, 6);
    memset(plain, 0, sizeof(plain));
    return true;
}

// ---------------------------------------------------------------- the FT session

struct Session {
    enum Phase : uint8_t { Idle, AuthSent, AuthDone, ReassocSent };

    // The mobility domain of the current association. Set when the FT AKM is chosen.
    bool active = false;
    uint8_t akm = 0;
    Mde mde;
    uint8_t ssid[32] = {};
    uint8_t ssidLength = 0;
    uint8_t sta[6] = {};
    // From the initial association's response (or the last FT roam).
    uint8_t r0kh[kMaxR0kh] = {};
    uint8_t r0khLength = 0;
    uint8_t r1kh[6] = {};
    bool haveKhIds = false;
    uint8_t assocFte[kMaxIe] = {};       // echoed in 4-way message 2
    size_t assocFteLength = 0;
    // Keys. haveR0 means a roam inside the domain can use FT.
    R0 r0;
    bool haveR0 = false;
    uint8_t pmkR1[kPmkLen] = {};
    uint8_t pmkR1Name[kPmkNameLen] = {};
    uint8_t ptk[kPtkLen] = {};
    // A roam in progress.
    Phase phase = Idle;
    uint8_t target[6] = {};
    uint8_t current[6] = {};
    uint8_t anonce[kNonceLen] = {};
    uint8_t snonce[kNonceLen] = {};

    void wipeKeys()
    {
        memset(&r0, 0, sizeof(r0));
        memset(pmkR1, 0, sizeof(pmkR1));
        memset(pmkR1Name, 0, sizeof(pmkR1Name));
        memset(ptk, 0, sizeof(ptk));
        haveR0 = false;
    }
    void reset()
    {
        wipeKeys();
        *this = Session();
    }

    // The FT AKM was chosen for an association to an AP in this domain (initial or after a failed
    // FT roam: a new initial mobility domain association).
    void beginInitial(uint8_t ftAkm, const Mde &domain, const uint8_t *networkSsid, size_t length,
                      const uint8_t station[6])
    {
        const bool sameDomain = active && akm == ftAkm && !memcmp(mde.mdid, domain.mdid, 2) &&
            ssidLength == length && !memcmp(ssid, networkSsid, length) && !memcmp(sta, station, 6);
        if (!sameDomain) {
            reset();
            memcpy(ssid, networkSsid, length > 32 ? 32 : length);
            ssidLength = uint8_t(length > 32 ? 32 : length);
            memcpy(sta, station, 6);
        }
        active = true;
        akm = ftAkm;
        mde = domain;
        phase = Idle;
        haveKhIds = false;
        assocFteLength = 0;
    }

    // The (re)association response of an initial association: keep its R0KH-ID, R1KH-ID and FTE.
    bool onInitialAssocResponse(const uint8_t *ies, size_t length)
    {
        Mde echoed;
        if (!parseMde(findElement(ies, length, kElemMde), echoed) || memcmp(echoed.mdid, mde.mdid, 2))
            return false;
        const uint8_t *element = findElement(ies, length, kElemFte);
        Fte fte;
        if (!parseFte(element, fte) || !fte.hasR1kh || !fte.r0khLength)
            return false;
        memcpy(r0kh, fte.r0kh, fte.r0khLength);
        r0khLength = fte.r0khLength;
        memcpy(r1kh, fte.r1kh, 6);
        memcpy(assocFte, element, 2 + element[1]);
        assocFteLength = 2 + element[1];
        haveKhIds = true;
        return true;
    }

    // 4-way message 1 of an initial association: the PTK from XXKey through PMK-R0 and PMK-R1.
    bool deriveInitialPtk(const Crypto &c, const uint8_t xxkey[kPmkLen], const uint8_t bssid[6],
                          const uint8_t anonceIn[kNonceLen], const uint8_t snonceIn[kNonceLen],
                          uint8_t out[kPtkLen])
    {
        if (!active || !haveKhIds)
            return false;
        R0 derived;
        if (!deriveR0(c, xxkey, ssid, ssidLength, mde.mdid, r0kh, r0khLength, sta, derived))
            return false;
        r0 = derived;
        haveR0 = true;
        deriveR1(c, r0, r1kh, sta, pmkR1, pmkR1Name);
        derivePtk(c, pmkR1, snonceIn, anonceIn, bssid, sta, ptk);
        memcpy(out, ptk, kPtkLen);
        memset(&derived, 0, sizeof(derived));
        return true;
    }

    // Key Data of 4-way message 2: RSNE with PMKR1Name, MDE, and the FTE of the association response.
    size_t message2KeyData(const RsnParams &rsn, uint8_t *out) const
    {
        if (!active || !haveKhIds)
            return 0;
        size_t n = writeRsne(out, rsn, pmkR1Name);
        n += writeMde(out + n, mde);
        memcpy(out + n, assocFte, assocFteLength);
        return n + assocFteLength;
    }

    // Whether a roam to this AP can use FT.
    bool canRoamTo(const Mde &domain, const uint8_t *networkSsid, size_t length) const
    {
        return active && haveR0 && haveKhIds && phase == Idle && !memcmp(domain.mdid, mde.mdid, 2) &&
            length == ssidLength && !memcmp(networkSsid, ssid, length);
    }

    void beginRoam(const uint8_t targetBssid[6], const uint8_t currentBssid[6], const uint8_t snonceIn[kNonceLen])
    {
        memcpy(target, targetBssid, 6);
        memcpy(current, currentBssid, 6);
        memcpy(snonce, snonceIn, kNonceLen);
        memset(anonce, 0, sizeof(anonce));
        phase = AuthSent;
    }
    void abortRoam() { phase = Idle; }
    bool roamingTo(const uint8_t bssid[6]) const { return phase != Idle && !memcmp(bssid, target, 6); }

    // FT authentication request elements: RSNE (PMKR0Name), MDE, FTE (SNonce, R0KH-ID).
    size_t authRequestElements(const RsnParams &rsn, uint8_t *out) const
    {
        static const uint8_t noMic[2] = {};
        size_t n = writeRsne(out, rsn, r0.pmkR0Name);
        n += writeMde(out + n, mde);
        n += writeFte(out + n, noMic, nullptr, nullptr, snonce, nullptr, r0kh, r0khLength);
        return n;
    }

    // FT authentication response (sequence 2). On success the PTK for the target is ready.
    bool onAuthResponse(const Crypto &c, const uint8_t *ies, size_t length)
    {
        if (phase != AuthSent)
            return false;
        Mde echoed;
        Fte fte;
        const uint8_t *pmkid = nullptr;
        if (!parseMde(findElement(ies, length, kElemMde), echoed) || memcmp(echoed.mdid, mde.mdid, 2) ||
            !parseFte(findElement(ies, length, kElemFte), fte) || !fte.hasR1kh ||
            memcmp(fte.snonce, snonce, kNonceLen) || fte.r0khLength != r0khLength ||
            memcmp(fte.r0kh, r0kh, r0khLength) ||
            !rsneFtAkms(findElement(ies, length, kElemRsn), &pmkid) ||
            (pmkid && memcmp(pmkid, r0.pmkR0Name, kPmkNameLen)))
            return false;
        memcpy(anonce, fte.anonce, kNonceLen);
        memcpy(r1kh, fte.r1kh, 6);
        deriveR1(c, r0, r1kh, sta, pmkR1, pmkR1Name);
        derivePtk(c, pmkR1, snonce, anonce, target, sta, ptk);
        phase = AuthDone;
        return true;
    }

    // Reassociation request elements: RSNE (PMKR1Name), MDE, FTE (MIC over the three, seq 5).
    size_t reassocElements(const Crypto &c, const RsnParams &rsn, uint8_t *out)
    {
        if (phase != AuthDone && phase != ReassocSent)
            return 0;
        static const uint8_t control[2] = {0, 3};   // three elements under the MIC
        const size_t rsneLength = writeRsne(out, rsn, pmkR1Name);
        const size_t mdeLength = writeMde(out + rsneLength, mde);
        uint8_t *fte = out + rsneLength + mdeLength;
        const size_t fteLength = writeFte(fte, control, nullptr, anonce, snonce, r1kh, r0kh, r0khLength);
        uint8_t mic[16];
        ftMic(c, ptk, sta, target, 5, out, out + rsneLength, fte, nullptr, mic);
        memcpy(fte + 4, mic, 16);
        phase = ReassocSent;
        return rsneLength + mdeLength + fteLength;
    }

    // Reassociation response: check the MIC (seq 6) and unwrap the group keys. On success the roam
    // is done and the PTK in ptk[] (KCK | KEK | TK) is the new pairwise key.
    bool onReassocResponse(const Crypto &c, const uint8_t *ies, size_t length, GroupKey &gtk,
                           GroupKey &igtk, bool &haveIgtk)
    {
        haveIgtk = false;
        if (phase != ReassocSent)
            return false;
        const uint8_t *rsne = findElement(ies, length, kElemRsn);
        const uint8_t *mdeElement = findElement(ies, length, kElemMde);
        const uint8_t *fteElement = findElement(ies, length, kElemFte);
        const uint8_t *rsnxe = findElement(ies, length, kElemRsnxe);
        Mde echoed;
        Fte fte;
        const uint8_t *pmkid = nullptr;
        if (!rsne || !parseMde(mdeElement, echoed) || memcmp(echoed.mdid, mde.mdid, 2) ||
            !parseFte(fteElement, fte) || memcmp(fte.anonce, anonce, kNonceLen) ||
            memcmp(fte.snonce, snonce, kNonceLen) || !fte.hasR1kh || memcmp(fte.r1kh, r1kh, 6) ||
            !rsneFtAkms(rsne, &pmkid) || (pmkid && memcmp(pmkid, pmkR1Name, kPmkNameLen)))
            return false;
        const uint8_t count = fte.micControl[1];
        if (count != 3 && !(count == 4 && rsnxe))
            return false;
        uint8_t mic[16];
        if (!ftMic(c, ptk, sta, target, 6, rsne, mdeElement, fteElement, count == 4 ? rsnxe : nullptr, mic))
            return false;
        uint8_t diff = 0;
        for (int i = 0; i < 16; ++i) diff |= uint8_t(mic[i] ^ fte.mic[i]);
        if (diff)
            return false;
        if (!unwrapGtk(c, ptk + 16, fte.gtk, fte.gtkLength, gtk))
            return false;
        if (fte.igtk) {
            if (!unwrapIgtk(c, ptk + 16, fte.igtk, fte.igtkLength, igtk))
                return false;
            haveIgtk = true;
        }
        phase = Idle;
        return true;
    }
};

// ---------------------------------------------------------------- 802.11k and 802.11v

// RM Enabled Capabilities: link measurement, neighbour report, beacon passive/active/table.
inline size_t writeRmCaps(uint8_t *out)
{
    static const uint8_t element[7] = {kElemRmCaps, 5, 0x73, 0, 0, 0, 0};
    memcpy(out, element, sizeof(element));
    return sizeof(element);
}
// Extended Capabilities with BSS Transition (bit 19).
inline size_t writeExtCaps(uint8_t *out)
{
    static const uint8_t element[5] = {kElemExtCaps, 3, 0, 0, 0x08};
    memcpy(out, element, sizeof(element));
    return sizeof(element);
}
inline bool apHasRm(const uint8_t *ies, size_t length)
{
    const uint8_t *e = findElement(ies, length, kElemRmCaps);
    return e && e[1] >= 1;
}
inline bool apHasNeighborReport(const uint8_t *ies, size_t length)
{
    const uint8_t *e = findElement(ies, length, kElemRmCaps);
    return e && e[1] >= 1 && (e[2] & 0x02);
}
inline bool apHasBtm(const uint8_t *ies, size_t length)
{
    const uint8_t *e = findElement(ies, length, kElemExtCaps);
    return e && e[1] >= 3 && (e[4] & 0x08);
}

// One BSS the driver knows, for beacon reports and transition choices.
struct Bss {
    uint8_t bssid[6] = {};
    uint8_t channel = 0;
    uint8_t opClass = 0;
    int8_t rssi = -100;          // dBm
    uint8_t ssid[32] = {};
    uint8_t ssidLength = 0;
    uint8_t phyType = 0;         // 4 OFDM, 7 HT, 9 VHT, 14 HE
    uint64_t tsf = 0;
    uint16_t beaconInterval = 100;
    uint16_t capinfo = 0;
    const uint8_t *ies = nullptr;
    uint16_t iesLength = 0;
};

inline uint8_t rcpi(int dbm)
{
    const int value = 2 * (dbm + 110);
    return uint8_t(value < 0 ? 0 : value > 220 ? 220 : value);
}

inline uint8_t opClassFor(uint8_t channel)
{
    // Global operating classes (Table E-4), 20 MHz.
    if (channel >= 1 && channel <= 13) return 81;
    if (channel == 14) return 82;
    if (channel >= 36 && channel <= 48) return 115;
    if (channel >= 52 && channel <= 64) return 118;
    if (channel >= 100 && channel <= 144) return 121;
    if (channel >= 149 && channel <= 165) return 125;
    return 0;
}

struct BeaconRequest {
    uint8_t token = 0;
    uint8_t mode = 0;            // 0 passive, 1 active, 2 table
    uint8_t opClass = 0;
    uint8_t channel = 0;         // 0 or 255: every channel
    uint16_t duration = 0;
    uint8_t bssid[6] = {};
    uint8_t ssid[32] = {};
    uint8_t ssidLength = 0;
    bool hasSsid = false;
    uint8_t detail = 2;          // reporting detail; absent means 2 (all fields and elements)
    uint8_t requested[64] = {};  // element IDs of a Request subelement (detail 1)
    uint8_t requestedCount = 0;
};

inline bool parseBeaconRequest(const uint8_t *body, size_t length, BeaconRequest &out)
{
    // Operating Class | Channel | Randomization Interval (2) | Duration (2) | Mode | BSSID | subelements
    if (length < 13)
        return false;
    out = BeaconRequest();
    out.opClass = body[0];
    out.channel = body[1];
    out.duration = uint16_t(body[4] | body[5] << 8);
    out.mode = body[6];
    memcpy(out.bssid, body + 7, 6);
    size_t off = 13;
    while (off + 2 <= length) {
        const uint8_t id = body[off], len = body[off + 1];
        if (off + 2 + len > length)
            return false;
        const uint8_t *data = body + off + 2;
        if (id == 0 && len <= 32) {
            memcpy(out.ssid, data, len);
            out.ssidLength = len;
            out.hasSsid = true;
        } else if (id == 2 && len == 1) {
            out.detail = data[0];
        } else if (id == 10) {
            const uint8_t n = len > sizeof(out.requested) ? uint8_t(sizeof(out.requested)) : len;
            memcpy(out.requested, data, n);
            out.requestedCount = n;
        }
        off += 2 + len;
    }
    return true;
}

inline bool beaconRequestMatches(const BeaconRequest &r, const Bss &b)
{
    static const uint8_t wildcard[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    if (memcmp(r.bssid, wildcard, 6) && memcmp(r.bssid, b.bssid, 6))
        return false;
    if (r.channel != 0 && r.channel != 255 && r.channel != b.channel)
        return false;
    if (r.hasSsid && r.ssidLength && (r.ssidLength != b.ssidLength || memcmp(r.ssid, b.ssid, r.ssidLength)))
        return false;
    return true;
}

// One Beacon report's Measurement Report element. Returns its size, 0 if it doesn't fit.
inline size_t writeBeaconReport(uint8_t *out, size_t room, uint8_t token, const BeaconRequest &r, const Bss &b)
{
    uint8_t body[3 + 26 + 2 + 224];
    size_t n = 0;
    body[n++] = token;
    body[n++] = 0;          // report mode
    body[n++] = 5;          // beacon
    body[n++] = b.opClass ? b.opClass : opClassFor(b.channel);
    body[n++] = b.channel;
    memset(body + n, 0, 8); n += 8;   // actual measurement start time: from the scan cache, unknown
    body[n++] = uint8_t(r.duration); body[n++] = uint8_t(r.duration >> 8);
    body[n++] = uint8_t(b.phyType & 0x7f);   // reported frame information: beacon/probe response
    body[n++] = rcpi(b.rssi);
    body[n++] = 255;        // RSNI unknown
    memcpy(body + n, b.bssid, 6); n += 6;
    body[n++] = 0;          // antenna ID
    for (int i = 0; i < 4; ++i) body[n++] = uint8_t(b.tsf >> (8 * i));   // parent TSF
    if (r.detail >= 1) {
        uint8_t frame[224];
        size_t f = 0;
        for (int i = 0; i < 8; ++i) frame[f++] = uint8_t(b.tsf >> (8 * i));
        frame[f++] = uint8_t(b.beaconInterval); frame[f++] = uint8_t(b.beaconInterval >> 8);
        frame[f++] = uint8_t(b.capinfo); frame[f++] = uint8_t(b.capinfo >> 8);
        size_t off = 0;
        while (b.ies && off + 2 <= b.iesLength) {
            const size_t len = b.ies[off + 1];
            if (off + 2 + len > b.iesLength)
                break;
            bool want = r.detail >= 2;
            for (uint8_t i = 0; !want && i < r.requestedCount; ++i)
                want = r.requested[i] == b.ies[off];
            if (want && f + 2 + len <= sizeof(frame)) {
                memcpy(frame + f, b.ies + off, 2 + len);
                f += 2 + len;
            }
            off += 2 + len;
        }
        body[n++] = 1;      // Reported Frame Body subelement
        body[n++] = uint8_t(f);
        memcpy(body + n, frame, f);
        n += f;
    }
    if (n > 255 || room < 2 + n)
        return 0;
    out[0] = kElemMeasRep;
    out[1] = uint8_t(n);
    memcpy(out + 2, body, n);
    return 2 + n;
}

// A Radio Measurement Request (category 5, action 0). body starts at the action field. Writes the
// Radio Measurement Report (category first) and returns its size, 0 if nothing is to be sent.
inline size_t answerMeasurementRequest(const uint8_t *body, size_t length, const Bss *bss, size_t count,
                                       uint8_t *out, size_t room)
{
    if (length < 4 || body[0] != kRmMeasReq || room < 3)
        return 0;
    size_t n = 0;
    out[n++] = kCatRm;
    out[n++] = kRmMeasRep;
    out[n++] = body[1];   // dialog token
    size_t off = 4;       // past action, dialog token, number of repetitions
    bool any = false;
    while (off + 2 <= length) {
        const uint8_t id = body[off], len = body[off + 1];
        if (off + 2 + len > length)
            break;
        const uint8_t *e = body + off + 2;
        off += 2 + len;
        if (id != kElemMeasReq || len < 3)
            continue;
        const uint8_t token = e[0], mode = e[1], type = e[2];
        if (mode & 0x02)     // "enable": autonomous reporting control, nothing to measure
            continue;
        BeaconRequest request;
        if (type == 5 && parseBeaconRequest(e + 3, len - 3, request)) {
            size_t reports = 0;
            for (size_t i = 0; i < count; ++i) {
                if (!beaconRequestMatches(request, bss[i]))
                    continue;
                const size_t w = writeBeaconReport(out + n, room - n, token, request, bss[i]);
                if (!w)
                    break;
                n += w;
                ++reports;
            }
            any = true;
            if (reports)
                continue;
            // Nothing matched: an empty report says the measurement ran.
            if (room - n < 5) break;
            out[n++] = kElemMeasRep; out[n++] = 3; out[n++] = token; out[n++] = 0; out[n++] = 5;
            continue;
        }
        // Any other measurement: incapable.
        if (room - n < 5)
            break;
        out[n++] = kElemMeasRep; out[n++] = 3; out[n++] = token; out[n++] = 0x02; out[n++] = type;
        any = true;
    }
    return any ? n : 0;
}

// A Link Measurement Request (action 2). Writes the Link Measurement Report.
inline size_t answerLinkMeasurement(const uint8_t *body, size_t length, int rssiDbm, int txPowerDbm,
                                    uint8_t *out, size_t room)
{
    if (length < 4 || body[0] != kRmLinkReq || room < 11)
        return 0;
    const int margin = rssiDbm + 82;   // above a -82 dBm MCS0 sensitivity
    out[0] = kCatRm;
    out[1] = kRmLinkRep;
    out[2] = body[1];
    out[3] = kElemTpcReport; out[4] = 2;
    out[5] = uint8_t(int8_t(txPowerDbm));
    out[6] = uint8_t(margin < 0 ? 0 : margin > 127 ? 127 : margin);
    out[7] = 0;                 // receive antenna
    out[8] = 0;                 // transmit antenna
    out[9] = rcpi(rssiDbm);
    out[10] = 255;              // RSNI unknown
    return 11;
}

inline size_t writeNeighborRequest(uint8_t token, uint8_t *out)
{
    out[0] = kCatRm; out[1] = kRmNeighborReq; out[2] = token;
    return 3;
}

struct Neighbor {
    uint8_t bssid[6] = {};
    uint32_t info = 0;
    uint8_t opClass = 0;
    uint8_t channel = 0;
    uint8_t phyType = 0;
    int preference = -1;        // BSS Transition Candidate Preference subelement, -1 if absent
};

// Neighbor Report elements in body[0..length). Returns how many were kept (at most max).
inline size_t parseNeighbors(const uint8_t *ies, size_t length, Neighbor *out, size_t max)
{
    size_t n = 0, off = 0;
    while (off + 2 <= length && n < max) {
        const uint8_t id = ies[off], len = ies[off + 1];
        if (off + 2 + len > length)
            break;
        const uint8_t *e = ies + off + 2;
        off += 2 + len;
        if (id != kElemNeighbor || len < 13)
            continue;
        Neighbor &nb = out[n++];
        nb = Neighbor();
        memcpy(nb.bssid, e, 6);
        nb.info = uint32_t(e[6] | e[7] << 8 | e[8] << 16 | uint32_t(e[9]) << 24);
        nb.opClass = e[10];
        nb.channel = e[11];
        nb.phyType = e[12];
        size_t s = 13;
        while (s + 2 <= len) {
            if (s + 2 + e[s + 1] > len)
                break;
            if (e[s] == 3 && e[s + 1] == 1)
                nb.preference = e[s + 2];
            s += 2 + e[s + 1];
        }
    }
    return n;
}

// A Neighbor Report Response (action 5).
inline size_t parseNeighborResponse(const uint8_t *body, size_t length, uint8_t token, Neighbor *out, size_t max)
{
    if (length < 2 || body[0] != kRmNeighborRep || body[1] != token)
        return 0;
    return parseNeighbors(body + 2, length - 2, out, max);
}

struct BtmRequest {
    uint8_t token = 0;
    uint8_t mode = 0;           // bit 0 candidate list, 1 abridged, 2 disassoc imminent, 3 BSS termination, 4 ESS disassoc
    uint16_t disassocTimer = 0;
    uint8_t validity = 0;
    Neighbor candidates[16];
    size_t candidateCount = 0;
    bool valid = false;

    bool candidateList() const { return mode & 0x01; }
    bool abridged() const { return mode & 0x02; }
    bool disassocImminent() const { return mode & 0x04; }
    bool essDisassoc() const { return mode & 0x10; }
    // The AP is about to end this association or go away.
    bool leaving() const { return mode & (0x04 | 0x08 | 0x10); }
};

// A BSS Transition Management Request (body starts at the action field).
inline bool parseBtmRequest(const uint8_t *body, size_t length, BtmRequest &out)
{
    if (length < 6 || body[0] != kWnmBtmReq)
        return false;
    out = BtmRequest();
    out.token = body[1];
    out.mode = body[2];
    out.disassocTimer = uint16_t(body[3] | body[4] << 8);
    out.validity = body[5];
    size_t off = 6;
    if (out.mode & 0x08) {       // BSS Termination Duration subelement
        if (off + 12 > length) return false;
        off += 12;
    }
    if (out.mode & 0x10) {       // Session Information URL
        if (off + 1 > length || off + 1 + body[off] > length) return false;
        off += 1 + body[off];
    }
    if (out.mode & 0x01)
        out.candidateCount = parseNeighbors(body + off, length - off, out.candidates,
                                            sizeof(out.candidates) / sizeof(out.candidates[0]));
    out.valid = true;
    return true;
}

// The transition target for a BTM request among the BSSs the driver just scanned (the caller passes
// only those it can roam to), or -1 to stay. A listed candidate with preference 0 is excluded; on an
// abridged request a BSS not listed counts as preference 0 too. Every target needs minRssi. While the
// AP isn't about to end the association, a move must not cost the connection either: a BSS the AP
// named needs goodRssi or the current AP's signal, one it did not name the current AP's signal.
inline int chooseBtmTarget(const BtmRequest &r, const Bss *bss, size_t count, const uint8_t current[6],
                           int currentRssi, int minRssi = -82, int goodRssi = -70)
{
    int best = -1, bestPref = 0, bestRssi = -128;
    for (size_t i = 0; i < count; ++i) {
        const Bss &b = bss[i];
        if (!memcmp(b.bssid, current, 6) || b.rssi < minRssi)
            continue;
        int pref = r.candidateList() ? (r.abridged() ? 0 : 1) : 1;
        bool named = false;
        for (size_t c = 0; c < r.candidateCount; ++c)
            if (!memcmp(r.candidates[c].bssid, b.bssid, 6)) {
                pref = r.candidates[c].preference < 0 ? 1 : r.candidates[c].preference;
                named = true;
            }
        if (pref <= 0)
            continue;
        if (!r.leaving() && b.rssi < currentRssi && !(named && b.rssi >= goodRssi))
            continue;
        if (pref > bestPref || (pref == bestPref && b.rssi > bestRssi)) {
            best = int(i);
            bestPref = pref;
            bestRssi = b.rssi;
        }
    }
    return best;
}

// The roam target after a background scan that weak signal started (no 802.11v request): the
// strongest of the given BSSs (the caller passes only FT neighbours it can roam to) that is at least
// minRssi and `margin` dB stronger than the current AP, or -1 to stay. The margin keeps the station
// from moving between two APs heard about equally.
inline int chooseWeakRoamTarget(const Bss *bss, size_t count, const uint8_t current[6], int currentRssi,
                                int margin = 8, int minRssi = -75)
{
    int best = -1, bestRssi = -128;
    const int floor = currentRssi + margin > minRssi ? currentRssi + margin : minRssi;
    for (size_t i = 0; i < count; ++i) {
        const Bss &b = bss[i];
        if (!memcmp(b.bssid, current, 6) || b.rssi < floor || b.rssi <= bestRssi)
            continue;
        best = int(i);
        bestRssi = b.rssi;
    }
    return best;
}

// The BSS Transition Management Response (category first).
inline size_t writeBtmResponse(uint8_t token, uint8_t status, const uint8_t *target, uint8_t *out)
{
    size_t n = 0;
    out[n++] = kCatWnm;
    out[n++] = kWnmBtmResp;
    out[n++] = token;
    out[n++] = status;
    out[n++] = 0;   // BSS termination delay
    if (status == kBtmAccept && target) {
        memcpy(out + n, target, 6);
        n += 6;
    }
    return n;
}

} // namespace ItlFastRoam

#endif
