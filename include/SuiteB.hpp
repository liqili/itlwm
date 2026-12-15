// WPA3-Enterprise 192-bit mode (802.1X Suite-B, AKM 00-0F-AC:12): the parts that need no kernel,
// kept apart so the host tests run the same code (docs/WPA2-ENTERPRISE-PLAN.md G10).
//
// - GCM (NIST SP 800-38D) with a 96-bit nonce, streaming, for GCMP-256 and BIP-GMAC-256;
// - the 802.11 GCMP nonce, AAD and header, and the BIP AAD (802.11-2020 12.5.5, 12.5.4);
// - HMAC-SHA-384, KDF-SHA-384 and the Suite-B PTK (12.7.1.2, 12.7.1.3);
// - the EAPOL-Key frame with a 24-byte MIC (12.7.2) and its KDEs (12.7.2, Table 12-10).
//
// The AES block cipher and SHA-384 come from the caller: BearSSL's constant-time AES and OpenBSD's
// sha2.c in the kernel, CommonCrypto in the host tests.
#ifndef SUITEB_HPP
#define SUITEB_HPP

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace SuiteB {

static const size_t kPmkLen = 48;   // the first 384 bits of the MSK (12.7.1.3)
static const size_t kKckLen = 24;
static const size_t kKekLen = 32;
static const size_t kTkLen = 32;    // GCMP-256
static const size_t kPtkLen = kKckLen + kKekLen + kTkLen;  // 704 bits
static const size_t kMicLen = 24;   // HMAC-SHA-384 truncated to 192 bits
static const size_t kNonceLen = 32;
static const size_t kGtkLen = 32;   // GCMP-256
static const size_t kIgtkLen = 32;  // BIP-GMAC-256
static const size_t kGcmpHdrLen = 8;
static const size_t kGcmpMicLen = 16;
static const size_t kMmieLen = 26;  // element ID, length 24, key ID 2, IPN 6, MIC 16

// Suite selectors (00-0F-AC:n), 802.11-2020 Table 9-149 and Table 9-151.
static const uint8_t kSuiteGcmp256 = 9;
static const uint8_t kSuiteBipGmac256 = 12;
static const uint8_t kAkmSuiteB192 = 12;

// ---- GF(2^128) and GHASH (SP 800-38D 6.3, 6.4) ----

inline uint64_t load64be(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | p[i];
    return v;
}

inline void store64be(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; --i) {
        p[i] = uint8_t(v);
        v >>= 8;
    }
}

// X := X * H, bit by bit without data-dependent branches or table lookups.
inline void gfmul(uint64_t &xh, uint64_t &xl, uint64_t hh, uint64_t hl)
{
    uint64_t zh = 0, zl = 0, vh = hh, vl = hl;
    for (int i = 0; i < 128; ++i) {
        const uint64_t bit = i < 64 ? (xh >> (63 - i)) & 1 : (xl >> (127 - i)) & 1;
        const uint64_t mask = 0 - bit;
        zh ^= vh & mask;
        zl ^= vl & mask;
        const uint64_t lsb = vl & 1;
        vl = (vl >> 1) | (vh << 63);
        vh = (vh >> 1) ^ (0xe100000000000000ULL & (0 - lsb));
    }
    xh = zh;
    xl = zl;
}

struct Ghash {
    uint64_t hh = 0, hl = 0, yh = 0, yl = 0;
    uint8_t block[16] = {};
    size_t used = 0;

    void init(const uint8_t h[16])
    {
        hh = load64be(h);
        hl = load64be(h + 8);
        yh = yl = 0;
        used = 0;
    }
    void absorb()
    {
        yh ^= load64be(block);
        yl ^= load64be(block + 8);
        gfmul(yh, yl, hh, hl);
        used = 0;
    }
    void update(const uint8_t *p, size_t n)
    {
        for (size_t i = 0; i < n; ++i) {
            block[used++] = p[i];
            if (used == 16)
                absorb();
        }
    }
    // Zero-pad a partial block (SP 800-38D 7.1 step 5: A and C are each padded).
    void pad()
    {
        if (!used)
            return;
        memset(block + used, 0, 16 - used);
        absorb();
    }
    void clear()
    {
        hh = hl = yh = yl = 0;
        memset(block, 0, sizeof(block));
        used = 0;
    }
};

// GCM with a 96-bit IV, fed in pieces: the AAD at construction, then the text in any split.
// Aes is a callable: aes(const uint8_t in[16], uint8_t out[16]), encryption with the key.
template <class Aes>
struct Gcm {
    const Aes &aes;
    Ghash g;
    uint8_t j0[16], counter[16], keystream[16];
    size_t keystreamUsed = 16;
    uint64_t aadLength, textLength = 0;

    Gcm(const Aes &cipher, const uint8_t iv[12], const uint8_t *aad, size_t aadLen)
        : aes(cipher), aadLength(aadLen)
    {
        uint8_t zero[16] = {}, h[16];
        aes(zero, h);
        g.init(h);
        memcpy(j0, iv, 12);
        j0[12] = j0[13] = j0[14] = 0;
        j0[15] = 1;
        memcpy(counter, j0, 16);
        g.update(aad, aadLen);
        g.pad();
        memset(h, 0, sizeof(h));
    }
    ~Gcm()
    {
        g.clear();
        memset(keystream, 0, sizeof(keystream));
    }
    void crypt(const uint8_t *in, uint8_t *out, size_t n, bool encrypt)
    {
        for (size_t i = 0; i < n; ++i) {
            if (keystreamUsed == 16) {
                for (int b = 15; b >= 12; --b)  // inc32
                    if (++counter[b])
                        break;
                aes(counter, keystream);
                keystreamUsed = 0;
            }
            const uint8_t c = in[i];
            const uint8_t o = uint8_t(c ^ keystream[keystreamUsed++]);
            out[i] = o;
            const uint8_t ct = encrypt ? o : c;
            g.update(&ct, 1);
        }
        textLength += n;
    }
    void tag(uint8_t out[16])
    {
        uint8_t lengths[16], s[16];
        g.pad();
        store64be(lengths, aadLength * 8);
        store64be(lengths + 8, textLength * 8);
        g.update(lengths, 16);
        store64be(s, g.yh);
        store64be(s + 8, g.yl);
        uint8_t ekj0[16];
        aes(j0, ekj0);
        for (int i = 0; i < 16; ++i)
            out[i] = uint8_t(s[i] ^ ekj0[i]);
        memset(ekj0, 0, sizeof(ekj0));
    }
};

// GMAC whose AAD comes in pieces (BIP-GMAC: the pseudo-header, then the frame body).
template <class Aes>
struct Gmac {
    const Aes &aes;
    Ghash g;
    uint8_t j0[16];
    uint64_t aadLength = 0;

    Gmac(const Aes &cipher, const uint8_t iv[12]) : aes(cipher)
    {
        uint8_t zero[16] = {}, h[16];
        aes(zero, h);
        g.init(h);
        memcpy(j0, iv, 12);
        j0[12] = j0[13] = j0[14] = 0;
        j0[15] = 1;
        memset(h, 0, sizeof(h));
    }
    ~Gmac() { g.clear(); }
    void update(const uint8_t *p, size_t n)
    {
        g.update(p, n);
        aadLength += n;
    }
    void tag(uint8_t out[16])
    {
        uint8_t lengths[16], s[16], ekj0[16];
        g.pad();
        store64be(lengths, aadLength * 8);
        store64be(lengths + 8, 0);
        g.update(lengths, 16);
        store64be(s, g.yh);
        store64be(s + 8, g.yl);
        aes(j0, ekj0);
        for (int i = 0; i < 16; ++i)
            out[i] = uint8_t(s[i] ^ ekj0[i]);
        memset(ekj0, 0, sizeof(ekj0));
    }
};

inline int constantTimeDiffer(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; ++i)
        d |= uint8_t(a[i] ^ b[i]);
    return d != 0;
}

// ---- 802.11 framing for GCMP and BIP ----

// Frame Control bits, as in ieee80211.h.
static const uint8_t kFc0TypeMask = 0x0c, kFc0TypeData = 0x08, kFc0TypeMgt = 0x00;
static const uint8_t kFc0SubtypeQos = 0x80;
static const uint8_t kFc1DirMask = 0x03, kFc1DirDsToDs = 0x03;
static const uint8_t kFc1Retry = 0x08, kFc1PwrMgt = 0x10, kFc1MoreData = 0x20, kFc1Order = 0x80;

inline bool hasQos(const uint8_t *wh)
{
    return (wh[0] & (kFc0TypeMask | kFc0SubtypeQos)) == (kFc0TypeData | kFc0SubtypeQos);
}
inline bool hasAddr4(const uint8_t *wh) { return (wh[1] & kFc1DirMask) == kFc1DirDsToDs; }

// The AAD of GCMP, which is that of CCMP without its length prefix (12.5.5.3.3 refers to
// 12.5.3.3.3), built as ieee80211_ccmp_phase1 builds it. wh is the MPDU header with the Protected
// bit set. Returns the AAD length (22 to 30 bytes).
inline size_t gcmpAad(const uint8_t *wh, uint8_t aad[30])
{
    uint8_t *p = aad;
    uint8_t fc0 = wh[0];
    if ((fc0 & kFc0TypeMask) == kFc0TypeData)
        fc0 &= uint8_t(~0xf0 | kFc0SubtypeQos);  // mask subtype bits 4-6, keep the QoS bit
    *p++ = fc0;
    uint8_t fc1 = uint8_t(wh[1] & ~(kFc1Retry | kFc1PwrMgt | kFc1MoreData));
    if (hasQos(wh))
        fc1 &= uint8_t(~kFc1Order);
    *p++ = fc1;
    memcpy(p, wh + 4, 18);  // A1, A2, A3
    p += 18;
    *p++ = uint8_t(wh[22] & 0x0f);  // sequence control: fragment number only
    *p++ = 0;
    size_t qosOffset = 24;
    if (hasAddr4(wh)) {
        memcpy(p, wh + 24, 6);
        p += 6;
        qosOffset = 30;
    }
    if (hasQos(wh)) {
        *p++ = uint8_t(wh[qosOffset] & 0x0f);  // TID only
        *p++ = 0;
    }
    return size_t(p - aad);
}

// The GCMP nonce: A2 || PN, PN most significant octet first (12.5.5.3.4).
inline void gcmpNonce(const uint8_t *wh, uint64_t pn, uint8_t nonce[12])
{
    memcpy(nonce, wh + 10, 6);
    for (int i = 0; i < 6; ++i)
        nonce[6 + i] = uint8_t(pn >> (8 * (5 - i)));
}

// The GCMP header: PN0 PN1 rsvd KeyID|ExtIV PN2 PN3 PN4 PN5, as CCMP's (12.5.5.2).
inline void gcmpHeader(uint64_t pn, uint8_t keyId, uint8_t hdr[8])
{
    hdr[0] = uint8_t(pn);
    hdr[1] = uint8_t(pn >> 8);
    hdr[2] = 0;
    hdr[3] = uint8_t(keyId << 6 | 0x20);
    hdr[4] = uint8_t(pn >> 16);
    hdr[5] = uint8_t(pn >> 24);
    hdr[6] = uint8_t(pn >> 32);
    hdr[7] = uint8_t(pn >> 40);
}

// The PN of a GCMP header; false without the ExtIV bit.
inline bool gcmpPn(const uint8_t hdr[8], uint64_t &pn)
{
    if (!(hdr[3] & 0x20))
        return false;
    pn = uint64_t(hdr[0]) | uint64_t(hdr[1]) << 8 | uint64_t(hdr[4]) << 16 |
        uint64_t(hdr[5]) << 24 | uint64_t(hdr[6]) << 32 | uint64_t(hdr[7]) << 40;
    return true;
}

// The BIP AAD: FC with Retry, PwrMgt and MoreData masked, A1, A2, A3 (12.5.4.3.2), as
// ieee80211_bip_encap builds it.
inline void bipAad(const uint8_t *wh, uint8_t aad[20])
{
    aad[0] = wh[0];
    aad[1] = uint8_t(wh[1] & ~(kFc1Retry | kFc1PwrMgt | kFc1MoreData));
    memcpy(aad + 2, wh + 4, 18);
}

// The BIP-GMAC nonce: A2 || IPN, IPN most significant octet first (12.5.4.4).
inline void bipGmacNonce(const uint8_t *wh, uint64_t ipn, uint8_t nonce[12])
{
    gcmpNonce(wh, ipn, nonce);
}

// ---- HMAC-SHA-384 and KDF-SHA-384 ----

// Sha has: typedef Ctx; static init(Ctx &), update(Ctx &, const uint8_t *, size_t),
// final(Ctx &, uint8_t[48]).
template <class Sha>
struct HmacSha384 {
    typename Sha::Ctx inner, outer;

    void init(const uint8_t *key, size_t keyLen)
    {
        uint8_t k[128] = {}, pad[128];
        if (keyLen > 128) {
            typename Sha::Ctx c;
            Sha::init(c);
            Sha::update(c, key, keyLen);
            Sha::final(c, k);
        } else {
            memcpy(k, key, keyLen);
        }
        for (int i = 0; i < 128; ++i)
            pad[i] = uint8_t(k[i] ^ 0x36);
        Sha::init(inner);
        Sha::update(inner, pad, 128);
        for (int i = 0; i < 128; ++i)
            pad[i] = uint8_t(k[i] ^ 0x5c);
        Sha::init(outer);
        Sha::update(outer, pad, 128);
        memset(k, 0, sizeof(k));
        memset(pad, 0, sizeof(pad));
    }
    void update(const uint8_t *p, size_t n) { Sha::update(inner, p, n); }
    void final(uint8_t out[48])
    {
        uint8_t h[48];
        Sha::final(inner, h);
        Sha::update(outer, h, 48);
        Sha::final(outer, out);
        memset(h, 0, sizeof(h));
    }
};

// KDF-Hash-Length with SHA-384 (12.7.1.7.2): HMAC(K, i || Label || Context || Length), i and Length
// as 16-bit little-endian, Length in bits.
template <class Sha>
inline void kdf384(const uint8_t *key, size_t keyLen, const uint8_t *label, size_t labelLen,
                   const uint8_t *context, size_t contextLen, uint8_t *out, size_t outLen)
{
    const uint16_t bits = uint16_t(outLen * 8);
    const uint8_t length[2] = { uint8_t(bits), uint8_t(bits >> 8) };
    size_t done = 0;
    for (uint16_t i = 1; done < outLen; ++i) {
        const uint8_t counter[2] = { uint8_t(i), uint8_t(i >> 8) };
        uint8_t block[48];
        HmacSha384<Sha> h;
        h.init(key, keyLen);
        h.update(counter, 2);
        h.update(label, labelLen);
        h.update(context, contextLen);
        h.update(length, 2);
        h.final(block);
        const size_t n = outLen - done < 48 ? outLen - done : 48;
        memcpy(out + done, block, n);
        done += n;
        memset(block, 0, sizeof(block));
    }
}

// PTK = KDF-SHA-384(PMK, "Pairwise key expansion", Min(AA,SPA) || Max(AA,SPA) ||
// Min(ANonce,SNonce) || Max(ANonce,SNonce)), 704 bits: KCK 24, KEK 32, TK 32 (12.7.1.3).
template <class Sha>
inline void derivePtk(const uint8_t pmk[kPmkLen], const uint8_t aa[6], const uint8_t spa[6],
                      const uint8_t anonce[32], const uint8_t snonce[32], uint8_t ptk[kPtkLen])
{
    uint8_t context[6 + 6 + 32 + 32];
    const bool aaFirst = memcmp(aa, spa, 6) < 0;
    memcpy(context, aaFirst ? aa : spa, 6);
    memcpy(context + 6, aaFirst ? spa : aa, 6);
    const bool anonceFirst = memcmp(anonce, snonce, 32) < 0;
    memcpy(context + 12, anonceFirst ? anonce : snonce, 32);
    memcpy(context + 44, anonceFirst ? snonce : anonce, 32);
    kdf384<Sha>(pmk, kPmkLen, reinterpret_cast<const uint8_t *>("Pairwise key expansion"), 22,
                context, sizeof(context), ptk, kPtkLen);
}

// PMKID = Truncate-128(HMAC-SHA-384(PMK, "PMK Name" || AA || SPA)) (12.7.1.3).
template <class Sha>
inline void pmkid(const uint8_t pmk[kPmkLen], const uint8_t aa[6], const uint8_t spa[6],
                  uint8_t out[16])
{
    uint8_t h[48];
    HmacSha384<Sha> m;
    m.init(pmk, kPmkLen);
    m.update(reinterpret_cast<const uint8_t *>("PMK Name"), 8);
    m.update(aa, 6);
    m.update(spa, 6);
    m.final(h);
    memcpy(out, h, 16);
    memset(h, 0, sizeof(h));
}

// ---- The EAPOL-Key frame with a 24-byte MIC ----

// Offsets from the start of the EAPOL header (802.1X version, type, body length), 12.7.2.
static const size_t kOffDescriptor = 4;
static const size_t kOffInfo = 5;
static const size_t kOffKeyLength = 7;
static const size_t kOffReplay = 9;
static const size_t kOffNonce = 17;
static const size_t kOffIv = 49;
static const size_t kOffRsc = 65;
static const size_t kOffReserved = 73;
static const size_t kOffMic = 81;
static const size_t kOffKeyDataLength = kOffMic + kMicLen;   // 105
static const size_t kHeaderLen = kOffKeyDataLength + 2;     // 107: Key Data starts here

inline uint16_t read16be(const uint8_t *p) { return uint16_t(p[0] << 8 | p[1]); }
inline void write16be(uint8_t *p, uint16_t v)
{
    p[0] = uint8_t(v >> 8);
    p[1] = uint8_t(v);
}
inline uint64_t read64be(const uint8_t *p) { return load64be(p); }

// Key Information bits (12.7.2).
static const uint16_t kInfoVersionMask = 0x7;
static const uint16_t kInfoPairwise = 1 << 3;
static const uint16_t kInfoInstall = 1 << 6;
static const uint16_t kInfoAck = 1 << 7;
static const uint16_t kInfoMic = 1 << 8;
static const uint16_t kInfoSecure = 1 << 9;
static const uint16_t kInfoError = 1 << 10;
static const uint16_t kInfoRequest = 1 << 11;
static const uint16_t kInfoEncrypted = 1 << 12;

enum class Message { Invalid, Pairwise1, Pairwise3, Group1 };

// A received frame's lengths, as ItlEAPOL::keyLengthsValid checks them for the 16-byte MIC.
// packetLength is what arrived; the declared frame (4 + body length) must lie inside it, hold the
// whole fixed header, and its Key Data Length must fit.
inline bool frameValid(const uint8_t *frame, size_t packetLength, size_t maxTotal)
{
    if (packetLength < kHeaderLen)
        return false;
    const size_t total = 4 + size_t(read16be(frame + 2));
    if (total < kHeaderLen || total > packetLength || total > maxTotal)
        return false;
    return read16be(frame + kOffKeyDataLength) <= total - kHeaderLen;
}

// Which supplicant-side message a valid frame is. Descriptor type 2 (IEEE 802.11) and version 0
// ("AKM-defined") only: 12.7.2 b.1 requires version 0 for AKM 12.
inline Message classify(const uint8_t *frame)
{
    if (frame[1] != 3 || frame[kOffDescriptor] != 2)
        return Message::Invalid;
    const uint16_t info = read16be(frame + kOffInfo);
    if ((info & kInfoVersionMask) != 0 || (info & kInfoRequest))
        return Message::Invalid;
    if (info & kInfoPairwise) {
        if ((info & (kInfoAck | kInfoMic)) == kInfoAck)
            return Message::Pairwise1;
        if ((info & (kInfoAck | kInfoMic)) == (kInfoAck | kInfoMic))
            return Message::Pairwise3;
        return Message::Invalid;
    }
    if ((info & (kInfoAck | kInfoMic)) == (kInfoAck | kInfoMic))
        return Message::Group1;
    return Message::Invalid;
}

// MIC = Truncate-192(HMAC-SHA-384(KCK, frame with the MIC field zero)) (12.7.2 b.1, Table 12-8).
// frame/length is the whole declared frame (4 + body length).
template <class Sha>
inline void frameMic(const uint8_t kck[kKckLen], const uint8_t *frame, size_t length,
                     uint8_t mic[kMicLen])
{
    static const uint8_t zero[kMicLen] = {};
    uint8_t h[48];
    HmacSha384<Sha> m;
    m.init(kck, kKckLen);
    m.update(frame, kOffMic);
    m.update(zero, kMicLen);
    m.update(frame + kOffKeyDataLength, length - kOffKeyDataLength);
    m.final(h);
    memcpy(mic, h, kMicLen);
    memset(h, 0, sizeof(h));
}

template <class Sha>
inline bool micValid(const uint8_t kck[kKckLen], const uint8_t *frame, size_t length)
{
    uint8_t mic[kMicLen];
    frameMic<Sha>(kck, frame, length, mic);
    const bool ok = !constantTimeDiffer(mic, frame + kOffMic, kMicLen);
    memset(mic, 0, sizeof(mic));
    return ok;
}

// A supplicant frame (Message 2, Message 4, group Message 2): the fixed header with nothing but
// what the caller fills; returns the frame length. out must hold kHeaderLen + keyDataLength.
inline size_t buildFrame(uint8_t *out, uint16_t info, const uint8_t replay[8],
                         const uint8_t *nonce, const uint8_t *keyData, uint16_t keyDataLength)
{
    memset(out, 0, kHeaderLen);
    out[0] = 1;   // EAPOL version, as ieee80211_send_eapol_key writes it (EAPOL_VERSION)
    out[1] = 3;   // EAPOL-Key
    write16be(out + 2, uint16_t(kHeaderLen - 4 + keyDataLength));
    out[kOffDescriptor] = 2;  // IEEE 802.11 key descriptor
    write16be(out + kOffInfo, info);
    memcpy(out + kOffReplay, replay, 8);
    if (nonce)
        memcpy(out + kOffNonce, nonce, kNonceLen);
    write16be(out + kOffKeyDataLength, keyDataLength);
    if (keyDataLength)
        memcpy(out + kHeaderLen, keyData, keyDataLength);
    return kHeaderLen + keyDataLength;
}

// ---- Key Data (decrypted) ----

struct KeyData {
    const uint8_t *rsn1 = nullptr, *rsn2 = nullptr, *gtk = nullptr, *igtk = nullptr;
    const uint8_t *pmkid = nullptr;
};

// The elements and KDEs a Suite-B Message 1/3 or group Message 1 carries, found as
// ieee80211_recv_4way_msg3 finds them. Stops at the first element that overruns, or at the
// 0xdd 0x00 padding of an AES-key-wrapped Key Data.
inline KeyData parseKeyData(const uint8_t *p, size_t length)
{
    KeyData kd;
    const uint8_t *end = p + length;
    while (p + 2 <= end) {
        if (p + 2 + p[1] > end)
            break;
        if (p[0] == 48) {
            if (!kd.rsn1)
                kd.rsn1 = p;
            else if (!kd.rsn2)
                kd.rsn2 = p;
        } else if (p[0] == 0xdd && p[1] >= 4 && p[2] == 0x00 && p[3] == 0x0f && p[4] == 0xac) {
            switch (p[5]) {
            case 1: kd.gtk = p; break;     // GTK KDE
            case 4: kd.pmkid = p; break;   // PMKID KDE
            case 9: kd.igtk = p; break;    // IGTK KDE
            }
        }
        p += 2 + p[1];
    }
    return kd;
}

// The KDE lengths for GCMP-256 and BIP-GMAC-256: the length byte counts OUI, data type and data.
static const uint8_t kGtkKdeLength = 4 + 2 + kGtkLen;    // KeyID/Tx, reserved, GTK
static const uint8_t kIgtkKdeLength = 4 + 2 + 6 + kIgtkLen;  // KeyID, IPN, IGTK
static const uint8_t kPmkidKdeLength = 4 + 16;

// The RSN element body a Suite-B station sends: GCMP-256 group and pairwise, AKM 12, MFPC and
// MFPR with the AP's replay counter bits, no PMKID, BIP-GMAC-256 (802.11-2020 9.4.2.24 and
// WPA3 specification 3.6). replayBits are the AP's PTKSA/GTKSA replay counter bits; pbac adds PBAC.
// Returns the body length (26).
inline size_t rsnBody(uint8_t *out, uint16_t replayBits, bool pbac)
{
    uint8_t *p = out;
    *p++ = 1; *p++ = 0;                                   // version 1
    *p++ = 0x00; *p++ = 0x0f; *p++ = 0xac; *p++ = kSuiteGcmp256;   // group data cipher
    *p++ = 1; *p++ = 0;                                   // one pairwise cipher
    *p++ = 0x00; *p++ = 0x0f; *p++ = 0xac; *p++ = kSuiteGcmp256;
    *p++ = 1; *p++ = 0;                                   // one AKM
    *p++ = 0x00; *p++ = 0x0f; *p++ = 0xac; *p++ = kAkmSuiteB192;
    uint16_t caps = uint16_t((replayBits & 0x003c) | 0x0080 | 0x0040);  // counters, MFPC, MFPR
    if (pbac)
        caps |= 0x1000;
    *p++ = uint8_t(caps); *p++ = uint8_t(caps >> 8);
    *p++ = 0; *p++ = 0;                                   // no PMKID
    *p++ = 0x00; *p++ = 0x0f; *p++ = 0xac; *p++ = kSuiteBipGmac256;  // group management cipher
    return size_t(p - out);
}

}  // namespace SuiteB

#endif
