// 802.11r/k/v station logic (include/FastRoam.hpp) against a small access point written here on
// CommonCrypto: FT key hierarchy, initial mobility domain association, an FT roam with the MIC and
// the wrapped GTK/IGTK checked both ways, tampered frames refused, 802.11k answers, 802.11v target
// choice, and every parser fed random bytes. With --vectors it prints the key hierarchy for
// tests/fastroam_reference.py, which recomputes it the way hostapd does.
#include <FastRoam.hpp>
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonSymmetricKeywrap.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace ItlFastRoam;

// ---------------------------------------------------------------- crypto on CommonCrypto

static void kdf(const uint8_t *key, size_t keyLen, const uint8_t *label, size_t labelLen,
                const uint8_t *context, size_t contextLen, uint8_t *out, size_t outLen)
{
    const uint16_t bits = uint16_t(outLen * 8);
    for (uint16_t i = 1; outLen; ++i) {
        CCHmacContext h;
        CCHmacInit(&h, kCCHmacAlgSHA256, key, keyLen);
        const uint8_t counter[2] = {uint8_t(i), uint8_t(i >> 8)};
        const uint8_t length[2] = {uint8_t(bits), uint8_t(bits >> 8)};
        CCHmacUpdate(&h, counter, 2);
        CCHmacUpdate(&h, label, labelLen);
        CCHmacUpdate(&h, context, contextLen);
        CCHmacUpdate(&h, length, 2);
        uint8_t block[32];
        CCHmacFinal(&h, block);
        const size_t n = outLen < 32 ? outLen : 32;
        memcpy(out, block, n);
        out += n;
        outLen -= n;
    }
}
static void sha256(const uint8_t *const *parts, const size_t *lengths, size_t n, uint8_t out[32])
{
    CC_SHA256_CTX c;
    CC_SHA256_Init(&c);
    for (size_t i = 0; i < n; ++i) CC_SHA256_Update(&c, parts[i], CC_LONG(lengths[i]));
    CC_SHA256_Final(out, &c);
}
// AES-128-CMAC (RFC 4493) on the public AES-ECB; checked against the RFC's examples in main().
static void aesBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    size_t moved = 0;
    assert(CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 16, nullptr, in, 16, out, 16, &moved) == 0);
}
static void CCAESCmac(const uint8_t key[16], const uint8_t *data, size_t length, uint8_t out[16])
{
    uint8_t zero[16] = {}, l[16], k1[16], k2[16];
    aesBlock(key, zero, l);
    auto shift = [](const uint8_t *in, uint8_t *o) {
        for (int i = 0; i < 16; ++i) o[i] = uint8_t(in[i] << 1 | (i < 15 ? in[i + 1] >> 7 : 0));
        if (in[0] & 0x80) o[15] ^= 0x87;
    };
    shift(l, k1);
    shift(k1, k2);
    const size_t blocks = length ? (length + 15) / 16 : 1;
    const bool whole = length && length % 16 == 0;
    uint8_t x[16] = {}, last[16] = {};
    for (size_t b = 0; b + 1 < blocks; ++b) {
        for (int i = 0; i < 16; ++i) x[i] ^= data[b * 16 + i];
        aesBlock(key, x, x);
    }
    const size_t tail = length - (blocks - 1) * 16;
    memcpy(last, data + (blocks - 1) * 16, tail);
    if (!whole) last[tail] = 0x80;
    for (int i = 0; i < 16; ++i) x[i] ^= last[i] ^ (whole ? k1[i] : k2[i]);
    aesBlock(key, x, out);
}
static void cmac(const uint8_t key[16], const uint8_t *const *parts, const size_t *lengths, size_t n, uint8_t out[16])
{
    std::vector<uint8_t> all;
    for (size_t i = 0; i < n; ++i) all.insert(all.end(), parts[i], parts[i] + lengths[i]);
    CCAESCmac(key, all.data(), all.size(), out);
}
static void testCmacRfc4493()
{
    static const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t msg[40] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11,
                                    0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
                                    0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46,
                                    0xa3, 0x5c, 0xe4, 0x11};
    static const uint8_t empty[16] = {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                                      0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46};
    static const uint8_t m16[16] = {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                                    0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c};
    static const uint8_t m40[16] = {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                                    0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27};
    uint8_t mac[16];
    CCAESCmac(key, msg, 0, mac);
    assert(!memcmp(mac, empty, 16));
    CCAESCmac(key, msg, 16, mac);
    assert(!memcmp(mac, m16, 16));
    CCAESCmac(key, msg, 40, mac);
    assert(!memcmp(mac, m40, 16));
}
static bool unwrap(const uint8_t kek[16], const uint8_t *in, size_t length, uint8_t *out)
{
    size_t outLength = length - 8;
    return CCSymmetricKeyUnwrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, kek, 16, in, length, out, &outLength) == 0;
}
static const Crypto kCrypto = {kdf, sha256, cmac, unwrap};

static std::vector<uint8_t> wrap(const uint8_t kek[16], const uint8_t *plain, size_t length)
{
    std::vector<uint8_t> out(length + 8);
    size_t outLength = out.size();
    assert(CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, kek, 16, plain, length, out.data(), &outLength) == 0);
    out.resize(outLength);
    return out;
}

static void hex(const char *name, const uint8_t *p, size_t n)
{
    printf("%s=", name);
    for (size_t i = 0; i < n; ++i) printf("%02x", p[i]);
    printf("\n");
}

// ---------------------------------------------------------------- the test network

static const uint8_t kSta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t kApA[6] = {0x0a, 0x0a, 0x0a, 0x00, 0x00, 0x01};
static const uint8_t kApB[6] = {0x0a, 0x0a, 0x0a, 0x00, 0x00, 0x02};
static const uint8_t kSsid[] = "ft-test";
static const uint8_t kMdid[2] = {0x4f, 0x57};
static const uint8_t kR0kh[] = "r0kh.example.net";   // FT R0KH-ID: the first AP's NAS identifier
static uint8_t kXxkey[32];

// What the access point keeps: R0 for the domain, and per AP what it sent.
struct Ap {
    uint8_t bssid[6];
    R0 r0;
    uint8_t pmkR1[32], pmkR1Name[16], ptk[48], anonce[32], snonce[32];
    uint8_t gtk[16], igtk[16];
};

static void apDeriveR0(Ap &ap)
{
    assert(deriveR0(kCrypto, kXxkey, kSsid, 7, kMdid, kR0kh, sizeof(kR0kh) - 1, kSta, ap.r0));
}

// The station's RSNE parameters, as the glue fills them.
static RsnParams rsnFor(uint8_t akm, bool mfp)
{
    RsnParams p;
    p.akm = akm;
    p.capabilities = mfp ? 0x0080 : 0;   // MFPC
    p.groupMgmtCipher = mfp;
    return p;
}

static Mde domain()
{
    Mde m;
    memcpy(m.mdid, kMdid, 2);
    m.capability = 0;   // FT over the air only
    return m;
}

// The FTE an AP sends back in an initial (re)association response.
static std::vector<uint8_t> initialAssocResponseIes(const uint8_t r1kh[6])
{
    std::vector<uint8_t> ies(600);
    uint8_t *p = ies.data();
    size_t n = writeRsne(p, rsnFor(kAkmFtPsk, false), nullptr);
    n += writeMde(p + n, domain());
    static const uint8_t control[2] = {0, 0};
    n += writeFte(p + n, control, nullptr, nullptr, nullptr, r1kh, kR0kh, sizeof(kR0kh) - 1);
    ies.resize(n);
    return ies;
}

// ---------------------------------------------------------------- tests

static void testKeyHierarchyMatchesReference(bool print)
{
    // Fixed input for tests/fastroam_reference.py.
    for (int i = 0; i < 32; ++i) kXxkey[i] = uint8_t(0x30 + i);
    R0 r0;
    assert(deriveR0(kCrypto, kXxkey, kSsid, 7, kMdid, kR0kh, sizeof(kR0kh) - 1, kSta, r0));
    uint8_t pmkR1[32], pmkR1Name[16], ptk[48], snonce[32], anonce[32];
    deriveR1(kCrypto, r0, kApB, kSta, pmkR1, pmkR1Name);
    for (int i = 0; i < 32; ++i) { snonce[i] = uint8_t(0xa0 + i); anonce[i] = uint8_t(0x50 + i); }
    derivePtk(kCrypto, pmkR1, snonce, anonce, kApB, kSta, ptk);
    if (print) {
        hex("pmk_r0", r0.pmkR0, 32);
        hex("pmk_r0_name", r0.pmkR0Name, 16);
        hex("pmk_r1", pmkR1, 32);
        hex("pmk_r1_name", pmkR1Name, 16);
        hex("ptk", ptk, 48);
    }
    // Every input changes the result.
    R0 other;
    assert(deriveR0(kCrypto, kXxkey, kSsid, 6, kMdid, kR0kh, sizeof(kR0kh) - 1, kSta, other));
    assert(memcmp(other.pmkR0, r0.pmkR0, 32));
    static const uint8_t md2[2] = {0x4f, 0x58};
    assert(deriveR0(kCrypto, kXxkey, kSsid, 7, md2, kR0kh, sizeof(kR0kh) - 1, kSta, other));
    assert(memcmp(other.pmkR0, r0.pmkR0, 32) && memcmp(other.pmkR0Name, r0.pmkR0Name, 16));
    // Bounds: no SSID over 32 bytes, R0KH-ID 1..48.
    static const uint8_t longSsid[33] = {};
    assert(!deriveR0(kCrypto, kXxkey, longSsid, 33, kMdid, kR0kh, 5, kSta, other));
    assert(!deriveR0(kCrypto, kXxkey, kSsid, 7, kMdid, kR0kh, 0, kSta, other));
    static const uint8_t longKh[49] = {1};
    assert(!deriveR0(kCrypto, kXxkey, kSsid, 7, kMdid, longKh, 49, kSta, other));
}

static void testRsne()
{
    uint8_t out[kMaxIe], stripped[kMaxIe];
    size_t strippedLength;
    uint8_t pmkid[16];
    for (int i = 0; i < 16; ++i) pmkid[i] = uint8_t(i + 1);
    // Without MFP: 20 bytes; with a PMKID: 38.
    assert(writeRsne(out, rsnFor(kAkmFtPsk, false), nullptr) == 2 + 20);
    assert(writeRsne(out, rsnFor(kAkmFtPsk, false), pmkid) == 2 + 38);
    const uint8_t *found;
    assert(rsneFtAkms(out, &found) == 2 && found && !memcmp(found, pmkid, 16));
    assert(rsneWithoutPmkid(out, stripped, &strippedLength));
    uint8_t plain[kMaxIe];
    const size_t plainLength = writeRsne(plain, rsnFor(kAkmFtPsk, false), nullptr);
    assert(strippedLength == plainLength && !memcmp(stripped, plain, plainLength));
    // With MFP the beacon's form keeps an empty PMKID list before BIP, as net80211 writes it.
    const size_t mfpLength = writeRsne(out, rsnFor(kAkmFt8021x, true), pmkid);
    assert(out[mfpLength - 4] == 0x00 && out[mfpLength - 1] == 6);
    assert(rsneFtAkms(out) == 1);
    assert(rsneWithoutPmkid(out, stripped, &strippedLength));
    const size_t mfpPlain = writeRsne(plain, rsnFor(kAkmFt8021x, true), nullptr);
    assert(strippedLength == mfpPlain && !memcmp(stripped, plain, mfpPlain));
    // An RSNE without FT AKMs.
    static const uint8_t psk[] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0};
    assert(rsneFtAkms(psk) == 0);
    assert(rsneWithoutPmkid(psk, stripped, &strippedLength) && strippedLength == sizeof(psk));
    // A PSK + FT-PSK AP.
    static const uint8_t mixed[] = {48, 24, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 2,
                                    0, 0x0f, 0xac, 4, 0, 0};
    assert(rsneFtAkms(mixed) == 2);
    // Truncated: counts beyond the element.
    static const uint8_t bad[] = {48, 10, 1, 0, 0, 0x0f, 0xac, 4, 9, 0, 0, 0};
    assert(rsneFtAkms(bad) == 0);
    assert(!rsneWithoutPmkid(bad, stripped, &strippedLength));
}

static void testFteParse()
{
    uint8_t fte[kMaxIe];
    static const uint8_t control[2] = {0, 3};
    uint8_t mic[16], a[32], s[32];
    memset(mic, 0x11, 16); memset(a, 0x22, 32); memset(s, 0x33, 32);
    const size_t n = writeFte(fte, control, mic, a, s, kApA, kR0kh, sizeof(kR0kh) - 1);
    assert(n == 2 + 82 + 8 + 2 + sizeof(kR0kh) - 1);
    Fte parsed;
    assert(parseFte(fte, parsed));
    assert(parsed.micControl[1] == 3 && !memcmp(parsed.mic, mic, 16) && !memcmp(parsed.anonce, a, 32) &&
           !memcmp(parsed.snonce, s, 32) && parsed.hasR1kh && !memcmp(parsed.r1kh, kApA, 6) &&
           parsed.r0khLength == sizeof(kR0kh) - 1);
    // R1KH-ID of the wrong size, R0KH-ID of 0 bytes, a subelement running past the end.
    fte[2 + 82 + 1] = 5;
    assert(!parseFte(fte, parsed));
    fte[2 + 82 + 1] = 6;
    fte[2 + 82 + 8 + 1] = 0;
    assert(!parseFte(fte, parsed));
    fte[2 + 82 + 8 + 1] = 200;
    assert(!parseFte(fte, parsed));
    // Too short for the fixed fields.
    uint8_t shortFte[2 + 81] = {kElemFte, 81};
    assert(!parseFte(shortFte, parsed));
}

static void testInitialAssociationAndRoam(bool mfp)
{
    const uint8_t akm = mfp ? kAkmFt8021x : kAkmFtPsk;
    const RsnParams rsn = rsnFor(akm, mfp);
    Session s;
    s.beginInitial(akm, domain(), kSsid, 7, kSta);
    assert(s.active && !s.haveR0);

    // Initial mobility domain association with AP A: its response names the R0KH and R1KH.
    std::vector<uint8_t> resp = initialAssocResponseIes(kApA);
    assert(s.onInitialAssocResponse(resp.data(), resp.size()));
    // Wrong mobility domain in the response: refused.
    {
        Session t = s;
        std::vector<uint8_t> other = resp;
        const uint8_t *mde = findElement(other.data(), other.size(), kElemMde);
        other[size_t(mde - other.data()) + 3] ^= 1;
        assert(!t.onInitialAssocResponse(other.data(), other.size()));
    }

    // 4-way message 1: the PTK through the FT hierarchy, the same as the AP's.
    Ap a = {};
    memcpy(a.bssid, kApA, 6);
    apDeriveR0(a);
    deriveR1(kCrypto, a.r0, kApA, kSta, a.pmkR1, a.pmkR1Name);
    for (int i = 0; i < 32; ++i) { a.anonce[i] = uint8_t(i * 3); a.snonce[i] = uint8_t(i * 5 + 1); }
    derivePtk(kCrypto, a.pmkR1, a.snonce, a.anonce, kApA, kSta, a.ptk);
    uint8_t ptk[48];
    assert(s.deriveInitialPtk(kCrypto, kXxkey, kApA, a.anonce, a.snonce, ptk));
    assert(!memcmp(ptk, a.ptk, 48) && s.haveR0);

    // Message 2's Key Data: RSNE with PMKR1Name, the MDE, and the response's FTE as it came.
    uint8_t keyData[600];
    const size_t keyDataLength = s.message2KeyData(rsn, keyData);
    const uint8_t *pmkid = nullptr;
    assert(rsneFtAkms(findElement(keyData, keyDataLength, kElemRsn), &pmkid) && pmkid &&
           !memcmp(pmkid, a.pmkR1Name, 16));
    const uint8_t *fte = findElement(keyData, keyDataLength, kElemFte);
    const uint8_t *respFte = findElement(resp.data(), resp.size(), kElemFte);
    assert(fte && !memcmp(fte, respFte, 2 + respFte[1]));
    assert(findElement(keyData, keyDataLength, kElemMde));

    // A roam to AP B in the same domain.
    assert(s.canRoamTo(domain(), kSsid, 7));
    Mde elsewhere = domain();
    elsewhere.mdid[0] ^= 1;
    assert(!s.canRoamTo(elsewhere, kSsid, 7));
    assert(!s.canRoamTo(domain(), kSsid, 6));
    uint8_t snonce[32];
    for (int i = 0; i < 32; ++i) snonce[i] = uint8_t(0xc0 ^ i);
    s.beginRoam(kApB, kApA, snonce);
    assert(s.roamingTo(kApB) && !s.roamingTo(kApA));

    // FT authentication request as AP B parses it.
    uint8_t req[600];
    const size_t reqLength = s.authRequestElements(rsn, req);
    Ap b = {};
    memcpy(b.bssid, kApB, 6);
    {
        const uint8_t *r0name = nullptr;
        assert(rsneFtAkms(findElement(req, reqLength, kElemRsn), &r0name) && r0name);
        Fte f;
        assert(parseFte(findElement(req, reqLength, kElemFte), f));
        assert(!memcmp(f.snonce, snonce, 32) && f.r0khLength == sizeof(kR0kh) - 1 && !f.hasR1kh);
        apDeriveR0(b);
        assert(!memcmp(r0name, b.r0.pmkR0Name, 16));   // the AP finds PMK-R0 by its name
        memcpy(b.snonce, f.snonce, 32);
    }
    deriveR1(kCrypto, b.r0, kApB, kSta, b.pmkR1, b.pmkR1Name);
    for (int i = 0; i < 32; ++i) b.anonce[i] = uint8_t(0x99 + i);
    derivePtk(kCrypto, b.pmkR1, b.snonce, b.anonce, kApB, kSta, b.ptk);
    for (int i = 0; i < 16; ++i) { b.gtk[i] = uint8_t(0x70 + i); b.igtk[i] = uint8_t(0xe0 + i); }

    // FT authentication response.
    std::vector<uint8_t> auth(600);
    {
        uint8_t *p = auth.data();
        size_t n = writeRsne(p, rsn, b.r0.pmkR0Name);
        n += writeMde(p + n, domain());
        static const uint8_t control[2] = {0, 0};
        n += writeFte(p + n, control, nullptr, b.anonce, b.snonce, kApB, kR0kh, sizeof(kR0kh) - 1);
        auth.resize(n);
    }
    // Tampered: another SNonce, another R0KH-ID, another domain, another PMKR0Name.
    for (int t = 0; t < 4; ++t) {
        Session u = s;
        std::vector<uint8_t> bad = auth;
        uint8_t *f = const_cast<uint8_t *>(findElement(bad.data(), bad.size(), kElemFte));
        if (t == 0) f[2 + 50] ^= 1;
        if (t == 1) f[2 + 82 + 8 + 2] ^= 1;
        if (t == 2) const_cast<uint8_t *>(findElement(bad.data(), bad.size(), kElemMde))[2] ^= 1;
        if (t == 3) bad[2 + 20 + 2] ^= 1;   // first byte of the PMKID
        assert(!u.onAuthResponse(kCrypto, bad.data(), bad.size()));
    }
    assert(s.onAuthResponse(kCrypto, auth.data(), auth.size()));
    assert(!memcmp(s.ptk, b.ptk, 48));

    // Reassociation request: AP B checks the MIC (seq 5).
    uint8_t reassoc[600];
    const size_t reassocLength = s.reassocElements(kCrypto, rsn, reassoc);
    {
        const uint8_t *rsne = findElement(reassoc, reassocLength, kElemRsn);
        const uint8_t *mde = findElement(reassoc, reassocLength, kElemMde);
        const uint8_t *f = findElement(reassoc, reassocLength, kElemFte);
        Fte parsed;
        assert(parseFte(f, parsed) && parsed.micControl[1] == 3);
        std::vector<uint8_t> all(kSta, kSta + 6);
        all.insert(all.end(), kApB, kApB + 6);
        all.push_back(5);
        all.insert(all.end(), rsne, rsne + 2 + rsne[1]);
        all.insert(all.end(), mde, mde + 2 + mde[1]);
        std::vector<uint8_t> zeroed(f, f + 2 + f[1]);
        memset(zeroed.data() + 4, 0, 16);
        all.insert(all.end(), zeroed.begin(), zeroed.end());
        uint8_t mic[16];
        CCAESCmac(b.ptk, all.data(), all.size(), mic);
        assert(!memcmp(mic, parsed.mic, 16));
        const uint8_t *r1name = nullptr;
        assert(rsneFtAkms(rsne, &r1name) && r1name && !memcmp(r1name, b.pmkR1Name, 16));
        assert(!memcmp(parsed.anonce, b.anonce, 32) && !memcmp(parsed.snonce, b.snonce, 32));
    }

    // Reassociation response with the GTK (and IGTK on MFP) wrapped in the KEK, MIC seq 6.
    auto buildResponse = [&](bool corruptMic, bool corruptWrap, uint8_t count) {
        std::vector<uint8_t> out(800);
        uint8_t *p = out.data();
        size_t n = writeRsne(p, rsn, b.pmkR1Name);
        const size_t rsneAt = 0;
        const size_t mdeAt = n;
        n += writeMde(p + n, domain());
        const size_t fteAt = n;
        const uint8_t control[2] = {0, count};
        n += writeFte(p + n, control, nullptr, b.anonce, b.snonce, kApB, kR0kh, sizeof(kR0kh) - 1);
        // GTK subelement.
        std::vector<uint8_t> wrapped = wrap(b.ptk + 16, b.gtk, 16);
        if (corruptWrap) wrapped[3] ^= 1;
        std::vector<uint8_t> sub = {2, uint8_t(11 + wrapped.size()), 0x01, 0x00, 16, 7, 0, 0, 0, 0, 0, 0, 0};
        sub.insert(sub.end(), wrapped.begin(), wrapped.end());
        if (mfp) {
            std::vector<uint8_t> w = wrap(b.ptk + 16, b.igtk, 16);
            std::vector<uint8_t> isub = {4, uint8_t(9 + w.size()), 4, 0, 9, 0, 0, 0, 0, 0, 16};
            isub.insert(isub.end(), w.begin(), w.end());
            sub.insert(sub.end(), isub.begin(), isub.end());
        }
        memcpy(p + n, sub.data(), sub.size());
        p[fteAt + 1] = uint8_t(p[fteAt + 1] + sub.size());
        n += sub.size();
        std::vector<uint8_t> all(kSta, kSta + 6);
        all.insert(all.end(), kApB, kApB + 6);
        all.push_back(6);
        all.insert(all.end(), p + rsneAt, p + mdeAt);
        all.insert(all.end(), p + mdeAt, p + fteAt);
        std::vector<uint8_t> zeroed(p + fteAt, p + n);
        memset(zeroed.data() + 4, 0, 16);
        all.insert(all.end(), zeroed.begin(), zeroed.end());
        uint8_t mic[16];
        CCAESCmac(b.ptk, all.data(), all.size(), mic);
        if (corruptMic) mic[0] ^= 0x80;
        memcpy(p + fteAt + 4, mic, 16);
        out.resize(n);
        return out;
    };
    GroupKey gtk, igtk;
    bool haveIgtk;
    for (int t = 0; t < 3; ++t) {
        Session u = s;
        std::vector<uint8_t> bad = buildResponse(t == 0, t == 1, t == 2 ? 2 : 3);
        assert(!u.onReassocResponse(kCrypto, bad.data(), bad.size(), gtk, igtk, haveIgtk));
    }
    std::vector<uint8_t> good = buildResponse(false, false, 3);
    assert(s.onReassocResponse(kCrypto, good.data(), good.size(), gtk, igtk, haveIgtk));
    assert(gtk.id == 1 && gtk.length == 16 && !memcmp(gtk.key, b.gtk, 16) && gtk.rsc[0] == 7);
    assert(haveIgtk == mfp);
    if (mfp) assert(igtk.id == 4 && !memcmp(igtk.key, b.igtk, 16) && igtk.rsc[0] == 9);
    assert(s.phase == Session::Idle && !memcmp(s.ptk + 32, b.ptk + 32, 16));
    // A second copy of the response is not taken again.
    assert(!s.onReassocResponse(kCrypto, good.data(), good.size(), gtk, igtk, haveIgtk));

    // A new join elsewhere forgets the domain's keys.
    Mde other = domain();
    other.mdid[1] ^= 0xff;
    s.beginInitial(akm, other, kSsid, 7, kSta);
    assert(!s.haveR0 && !s.canRoamTo(domain(), kSsid, 7));
}

static Bss bss(const uint8_t *bssid, uint8_t channel, int rssi, const char *ssid)
{
    Bss b;
    memcpy(b.bssid, bssid, 6);
    b.channel = channel;
    b.rssi = int8_t(rssi);
    b.ssidLength = uint8_t(strlen(ssid));
    memcpy(b.ssid, ssid, b.ssidLength);
    b.tsf = 0x0102030405060708ull;
    b.phyType = 9;
    return b;
}

static void testRadioMeasurement()
{
    static const uint8_t apC[6] = {0x0a, 0x0a, 0x0a, 0, 0, 3};
    static const uint8_t ies[] = {0, 7, 'f', 't', '-', 't', 'e', 's', 't', 1, 1, 0x8c, 48, 2, 1, 0};
    Bss list[3] = {bss(kApA, 36, -50, "ft-test"), bss(kApB, 149, -60, "ft-test"), bss(apC, 6, -70, "other")};
    list[0].ies = ies;
    list[0].iesLength = sizeof(ies);
    uint8_t out[2000];
    // Beacon request, table mode, wildcard BSSID, all channels, detail 0: three reports.
    uint8_t req[] = {kRmMeasReq, 9, 0, 0, kElemMeasReq, 3 + 13 + 3, 1, 0, 5,
                     81, 0, 0, 0, 0x10, 0, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 1, 0};
    size_t n = answerMeasurementRequest(req, sizeof(req), list, 3, out, sizeof(out));
    assert(n == 3 + 3 * (2 + 3 + 26));
    assert(out[0] == kCatRm && out[1] == kRmMeasRep && out[2] == 9);
    assert(out[3] == kElemMeasRep && out[5] == 1 && out[7] == 5);   // token, type
    assert(out[3 + 2 + 3] == 115 && out[3 + 2 + 4] == 36);          // operating class, channel
    assert(out[3 + 2 + 3 + 13] == rcpi(-50) && !memcmp(out + 3 + 2 + 3 + 15, kApA, 6));
    // SSID filter, channel filter.
    uint8_t ssidReq[] = {kRmMeasReq, 9, 0, 0, kElemMeasReq, 3 + 13 + 7 + 3, 1, 0, 5,
                         81, 149, 0, 0, 0x10, 0, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                         0, 5, 'f', 't', '-', 't', 'e', 2, 1, 0};
    n = answerMeasurementRequest(ssidReq, sizeof(ssidReq), list, 3, out, sizeof(out));
    assert(n == 3 + 5 && out[3] == kElemMeasRep && out[4] == 3);   // "ft-te" matches nothing: an empty report
    // Detail 2 (the default): the stored elements ride along in the Reported Frame Body.
    uint8_t full[] = {kRmMeasReq, 9, 0, 0, kElemMeasReq, 3 + 13, 1, 0, 5,
                      81, 36, 0, 0, 0x10, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    n = answerMeasurementRequest(full, sizeof(full), list, 3, out, sizeof(out));
    assert(n == 3 + 2 + 3 + 26 + 2 + 12 + sizeof(ies));
    // Detail 1 with a Request for the SSID only.
    uint8_t some[] = {kRmMeasReq, 9, 0, 0, kElemMeasReq, 3 + 13 + 3 + 3, 1, 0, 5,
                      81, 36, 0, 0, 0x10, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 1, 1, 10, 1, 0};
    n = answerMeasurementRequest(some, sizeof(some), list, 3, out, sizeof(out));
    assert(n == 3 + 2 + 3 + 26 + 2 + 12 + 9);
    // Another measurement type: incapable. The "enable" bit: no answer at all.
    uint8_t chan[] = {kRmMeasReq, 4, 0, 0, kElemMeasReq, 3, 7, 0, 3};
    n = answerMeasurementRequest(chan, sizeof(chan), list, 3, out, sizeof(out));
    assert(n == 3 + 5 && out[3 + 3] == 0x02 && out[3 + 4] == 3);
    uint8_t enable[] = {kRmMeasReq, 4, 0, 0, kElemMeasReq, 3, 7, 0x02, 5};
    assert(answerMeasurementRequest(enable, sizeof(enable), list, 3, out, sizeof(out)) == 0);
    // A room that fits nothing.
    assert(answerMeasurementRequest(req, sizeof(req), list, 3, out, 2) == 0);
    // Link measurement.
    uint8_t link[] = {kRmLinkReq, 3, 10, 20};
    n = answerLinkMeasurement(link, sizeof(link), -60, 15, out, sizeof(out));
    assert(n == 11 && out[1] == kRmLinkRep && out[2] == 3 && out[3] == kElemTpcReport && out[5] == 15 &&
           out[6] == 22 && out[9] == rcpi(-60));
    // Neighbor report response with a preference subelement.
    uint8_t nr[] = {kRmNeighborRep, 6,
                    kElemNeighbor, 16, 0x0a, 0x0a, 0x0a, 0, 0, 2, 0x8f, 0, 0, 0, 125, 149, 9, 3, 1, 200,
                    kElemNeighbor, 13, 0x0a, 0x0a, 0x0a, 0, 0, 3, 0x8f, 0, 0, 0, 81, 6, 7};
    Neighbor nb[4];
    assert(parseNeighborResponse(nr, sizeof(nr), 6, nb, 4) == 2);
    assert(nb[0].channel == 149 && nb[0].preference == 200 && nb[1].preference == -1 && nb[1].channel == 6);
    assert(parseNeighborResponse(nr, sizeof(nr), 7, nb, 4) == 0);   // another dialog
    assert(rcpi(-120) == 0 && rcpi(0) == 220 && rcpi(-110) == 0 && rcpi(-60) == 100);
    static const uint8_t caps[] = {70, 5, 0x02, 0, 0, 0, 0, 127, 3, 0, 0, 0x08};
    assert(apHasRm(caps, sizeof(caps)) && apHasNeighborReport(caps, sizeof(caps)) && apHasBtm(caps, sizeof(caps)));
    assert(!apHasBtm(caps, 7) && !apHasRm(caps + 7, 5));
}

static void testBssTransition()
{
    static const uint8_t apC[6] = {0x0a, 0x0a, 0x0a, 0, 0, 3};
    static const uint8_t apD[6] = {0x0a, 0x0a, 0x0a, 0, 0, 4};
    Bss list[4] = {bss(kApA, 36, -75, "ft-test"), bss(kApB, 149, -55, "ft-test"),
                   bss(apC, 44, -50, "ft-test"), bss(apD, 1, -90, "ft-test")};
    // Candidate list: C preferred 255 but B 100; D (too weak) 250; A is the current AP.
    uint8_t req[] = {kWnmBtmReq, 12, 0x01 | 0x04, 10, 0, 50,
                     kElemNeighbor, 16, 0x0a, 0x0a, 0x0a, 0, 0, 2, 0, 0, 0, 0, 125, 149, 9, 3, 1, 100,
                     kElemNeighbor, 16, 0x0a, 0x0a, 0x0a, 0, 0, 3, 0, 0, 0, 0, 115, 44, 9, 3, 1, 255,
                     kElemNeighbor, 16, 0x0a, 0x0a, 0x0a, 0, 0, 4, 0, 0, 0, 0, 81, 1, 7, 3, 1, 250};
    BtmRequest r;
    assert(parseBtmRequest(req, sizeof(req), r) && r.token == 12 && r.disassocImminent() &&
           r.candidateCount == 3 && r.disassocTimer == 10);
    assert(chooseBtmTarget(r, list, 4, kApA, -75) == 2);
    // C excluded (preference 0): B.
    req[6 + 2 + 16 + 2 + 15] = 0;
    assert(parseBtmRequest(req, sizeof(req), r) && chooseBtmTarget(r, list, 4, kApA, -75) == 1);
    // Abridged: a BSS not on the list counts as excluded; only B (and the weak D) are listed.
    req[2] |= 0x02;
    assert(parseBtmRequest(req, sizeof(req), r) && chooseBtmTarget(r, list, 4, kApA, -75) == 1);
    // Without a list: the strongest other BSS of the network.
    uint8_t bare[] = {kWnmBtmReq, 13, 0x04, 0, 0, 0};
    assert(parseBtmRequest(bare, sizeof(bare), r) && chooseBtmTarget(r, list, 4, kApA, -75) == 2);
    // Only the current AP and a weak one: no target.
    Bss lonely[2] = {list[0], list[3]};
    assert(chooseBtmTarget(r, lonely, 2, kApA, -75) == -1);
    // The AP isn't ending the association: no list, so the target must be at least as strong as the
    // current AP (C, -50 dBm). Told that it is ending, the station takes what there is.
    bare[2] = 0;
    assert(parseBtmRequest(bare, sizeof(bare), r) && !r.leaving());
    assert(chooseBtmTarget(r, list, 4, kApA, -50) == 2 && chooseBtmTarget(r, list, 4, kApA, -49) == -1);
    for (uint8_t mode : {0x04, 0x10}) {
        r.mode = mode;
        assert(r.leaving() && chooseBtmTarget(r, list, 4, kApA, -40) == 2);
    }
    // An AP on the list needs -70 dBm or the current AP's signal, whatever its preference.
    uint8_t steer[] = {kWnmBtmReq, 15, 0x01, 0, 0, 50,
                       kElemNeighbor, 16, 0x0a, 0x0a, 0x0a, 0, 0, 2, 0, 0, 0, 0, 125, 149, 9, 3, 1, 255};
    assert(parseBtmRequest(steer, sizeof(steer), r) && !r.leaving() && r.candidateCount == 1);
    Bss two[2] = {bss(kApA, 36, -40, "ft-test"), bss(kApB, 149, -70, "ft-test")};
    assert(chooseBtmTarget(r, two, 2, kApA, -40) == 1);
    two[1].rssi = -71;
    assert(chooseBtmTarget(r, two, 2, kApA, -40) == -1 && chooseBtmTarget(r, two, 2, kApA, -71) == 1);
    // ... and one that isn't on it (C, stronger than B) the current AP's signal, even next to a listed B.
    assert(chooseBtmTarget(r, list, 4, kApA, -45) == 1);
    // BSS termination and a session URL come before the list.
    uint8_t term[] = {kWnmBtmReq, 14, 0x01 | 0x08 | 0x10, 0, 0, 0,
                      4, 10, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0,
                      3, 'a', 'b', 'c',
                      kElemNeighbor, 13, 0x0a, 0x0a, 0x0a, 0, 0, 2, 0, 0, 0, 0, 125, 149, 9};
    assert(parseBtmRequest(term, sizeof(term), r) && r.candidateCount == 1 && r.essDisassoc());
    // Truncated URL.
    uint8_t cut[] = {kWnmBtmReq, 14, 0x10, 0, 0, 0, 9, 'a'};
    assert(!parseBtmRequest(cut, sizeof(cut), r));
    // Responses.
    uint8_t out[16];
    assert(writeBtmResponse(12, kBtmAccept, kApB, out) == 11 && out[0] == kCatWnm && out[1] == kWnmBtmResp &&
           out[2] == 12 && out[3] == 0 && !memcmp(out + 5, kApB, 6));
    assert(writeBtmResponse(12, kBtmRejectNoCandidate, nullptr, out) == 5 && out[3] == 7);
}

static void testFuzz()
{
    srand(1234);
    uint8_t buf[300], out[2048];
    Bss list[2] = {bss(kApA, 36, -50, "x"), bss(kApB, 1, -60, "y")};
    for (int round = 0; round < 200000; ++round) {
        const size_t length = size_t(rand()) % sizeof(buf);
        for (size_t i = 0; i < length; ++i) buf[i] = uint8_t(rand());
        // Make the interesting IDs common.
        if (length > 2 && round % 3 == 0) buf[0] = uint8_t(round % 2 ? kElemFte : kElemRsn);
        if (length) buf[1] = uint8_t(length - 2 < 255 ? (length >= 2 ? length - 2 : 0) : 255);
        Fte f;
        Mde m;
        uint8_t stripped[kMaxIe];
        size_t strippedLength;
        if (length >= 2 && buf[1] + 2 <= length) {
            (void)parseFte(buf, f);
            (void)parseMde(buf, m);
            if (buf[0] == kElemRsn) {
                const uint8_t *pmkid;
                (void)rsneFtAkms(buf, &pmkid);
                (void)rsneWithoutPmkid(buf, stripped, &strippedLength);
            }
        }
        (void)findElement(buf, length, uint8_t(rand()));
        if (length) {
            buf[0] = kRmMeasReq;
            (void)answerMeasurementRequest(buf, length, list, 2, out, sizeof(out));
            buf[0] = kRmNeighborRep;
            Neighbor nb[8];
            (void)parseNeighborResponse(buf, length, buf[1 % length], nb, 8);
            buf[0] = kWnmBtmReq;
            BtmRequest r;
            if (parseBtmRequest(buf, length, r)) (void)chooseBtmTarget(r, list, 2, kApA, -60);
            buf[0] = kRmLinkReq;
            (void)answerLinkMeasurement(buf, length, -50, 10, out, sizeof(out));
        }
        Session s;
        s.beginInitial(kAkmFtPsk, domain(), kSsid, 7, kSta);
        (void)s.onInitialAssocResponse(buf, length);
        s.phase = Session::AuthSent;
        (void)s.onAuthResponse(kCrypto, buf, length);
        s.phase = Session::ReassocSent;
        GroupKey g, i;
        bool h;
        (void)s.onReassocResponse(kCrypto, buf, length, g, i, h);
    }
}

int main(int argc, char **argv)
{
    const bool vectors = argc > 1 && !strcmp(argv[1], "--vectors");
    testKeyHierarchyMatchesReference(vectors);
    if (vectors)
        return 0;
    testCmacRfc4493();
    testRsne();
    testFteParse();
    testInitialAssociationAndRoam(false);
    testInitialAssociationAndRoam(true);
    testRadioMeasurement();
    testBssTransition();
    testFuzz();
    printf("fastroam: ok\n");
    return 0;
}
