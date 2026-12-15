// WPA3-Enterprise 192-bit mode (plan G10): include/SuiteB.hpp against known answers.
//
// - GCMP-256 and BIP-GMAC-256: IEEE P802.11ac/D7.0 M.11.1 and M.9.1 (802.11-2016 Annex J), as hostapd's
//   wlantest/test_vectors.c carries them; GCMP-128 and BIP-GMAC-128 from the same annexes;
// - GCM: NIST SP 800-38D / McGrew-Viega test case 13 and 14 (AES-256), and a GMAC over a 20-byte AAD
//   checked with `openssl mac ... GMAC`;
// - HMAC-SHA-384: RFC 4231 test case 2;
// - KDF-SHA-384 PTK, PMKID and the 24-byte EAPOL MIC: computed with Python's hmac/hashlib, an
//   implementation independent of this one (802.11 has no Suite-B PTK vector).
// AES and SHA-384 come from CommonCrypto here; the kernel uses BearSSL's AES and OpenBSD's sha2.c.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <SuiteB.hpp>

struct Aes {
    uint8_t key[32];
    size_t keyLen;
    Aes(const uint8_t *k, size_t n) : keyLen(n) { memcpy(key, k, n); }
    void operator()(const uint8_t in[16], uint8_t out[16]) const
    {
        size_t moved = 0;
        CCCryptorStatus s = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, keyLen,
                                    nullptr, in, 16, out, 16, &moved);
        assert(s == kCCSuccess && moved == 16);
    }
};

struct Sha384 {
    typedef CC_SHA512_CTX Ctx;
    static void init(Ctx &c) { CC_SHA384_Init(&c); }
    static void update(Ctx &c, const uint8_t *p, size_t n) { CC_SHA384_Update(&c, p, CC_LONG(n)); }
    static void final(Ctx &c, uint8_t out[48]) { CC_SHA384_Final(out, &c); }
};

// Hex digits; spaces are skipped.
static std::vector<uint8_t> hex(const char *s)
{
    std::vector<uint8_t> v;
    int high = -1;
    for (; *s; ++s) {
        if (*s == ' ')
            continue;
        unsigned d;
        char c[2] = { *s, 0 };
        assert(sscanf(c, "%1x", &d) == 1);
        if (high < 0) {
            high = int(d);
        } else {
            v.push_back(uint8_t(high << 4 | d));
            high = -1;
        }
    }
    assert(high < 0);
    return v;
}

static void expectBytes(const uint8_t *got, const std::vector<uint8_t> &want, const char *what)
{
    if (memcmp(got, want.data(), want.size()) != 0) {
        fprintf(stderr, "%s mismatch\n got: ", what);
        for (size_t i = 0; i < want.size(); ++i) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\nwant: ");
        for (size_t i = 0; i < want.size(); ++i) fprintf(stderr, "%02x", want[i]);
        fprintf(stderr, "\n");
        assert(false);
    }
}

// GCMP-encrypt an MPDU as the kernel does: header, GCMP header, text in pieces, MIC.
static std::vector<uint8_t> gcmpEncrypt(const Aes &aes, const std::vector<uint8_t> &frame,
                                        size_t hdrLen, uint64_t pn, uint8_t keyId, size_t split)
{
    std::vector<uint8_t> out(frame.begin(), frame.begin() + hdrLen);
    uint8_t aad[30], nonce[12], hdr[8], mic[16];
    // The header goes out with the Protected bit (the vector's frame has it).
    const size_t aadLen = SuiteB::gcmpAad(frame.data(), aad);
    SuiteB::gcmpNonce(frame.data(), pn, nonce);
    SuiteB::gcmpHeader(pn, keyId, hdr);
    out.insert(out.end(), hdr, hdr + 8);
    SuiteB::Gcm<Aes> gcm(aes, nonce, aad, aadLen);
    const size_t textLen = frame.size() - hdrLen;
    std::vector<uint8_t> text(textLen);
    // Two pieces, as an mbuf chain hands them over.
    const size_t first = split < textLen ? split : textLen;
    gcm.crypt(frame.data() + hdrLen, text.data(), first, true);
    gcm.crypt(frame.data() + hdrLen + first, text.data() + first, textLen - first, true);
    gcm.tag(mic);
    out.insert(out.end(), text.begin(), text.end());
    out.insert(out.end(), mic, mic + 16);
    return out;
}

// Decrypt and check, as the kernel's receive path does. Returns false on a bad MIC.
static bool gcmpDecrypt(const Aes &aes, const std::vector<uint8_t> &mpdu, size_t hdrLen,
                        std::vector<uint8_t> &plain)
{
    uint64_t pn = 0;
    if (!SuiteB::gcmpPn(mpdu.data() + hdrLen, pn))
        return false;
    uint8_t aad[30], nonce[12], mic[16];
    const size_t aadLen = SuiteB::gcmpAad(mpdu.data(), aad);
    SuiteB::gcmpNonce(mpdu.data(), pn, nonce);
    const size_t textLen = mpdu.size() - hdrLen - 8 - 16;
    plain.assign(textLen, 0);
    SuiteB::Gcm<Aes> gcm(aes, nonce, aad, aadLen);
    gcm.crypt(mpdu.data() + hdrLen + 8, plain.data(), textLen, false);
    gcm.tag(mic);
    return !SuiteB::constantTimeDiffer(mic, mpdu.data() + hdrLen + 8 + textLen, 16);
}

static void testGcmNist()
{
    // Test case 13: K = 0^256, IV = 0^96, no AAD, no text.
    uint8_t key[32] = {}, iv[12] = {}, tag[16];
    Aes aes(key, 32);
    {
        SuiteB::Gcm<Aes> g(aes, iv, nullptr, 0);
        g.tag(tag);
        expectBytes(tag, hex("530f8afbc74536b9a963b4f1c4cb738b"), "GCM TC13 tag");
    }
    // Test case 14: P = 0^128.
    {
        uint8_t p[16] = {}, c[16];
        SuiteB::Gcm<Aes> g(aes, iv, nullptr, 0);
        g.crypt(p, c, 16, true);
        g.tag(tag);
        expectBytes(c, hex("cea7403d4d606b6e074ec5d3baf39d18"), "GCM TC14 ciphertext");
        expectBytes(tag, hex("d0d1c8a799996bf0265b98b5d48ab919"), "GCM TC14 tag");
    }
    // GMAC over a 20-byte AAD (padding of a partial block), checked with openssl mac GMAC.
    {
        auto k = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        auto n = hex("cafebabefacedbaddecaf888");
        auto a = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        Aes aes2(k.data(), 32);
        SuiteB::Gmac<Aes> g(aes2, n.data());
        g.update(a.data(), 7);       // in pieces
        g.update(a.data() + 7, 13);
        g.tag(tag);
        expectBytes(tag, hex("9f6be07603c0b0bd1272854063e9c9ba"), "GMAC 20-byte AAD");
    }
}

static const char *kGcmpFrame =
    "88480b000fd2e128a57c5030f184440850 30f18444088033 0300"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627";

static void testGcmp256()
{
    // IEEE P802.11ac/D7.0 M.11.1 GCMP-256: a QoS data frame (TID 3), Protected and Retry set.
    auto tk = hex("c97c1f67ce371185514a8a19f2bdd52f000102030405060708090a0b0c0d0e0f");
    auto frame = hex(kGcmpFrame);
    assert(frame.size() == 66);
    const uint64_t pn = 0x00895F5F2B08ULL;
    auto want = hex("88480b000fd2e128a57c5030f184440850 30f18444088033"
                     "0300082b00205f5f8900658343c8b14447d9211defd46ad89c710c6fc33333236e3997b9176a5a8be779b21266555e70ad79114316859095473d5b1bd596b3dea3bf");
    assert(want.size() == 90);
    Aes aes(tk.data(), 32);
    for (size_t split : {size_t(0), size_t(1), size_t(16), size_t(17), size_t(40)}) {
        auto got = gcmpEncrypt(aes, frame, 26, pn, 0, split);
        assert(got.size() == want.size());
        expectBytes(got.data(), want, "GCMP-256 MPDU");
    }
    std::vector<uint8_t> plain;
    assert(gcmpDecrypt(aes, want, 26, plain));
    assert(plain.size() == 40 && memcmp(plain.data(), frame.data() + 26, 40) == 0);
    // Any changed bit of the AAD, header PN, text or MIC fails; Retry/PwrMgt/MoreData don't count.
    for (size_t i : {size_t(4), size_t(10), size_t(24), size_t(26), size_t(40), size_t(89)}) {
        auto bad = want;
        bad[i] ^= 0x01;
        assert(!gcmpDecrypt(aes, bad, 26, plain));
    }
    auto retry = want;
    retry[1] ^= 0x08 | 0x10 | 0x20;
    assert(gcmpDecrypt(aes, retry, 26, plain));
    // Sequence number bits are masked out of the AAD; the fragment number isn't.
    auto seq = want;
    seq[23] ^= 0x10;
    assert(gcmpDecrypt(aes, seq, 26, plain));
    seq = want;
    seq[22] ^= 0x01;
    assert(!gcmpDecrypt(aes, seq, 26, plain));
}

static void testGcmp128()
{
    // IEEE Std 802.11ad-2012 M.11.1 GCMP test MPDU #2: the same frame with a 128-bit key.
    auto tk = hex("c97c1f67ce371185514a8a19f2bdd52f");
    auto frame = hex(kGcmpFrame);
    Aes aes(tk.data(), 16);
    auto got = gcmpEncrypt(aes, frame, 26, 0x00895F5F2B08ULL, 0, 20);
    expectBytes(got.data() + 34, hex("60e9700cc4d40ac6d288b201c38f5bf08b807442640a1596e5dbdad41d1f3623f45d7a12db7afb23"),
                "GCMP-128 text");
    expectBytes(got.data() + 74, hex("def619c2a374b6df66ffa53b6c69d79e"), "GCMP-128 MIC");
}

static std::vector<uint8_t> bipGmac(const Aes &aes, const std::vector<uint8_t> &frame, uint64_t ipn,
                                    uint16_t keyId)
{
    std::vector<uint8_t> out = frame;
    uint8_t mmie[26] = { 76, 24, uint8_t(keyId), uint8_t(keyId >> 8) };
    for (int i = 0; i < 6; ++i) mmie[4 + i] = uint8_t(ipn >> (8 * i));
    uint8_t aad[20], nonce[12], mic[16];
    SuiteB::bipAad(frame.data(), aad);
    SuiteB::bipGmacNonce(frame.data(), ipn, nonce);
    SuiteB::Gmac<Aes> g(aes, nonce);
    g.update(aad, 20);
    g.update(frame.data() + 24, frame.size() - 24);
    g.update(mmie, 26);
    g.tag(mic);
    memcpy(mmie + 10, mic, 16);
    out.insert(out.end(), mmie, mmie + 26);
    return out;
}

static void testBipGmac()
{
    // IEEE P802.11ac/D7.0 M.9.1: a broadcast Deauthentication, IPN 4, key ID 4.
    auto frame = hex("c0000000ffffffffffff02000000000002000000000009000200");
    assert(frame.size() == 26);
    auto igtk256 = hex("4ea9543e09cf2b1eca66ffc58bdecbcf000102030405060708090a0b0c0d0e0f");
    Aes aes256(igtk256.data(), 32);
    auto got = bipGmac(aes256, frame, 4, 4);
    assert(got.size() == 52);
    expectBytes(got.data(), hex("c0000000ffffffffffff02000000000002000000000009000200"
                                "4c180400040000000000" "23be59dcc7022ee383627ebb1017ddfc"), "BIP-GMAC-256 frame");
    auto igtk128 = hex("4ea9543e09cf2b1eca66ffc58bdecbcf");
    Aes aes128(igtk128.data(), 16);
    got = bipGmac(aes128, frame, 4, 4);
    expectBytes(got.data() + 36, hex("3ed862fb0f3338dd3386c897e2ed053d"), "BIP-GMAC-128 MIC");
    // Retry, PwrMgt and MoreData are masked from the AAD; other FC bits and the addresses aren't.
    auto retry = frame;
    retry[1] |= 0x08 | 0x10 | 0x20;
    auto r = bipGmac(aes256, retry, 4, 4);
    auto r256 = bipGmac(aes256, frame, 4, 4);
    assert(memcmp(r.data() + 36, r256.data() + 36, 16) == 0);
    auto other = frame;
    other[10] ^= 1;
    auto o = bipGmac(aes256, other, 4, 4);
    assert(memcmp(o.data() + 36, r256.data() + 36, 16) != 0);
}

static void testHmacKdf()
{
    // RFC 4231 test case 2.
    {
        uint8_t out[48];
        SuiteB::HmacSha384<Sha384> h;
        h.init(reinterpret_cast<const uint8_t *>("Jefe"), 4);
        h.update(reinterpret_cast<const uint8_t *>("what do ya want "), 16);
        h.update(reinterpret_cast<const uint8_t *>("for nothing?"), 12);
        h.final(out);
        expectBytes(out, hex("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e"
                             "8e2240ca5e69e2c78b3239ecfab21649"), "HMAC-SHA-384 RFC 4231 #2");
    }
    // Suite-B PTK: PMK 00..2f, AA 00:11:22:33:44:55, SPA 66:77:88:99:aa:bb, ANonce 10..2f,
    // SNonce 30..4f; expected values from Python hmac/hashlib.
    uint8_t pmk[48], an[32], sn[32];
    for (int i = 0; i < 48; ++i) pmk[i] = uint8_t(i);
    for (int i = 0; i < 32; ++i) { an[i] = uint8_t(0x10 + i); sn[i] = uint8_t(0x30 + i); }
    const uint8_t aa[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const uint8_t spa[6] = { 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb };
    const auto wantPtk = hex("c259a0a11a598889f40b5e1dd4b65f4c1e41abde59e593ec622d37b7ead14a2514eaa4164f5459c0"
                             "ab2815f8187ffcdd7097d514a49c2ba7d5b6460f441a42322635dd4ebf1e6a765591beb53f744b23"
                             "aae2b78bb09a6e35");
    assert(wantPtk.size() == SuiteB::kPtkLen);
    uint8_t ptk[SuiteB::kPtkLen];
    SuiteB::derivePtk<Sha384>(pmk, aa, spa, an, sn, ptk);
    expectBytes(ptk, wantPtk, "Suite-B PTK");
    // The order of the addresses and nonces doesn't matter (Min/Max).
    uint8_t ptk2[SuiteB::kPtkLen];
    SuiteB::derivePtk<Sha384>(pmk, spa, aa, sn, an, ptk2);
    assert(memcmp(ptk, ptk2, sizeof(ptk)) == 0);
    uint8_t id[16];
    SuiteB::pmkid<Sha384>(pmk, aa, spa, id);
    expectBytes(id, hex("59f8f41cb8a3f1653d496721bd4049cb"), "Suite-B PMKID");

    // A Message 2: Key Info 0x010a (version 0, pairwise, MIC), replay 1, SNonce, an RSN element of
    // 20 zero bytes as Key Data. MIC from Python: HMAC-SHA-384(KCK, frame with zero MIC)[:24].
    uint8_t frame[SuiteB::kHeaderLen + 22], rsn[22] = { 0x30, 20 };
    const uint8_t replay[8] = { 0, 0, 0, 0, 0, 0, 0, 1 };
    const size_t len = SuiteB::buildFrame(frame, 0x010a, replay, sn, rsn, 22);
    assert(len == sizeof(frame));
    expectBytes(frame, hex("0103007d02010a00000000000000000001303132333435363738393a3b3c3d3e3f40414243444546474849"
                           "4a4b4c4d4e4f00000000000000000000000000000000000000000000000000000000000000000000000000"
                           "00000000000000000000000000000000000000001630140000000000000000000000000000000000000000"), "Message 2 frame");
    SuiteB::frameMic<Sha384>(ptk, frame, len, frame + SuiteB::kOffMic);
    expectBytes(frame + SuiteB::kOffMic, hex("cf5b96761812cd09be0c92d59091b6f15001f2f1ffffd111"), "EAPOL MIC");
    assert(SuiteB::micValid<Sha384>(ptk, frame, len));
    for (size_t i : {size_t(0), size_t(SuiteB::kOffNonce), size_t(SuiteB::kOffMic + 23), size_t(len - 1)}) {
        frame[i] ^= 0x80;
        assert(!SuiteB::micValid<Sha384>(ptk, frame, len));
        frame[i] ^= 0x80;
    }
    assert(SuiteB::micValid<Sha384>(ptk, frame, len));
}

static void testFrames()
{
    using namespace SuiteB;
    uint8_t f[300] = {};
    const uint8_t replay[8] = {};
    // Message 1: Ack, pairwise, no MIC, version 0.
    size_t n = buildFrame(f, kInfoPairwise | kInfoAck, replay, nullptr, nullptr, 0);
    assert(n == kHeaderLen && frameValid(f, n, 2048) && classify(f) == Message::Pairwise1);
    // The lengths: the declared body must hold the fixed header, lie inside the packet and the
    // limit, and the Key Data Length must fit.
    assert(!frameValid(f, n - 1, 2048));
    assert(!frameValid(f, n, n - 1));
    write16be(f + 2, uint16_t(kHeaderLen - 5));
    assert(!frameValid(f, 300, 2048));
    write16be(f + 2, uint16_t(kHeaderLen - 4 + 10));
    write16be(f + kOffKeyDataLength, 10);
    assert(frameValid(f, kHeaderLen + 10, 2048) && !frameValid(f, kHeaderLen + 9, 2048));
    write16be(f + kOffKeyDataLength, 11);
    assert(!frameValid(f, kHeaderLen + 10, 2048));
    write16be(f + kOffKeyDataLength, 0xffff);
    assert(!frameValid(f, 300, 2048));
    // Message 3 and group Message 1; version bits other than 0 and requests are not Suite-B frames.
    buildFrame(f, kInfoPairwise | kInfoAck | kInfoMic | kInfoInstall | kInfoSecure | kInfoEncrypted,
               replay, nullptr, nullptr, 0);
    assert(classify(f) == Message::Pairwise3);
    buildFrame(f, kInfoAck | kInfoMic | kInfoSecure | kInfoEncrypted, replay, nullptr, nullptr, 0);
    assert(classify(f) == Message::Group1);
    for (uint16_t v = 1; v <= 3; ++v) {
        buildFrame(f, uint16_t(kInfoAck | kInfoMic | kInfoSecure | v), replay, nullptr, nullptr, 0);
        assert(classify(f) == Message::Invalid);
    }
    buildFrame(f, kInfoPairwise | kInfoMic, replay, nullptr, nullptr, 0);   // Message 2/4 (ours)
    assert(classify(f) == Message::Invalid);
    buildFrame(f, kInfoPairwise | kInfoAck | kInfoMic | kInfoRequest, replay, nullptr, nullptr, 0);
    assert(classify(f) == Message::Invalid);
    buildFrame(f, kInfoPairwise | kInfoAck, replay, nullptr, nullptr, 0);
    f[kOffDescriptor] = 254;   // WPA descriptor
    assert(classify(f) == Message::Invalid);
    f[kOffDescriptor] = 2;
    f[1] = 0;                  // EAP packet, not EAPOL-Key
    assert(classify(f) == Message::Invalid);

    // Key Data of a Message 3: RSN element, GTK KDE, IGTK KDE, then key-wrap padding.
    std::vector<uint8_t> kd = { 0x30, 26 };
    uint8_t body[26];
    assert(rsnBody(body, 0x000c, false) == 26);
    kd.insert(kd.end(), body, body + 26);
    std::vector<uint8_t> gtk = { 0xdd, kGtkKdeLength, 0x00, 0x0f, 0xac, 1, 0x01, 0x00 };
    gtk.resize(2 + kGtkKdeLength, 0x5a);
    kd.insert(kd.end(), gtk.begin(), gtk.end());
    std::vector<uint8_t> igtk = { 0xdd, kIgtkKdeLength, 0x00, 0x0f, 0xac, 9, 0x04, 0x00 };
    igtk.resize(2 + kIgtkKdeLength, 0xa5);
    kd.insert(kd.end(), igtk.begin(), igtk.end());
    kd.push_back(0xdd);
    kd.push_back(0x00);
    KeyData parsed = parseKeyData(kd.data(), kd.size());
    assert(parsed.rsn1 == kd.data() && !parsed.rsn2);
    assert(parsed.gtk == kd.data() + 28 && parsed.gtk[1] == 38);
    assert(parsed.igtk == kd.data() + 28 + 40 && parsed.igtk[1] == 44);
    // An element that overruns ends the parse; nothing past it is taken.
    std::vector<uint8_t> cut(kd.begin(), kd.begin() + 28 + 39);
    parsed = parseKeyData(cut.data(), cut.size());
    assert(parsed.rsn1 && !parsed.gtk && !parsed.igtk);

    // The RSN element body we send: 802.11-2020 9.4.2.24 field by field.
    expectBytes(body, hex("0100" "000fac09" "0100" "000fac09" "0100" "000fac0c" "cc00" "0000" "000fac0c"),
                "Suite-B RSN body");
    rsnBody(body, 0xffff, true);
    expectBytes(body + 18, hex("fc10"), "RSN capabilities with PBAC");
}

int main()
{
    testGcmNist();
    testGcmp256();
    testGcmp128();
    testBipGmac();
    testHmacKdf();
    testFrames();
    puts("suiteb_crypto: ok");
}
