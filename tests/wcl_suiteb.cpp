// WPA3-Enterprise 192-bit on WCL (WCL.hpp, plan G10): AKM 12 in the join's RSN element makes an
// enterprise join a Suite-B join, which takes a 48-byte PMK. tests/suiteb_differential.py checks
// that every other join classifies exactly as before.
#include <WCL.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
using AirportWCL::JoinRequest;
using AirportWCL::LegacyAuth;
using AirportWCL::classifyLegacyAuth;
using AirportWCL::rsnHasAkm;
using AirportWCL::suiteBJoin;
using AirportWCL::validSuiteBKey;

// What a WPA3-Enterprise 192-bit AP advertises: group GCMP-256, pairwise GCMP-256, AKM 12,
// MFPR|MFPC, no PMKID, group management BIP-GMAC-256.
static const uint8_t kSuiteBIe[] = {48, 26, 1, 0, 0, 0x0f, 0xac, 9, 1, 0, 0, 0x0f, 0xac, 9,
                                    1, 0, 0, 0x0f, 0xac, 12, 0xc0, 0x00, 0, 0, 0, 0x0f, 0xac, 12};
// WPA2/WPA3-Enterprise: CCMP, AKM 1 and 5.
static const uint8_t kEnterpriseIe[] = {48, 24, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4,
                                        2, 0, 0, 0x0f, 0xac, 1, 0, 0x0f, 0xac, 5, 0x80, 0x00};

static JoinRequest join(uint32_t upper, const uint8_t *ie, size_t length) {
    JoinRequest j = {};
    j.lowerAuth = 1;
    j.upperAuth = upper;
    j.ssidLength = 3;
    memcpy(j.ssid, "net", 3);
    memcpy(j.rsn, ie, length);
    j.rsnLength = uint16_t(length);
    return j;
}

int main() {
    // The AKM list, wherever it sits.
    assert(rsnHasAkm(kSuiteBIe, sizeof(kSuiteBIe), 12));
    assert(!rsnHasAkm(kSuiteBIe, sizeof(kSuiteBIe), 1));
    assert(rsnHasAkm(kEnterpriseIe, sizeof(kEnterpriseIe), 1));
    assert(rsnHasAkm(kEnterpriseIe, sizeof(kEnterpriseIe), 5));
    assert(!rsnHasAkm(kEnterpriseIe, sizeof(kEnterpriseIe), 12));
    // Mixed (transition) list: 12 after 5.
    const uint8_t mixed[] = {48, 24, 1, 0, 0, 0x0f, 0xac, 9, 1, 0, 0, 0x0f, 0xac, 9,
                             2, 0, 0, 0x0f, 0xac, 5, 0, 0x0f, 0xac, 12, 0xc0, 0};
    assert(rsnHasAkm(mixed, sizeof(mixed), 12));
    // AKM 12 under another OUI is not Suite-B.
    uint8_t vendor[sizeof(kSuiteBIe)];
    memcpy(vendor, kSuiteBIe, sizeof(vendor));
    vendor[17] = 0x50;
    vendor[18] = 0x6f;
    vendor[19] = 0x9a;
    assert(!rsnHasAkm(vendor, sizeof(vendor), 12));
    // Malformed: wrong ID, length byte, counts past the end, truncations at every byte.
    uint8_t bad[sizeof(kSuiteBIe)];
    memcpy(bad, kSuiteBIe, sizeof(bad));
    bad[0] = 221;
    assert(!rsnHasAkm(bad, sizeof(bad), 12));
    memcpy(bad, kSuiteBIe, sizeof(bad));
    bad[1] = 27;
    assert(!rsnHasAkm(bad, sizeof(bad), 12));
    memcpy(bad, kSuiteBIe, sizeof(bad));
    bad[8] = 0xff;   // pairwise count
    assert(!rsnHasAkm(bad, sizeof(bad), 12));
    memcpy(bad, kSuiteBIe, sizeof(bad));
    bad[14] = 7;     // AKM count
    assert(!rsnHasAkm(bad, sizeof(bad), 12));
    for (size_t cut = 0; cut < 20; ++cut) {
        uint8_t shorter[sizeof(kSuiteBIe)];
        memcpy(shorter, kSuiteBIe, cut);
        if (cut >= 2) shorter[1] = uint8_t(cut - 2);
        assert(!rsnHasAkm(shorter, cut, 12));
    }
    assert(!rsnHasAkm(nullptr, 28, 12));

    // The 48-byte PMK: PMK and PMKSA exactly 48, MSK 48-64, nothing else.
    for (uint32_t len = 0; len <= 80; ++len) {
        assert(validSuiteBKey(6, len, 0) == (len == 48));
        assert(validSuiteBKey(7, len, 0) == (len == 48));
        assert(validSuiteBKey(9, len, 0) == (len >= 48 && len <= 64));
        for (uint32_t c : {0u, 1u, 2u, 3u, 4u, 5u, 8u, 10u})
            assert(!validSuiteBKey(c, len, 0));
    }
    assert(!validSuiteBKey(9, 64, 9));

    // Each enterprise auth bit with the 192-bit element is a Suite-B join, with no key or a
    // cached 48-byte PMK; a 32-byte PMK still classifies as enterprise.
    for (uint32_t bit : {0u, 2u, 7u, 11u, 14u, 15u}) {
        auto j = join(1u << bit, kSuiteBIe, sizeof(kSuiteBIe));
        assert(classifyLegacyAuth(j) == LegacyAuth::Enterprise && suiteBJoin(j));
        for (uint32_t cipher : {6u, 7u}) {
            j.keyCipher = cipher;
            j.keyLength = 48;
            assert(classifyLegacyAuth(j) == LegacyAuth::Enterprise && suiteBJoin(j));
            j.keyLength = 32;
            assert(classifyLegacyAuth(j) == LegacyAuth::Enterprise && suiteBJoin(j));
            for (uint32_t len : {16u, 40u, 47u, 49u, 64u}) {
                j.keyLength = len;
                assert(classifyLegacyAuth(j) == LegacyAuth::Invalid && !suiteBJoin(j));
            }
        }
        j.keyCipher = 9;
        j.keyLength = 48;
        assert(classifyLegacyAuth(j) == LegacyAuth::Invalid);
    }
    // A 48-byte key without AKM 12 stays invalid, as before; the WPA2-Enterprise element is not Suite-B.
    for (uint32_t bit : {0u, 2u, 7u, 11u, 14u, 15u}) {
        auto j = join(1u << bit, kEnterpriseIe, sizeof(kEnterpriseIe));
        assert(classifyLegacyAuth(j) == LegacyAuth::Enterprise && !suiteBJoin(j));
        j.keyCipher = 6;
        j.keyLength = 48;
        assert(classifyLegacyAuth(j) == LegacyAuth::Invalid && !suiteBJoin(j));
    }
    // Personal and SAE joins never become Suite-B, whatever their element says.
    for (uint32_t upper : {1u << 3, 1u << 8, 1u << 13, 1u << 12}) {
        auto j = join(upper, kSuiteBIe, sizeof(kSuiteBIe));
        assert(!suiteBJoin(j));
    }
    // Open: no element.
    JoinRequest open = {};
    open.lowerAuth = 1;
    assert(!suiteBJoin(open));
    puts("wcl_suiteb: ok");
    return 0;
}
