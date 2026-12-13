// WPA2-Enterprise on WCL (WCL.hpp): the MSK length (plan G1) and the enterprise auth bits (G4),
// with every personal and SAE request classified exactly as before.
#include <WCL.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
using AirportWCL::LegacyAuth;
using AirportWCL::classifyLegacyAuth;
using AirportWCL::JoinRequest;
using AirportWCL::validCipherKey;

static JoinRequest base(uint32_t upper) {
    JoinRequest j = {};
    j.lowerAuth = 1;
    j.upperAuth = upper;
    j.ssidLength = 3;
    memcpy(j.ssid, "net", 3);
    const uint8_t ie[] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4,
                          1, 0, 0, 0x0f, 0xac, 1, 0x00, 0x00};
    memcpy(j.rsn, ie, sizeof(ie));
    j.rsnLength = sizeof(ie);
    return j;
}

int main() {
    // G1: PMK and PMKSA exactly 32; MSK 32..64; nothing else.
    for (uint32_t len = 0; len <= 80; ++len) {
        assert(validCipherKey(6, len, 0, 0, 0) == (len == 32));
        assert(validCipherKey(7, len, 0, 0, 0) == (len == 32));
        assert(validCipherKey(9, len, 0, 0, 0) == (len >= 32 && len <= 64));
        for (uint32_t c : {0u, 1u, 2u, 3u, 4u, 5u, 8u, 10u})
            assert(!validCipherKey(c, len, 0, 0, 0));
    }
    assert(!validCipherKey(9, 64, 0, 0, 9));   // RSC over 8 bytes

    // G4: each enterprise bit alone, with no key or a cached 32-byte PMK, is Enterprise.
    for (uint32_t bit : {0u, 2u, 7u, 11u, 14u, 15u}) {
        auto j = base(1u << bit);
        assert(classifyLegacyAuth(j) == LegacyAuth::Enterprise);
        j.keyCipher = 6;
        j.keyLength = 32;
        assert(classifyLegacyAuth(j) == LegacyAuth::Enterprise);
    }
    assert(classifyLegacyAuth(base((1u << 2) | (1u << 14))) == LegacyAuth::Enterprise);   // WPA2/WPA3 transition
    assert(classifyLegacyAuth(base((1u << 7) | (1u << 11))) == LegacyAuth::Enterprise);
    // Mixing personal and the new enterprise bits is still refused.
    for (uint32_t bit : {7u, 14u, 15u})
        for (uint32_t p : {1u, 3u, 10u, 12u})
            assert(classifyLegacyAuth(base((1u << bit) | (1u << p))) == LegacyAuth::Invalid);

    // Personal is unchanged: WPA2-PSK with a PMK or a passphrase, WPA/WPA2 mixed, SHA256-PSK.
    for (uint32_t upper : {1u << 3, 1u << 1, (1u << 1) | (1u << 3), 1u << 10, (1u << 3) | (1u << 10)}) {
        auto j = base(upper);
        j.keyCipher = 6;
        j.keyLength = 32;
        assert(classifyLegacyAuth(j) == LegacyAuth::Personal);
        j.keyCipher = 10;
        j.keyLength = 8;
        memcpy(j.key, "password", 8);
        assert(classifyLegacyAuth(j) == LegacyAuth::Personal);
        j.keyLength = 0;
        assert(classifyLegacyAuth(j) == LegacyAuth::Invalid);
    }
    // Bits nobody handles stay Invalid.
    for (uint32_t bit : {4u, 5u, 6u, 8u, 9u, 13u, 16u})
        assert(classifyLegacyAuth(base(1u << bit)) == LegacyAuth::Invalid);

    puts("wcl_enterprise_v2: ok");
    return 0;
}
