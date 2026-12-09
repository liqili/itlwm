// Cipher keys an enterprise join may hand the driver (WCL.hpp, plan G1): exactly a 32-byte PMK
// or PMKSA, or a 32..64-byte MSK whose first 32 bytes are the PMK (802.11-2020 12.7.1.3).
#include <WCL.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
using AirportWCL::validCipherKey;
using AirportWCL::pmkFromKey;

// apple80211_cipher_type: 6 PMK, 7 PMKSA, 9 MSK; 4 TKIP, 5 AES-CCMP, 8 AES-192 ...
static const uint32_t kPMK = 6, kPMKSA = 7, kMSK = 9, kTKIP = 4, kCCMP = 5;

int main() {
    // PMK and PMKSA: exactly 32 bytes.
    assert(validCipherKey(kPMK, 32, 4, 0, 0) && validCipherKey(kPMKSA, 32, 0, 0, 0));
    assert(!validCipherKey(kPMK, 31, 0, 0, 0) && !validCipherKey(kPMK, 33, 0, 0, 0));
    assert(!validCipherKey(kPMKSA, 64, 0, 0, 0));
    // MSK: 32..64. The 32-byte MSK is a 4-byte-KDE truncation; 64 is the full EAP output.
    assert(validCipherKey(kMSK, 32, 0, 0, 0) && validCipherKey(kMSK, 48, 0, 0, 0) &&
           validCipherKey(kMSK, 64, 0, 0, 0));
    assert(!validCipherKey(kMSK, 31, 0, 0, 0) && !validCipherKey(kMSK, 65, 0, 0, 0));
    // A receive-side replay counter never fits in 8 bytes is refused, whatever the cipher.
    assert(!validCipherKey(kMSK, 64, 0, 0, 9));
    // Legacy pairwise/group ciphers are not PMK material: the native WCL supplicant
    // derives PTK/GTK itself and never asks the driver to install them.
    assert(!validCipherKey(kTKIP, 32, 4, 0, 0) && !validCipherKey(kCCMP, 16, 4, 0, 0));
    assert(!validCipherKey(0, 32, 0, 0, 0));

    // The PMK out of the key: the first 32 bytes, of a PMK that is just those bytes.
    uint8_t msk[64];
    for (unsigned i = 0; i < 64; ++i) msk[i] = uint8_t(i + 1);
    uint8_t pmk[32];
    assert(pmkFromKey(kMSK, msk, 64, pmk));
    assert(memcmp(pmk, msk, 32) == 0);
    assert(pmkFromKey(kMSK, msk, 32, pmk) && memcmp(pmk, msk, 32) == 0);
    assert(pmkFromKey(kPMK, msk, 32, pmk) && memcmp(pmk, msk, 32) == 0);
    assert(!pmkFromKey(kMSK, msk, 65, pmk) && !pmkFromKey(kTKIP, msk, 32, pmk));
    assert(!pmkFromKey(kMSK, nullptr, 64, pmk) && !pmkFromKey(kMSK, msk, 64, nullptr));
    puts("wcl_enterprise_keys: PMK/PMKSA at 32, MSK at 32..64, PMK the first 32 bytes (host)");
}
