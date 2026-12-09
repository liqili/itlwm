// Where an enterprise PMK goes into net80211's PMKSA cache (WPA2-Enterprise plan G3), kept apart
// so the host tests run the same code.
#ifndef ENTERPRISE_PMK_HPP
#define ENTERPRISE_PMK_HPP

#include <stdint.h>

namespace ItlEnterprise {

// AKM bits from ieee80211_crypto.h's enum ieee80211_akm.
constexpr uint32_t kAkm8021X = 0x1;
constexpr uint32_t kAkmSHA2568021X = 0x4;
constexpr uint32_t kEnterpriseAkms = kAkm8021X | kAkmSHA2568021X;

// net80211's cache lookup matches the AKM exactly (ieee80211_pmksa_find compares pmk_akm against
// ni->ni_rsnakms), so a PMK cached under another AKM than the one the association negotiated is
// never found. Cache under the negotiated enterprise AKM; when the association hasn't negotiated one
// yet (a join hands over a cached PMK up front), cache under both.
inline uint32_t pmkAkms(uint32_t negotiated)
{
    const uint32_t akms = negotiated & kEnterpriseAkms;
    return akms ? akms : kEnterpriseAkms;
}

}

#endif
