// Under which AKM a PMK is cached (include/EnterprisePMK.hpp, plan G3). net80211's
// ieee80211_pmksa_find compares pmk_akm against ni_rsnakms exactly, so caching under the
// wrong AKM is the bug that left the four-way handshake dead on SHA256-802.1X networks.
#include <EnterprisePMK.hpp>
#include <cassert>
#include <cstdio>
using ItlEnterprise::pmkAkms;
using ItlEnterprise::kEnterpriseAkms;

// ieee80211_akm bits, as found in net80211/ieee80211_crypto.h.
static const uint32_t k8021X = 0x1, kPSK = 0x2, kSHA256_8021X = 0x4, kSAE = 0x10;

int main() {
    // Once the association has negotiated an enterprise AKM, cache under exactly that one.
    assert(pmkAkms(k8021X) == k8021X);
    assert(pmkAkms(kSHA256_8021X) == kSHA256_8021X);
    // Before the association (a join hands over a cached PMK up front), cache under both, so
    // whichever AKM the network picks, find() matches.
    assert(pmkAkms(0) == kEnterpriseAkms);
    assert(kEnterpriseAkms == (k8021X | kSHA256_8021X));
    // A personal or SAE AKM carries no enterprise bits: fall back to both, the join is
    // refusing personal here so the caller never caches a personal PMK through this path.
    assert(pmkAkms(kPSK) == kEnterpriseAkms);
    assert(pmkAkms(kSAE) == kEnterpriseAkms);
    // Unknown bits are dropped, only enterprise AKMs survive.
    assert(pmkAkms(k8021X | kPSK) == k8021X);
    assert(pmkAkms(kSHA256_8021X | kSAE) == kSHA256_8021X);
    puts("enterprise_pmksa: cache under the negotiated AKM, both before it (host)");
}
