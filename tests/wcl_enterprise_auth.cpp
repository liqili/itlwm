// Which upper authentication types a WCL join may carry (WCL.hpp, plan G4): the enterprise bits
// classify as Enterprise and map to WPA2 + 802.1X AKMs, exactly as the V1 path's hack does.
#include <WCL.hpp>
#include <cassert>
#include <cstdio>
using AirportWCL::classifyLegacyAuth;
using AirportWCL::planWpaJoin;
using AirportWCL::LegacyAuth;
using AirportWCL::JoinRequest;
using AirportWCL::WpaJoinPlan;

// apple80211_authtype bits: 0 WPA, 1 WPA-PSK, 2 WPA2, 3 WPA2-PSK, 7 FT-802.1X,
// 10 SHA256-PSK, 11 SHA256-802.1X, 12 WPA3-SAE, 14 WPA3-Enterprise, 15 WPA3-FT-Enterprise.
static JoinRequest join(uint32_t upperAuth, uint32_t keyCipher = 0, uint32_t keyLength = 0) {
    JoinRequest j = {};
    j.lowerAuth = 1;   // APPLE80211_AUTHTYPE_OPENSYSTEM
    j.upperAuth = upperAuth;
    j.keyCipher = keyCipher;
    j.keyLength = keyLength;
    return j;
}

int main() {
    // Every enterprise bit classifies as Enterprise, no key or with a cached one.
    assert(classifyLegacyAuth(join(1u << 0)) == LegacyAuth::Enterprise);
    assert(classifyLegacyAuth(join(1u << 2)) == LegacyAuth::Enterprise);
    assert(classifyLegacyAuth(join(1u << 7)) == LegacyAuth::Enterprise);     // FT-802.1X
    assert(classifyLegacyAuth(join(1u << 11)) == LegacyAuth::Enterprise);     // SHA256-802.1X
    assert(classifyLegacyAuth(join(1u << 14)) == LegacyAuth::Enterprise);     // WPA3-Enterprise
    assert(classifyLegacyAuth(join(1u << 15)) == LegacyAuth::Enterprise);     // WPA3-FT-Enterprise
    assert(classifyLegacyAuth(join((1u << 14) | (1u << 2))) == LegacyAuth::Enterprise);
    assert(classifyLegacyAuth(join(1u << 2, 6, 32)) == LegacyAuth::Enterprise);  // cached PMK
    assert(classifyLegacyAuth(join(1u << 11, 7, 32)) == LegacyAuth::Enterprise); // PMKSA
    assert(classifyLegacyAuth(join(1u << 14, 9, 64)) == LegacyAuth::Enterprise); // full MSK
    assert(classifyLegacyAuth(join(1u << 2, 9, 31)) == LegacyAuth::Invalid);
    // Personal never classifies as enterprise, and a mixed personal+enterprise join is refused.
    assert(classifyLegacyAuth(join(1u << 3, 6, 32)) == LegacyAuth::Personal);
    assert(classifyLegacyAuth(join((1u << 3) | (1u << 2))) == LegacyAuth::Invalid);
    assert(classifyLegacyAuth(join((1u << 14) | (1u << 12))) == LegacyAuth::Invalid);
    // A bit nothing maps to is refused.
    assert(classifyLegacyAuth(join(1u << 5)) == LegacyAuth::Invalid);

    // The net80211 plan: every enterprise bit joins as WPA2, and every enterprise bit picks the
    // 802.1X AKM (SHA256-802.1X alongside plain 802.1X).
    assert(planWpaJoin(1u << 0, false).protos == 1);
    assert(planWpaJoin(1u << 0, false).akms == 1);
    WpaJoinPlan p = planWpaJoin(1u << 2, false);
    assert(p.protos == 2 && p.akms == 1);
    p = planWpaJoin(1u << 7, false);
    assert(p.protos == 2 && p.akms == 1);                                   // FT is plain WPA2 here
    p = planWpaJoin(1u << 11, false);
    assert(p.protos == 2 && p.akms == (4u | 1u));
    p = planWpaJoin(1u << 14, false);
    assert(p.protos == 2 && p.akms == (4u | 1u));                          // WPA3-Enterprise
    p = planWpaJoin((1u << 15) | (1u << 2), false);
    assert(p.protos == 2 && p.akms == (4u | 1u));
    // Personal bits stay personal; SAE keeps its own AKM.
    p = planWpaJoin(1u << 3, false);
    assert(p.protos == 2 && p.akms == 2);
    p = planWpaJoin(1u << 10, false);
    assert(p.protos == 2 && p.akms == (8u | 2u));
    p = planWpaJoin(1u << 12, true);
    assert(p.protos == 2 && p.akms == 16);
    puts("wcl_enterprise_auth: enterprise bits join as WPA2 + 802.1X, personal stays out (host)");
}
