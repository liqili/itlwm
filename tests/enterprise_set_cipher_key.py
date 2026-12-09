"""Installing the PMK the supplicant hands the driver (plan G1/G3).

Cuts the real WCL installWCLKey and the Sonoma setCIPHER_KEY PMK/PMKSA/MSK cases and runs
them against stubs, so the real guards run: the key must be a PMK/PMKSA/MSK of the right
length, the PMK is cached under the AKM the association negotiated, a key for another BSS is
refused, and nothing is installed before the link is up. On a personal (non-802.1X)
association the legacy path answers success like the old code — refusing a PMK there would
make the supplicant abort a personal join.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
wcl = (root / "AirportItlwm/WCL/WCL.cpp").read_text()
sonoma = (root / "AirportItlwm/AirportItlwmSkywalkInterface.cpp").read_text()
pmkh = (root / "include/EnterprisePMK.hpp").read_text()
diagh = (root / "include/EnterpriseDiag.hpp").read_text()


def block(sig):
    opening = wcl.index("{", wcl.index(sig))
    depth = 1
    end = opening + 1
    while depth:
        depth += (wcl[end] == "{") - (wcl[end] == "}")
        end += 1
    return wcl[opening:end]


install_body = block("installWCLKey(apple80211_key *key)").replace(
    '    static_assert(sizeof(apple80211_key) == 0x94, "WCL cipher key layout");\n', "")

# The Sonoma PMK/PMKSA/MSK case of setCIPHER_KEY: from the case label to its closing brace.
start = sonoma.index("case APPLE80211_CIPHER_PMK:")
opening = sonoma.index("{", sonoma.index("case APPLE80211_CIPHER_MSK:"))
depth = 1
end = opening + 1
while depth:
    depth += (sonoma[end] == "{") - (sonoma[end] == "}")
    end += 1
case_body = sonoma[start:end]

program = r'''
#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <WCL.hpp>
''' + pmkh + diagh + r'''
// ---- apple80211 and net80211 stubs: the fields both bodies touch ----
typedef int IOReturn;
constexpr int kIOReturnSuccess = 0, kIOReturnBadArgument = 0xe00002c2,
    kIOReturnNotReady = 0xe0000207, kIOReturnNoMemory = 0xe0000204,
    kIOReturnUnsupported = 0xe00002c3;
constexpr uint32_t APPLE80211_CIPHER_PMK = 6, APPLE80211_CIPHER_PMKSA = 7, APPLE80211_CIPHER_MSK = 9;
constexpr unsigned APPLE80211_KEY_BUFF_LEN = 64, IEEE80211_ADDR_LEN = 6;
constexpr int IEEE80211_S_RUN = 4;
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
enum ieee80211_akm { IEEE80211_AKM_8021X = 1, IEEE80211_AKM_SHA256_8021X = 4 };
struct apple80211_key { uint32_t key_cipher_type, key_len, key_flags, key_index, key_rsc_len;
    struct { uint8_t octet[6]; } key_ea; uint8_t key[APPLE80211_KEY_BUFF_LEN]; };
struct ieee80211com;
struct ieee80211_node { uint8_t ni_bssid[6], ni_macaddr[6]; uint32_t ni_rsnakms = 1; };
struct ieee80211_pmk { uint32_t pmk_akms_added; };
// The cache the real net80211 holds: record every akm an add ran under, refuse none.
static uint32_t cachedAkms = 0;
static struct ieee80211_pmk added;
// The bodies' calls are retargeted below to record the AKM bit; here it just accepts.
static ieee80211_pmk *ieee80211_pmksa_add(ieee80211com *, ieee80211_akm, const uint8_t *,
                                            const uint8_t *, int) {
    return &added;
}
static bool answeredStashed = false;
static void ieee80211_answer_stashed_msg1(ieee80211com *, ieee80211_node *) { answeredStashed = true; }
static bool ieee80211_is_8021x_akm(ieee80211_akm akm) {
    return (uint32_t)akm == 1u || (uint32_t)akm == 4u;
}
static char published[256];
struct ieee80211com {
    ieee80211_node *ic_bss = nullptr;
    int ic_state = IEEE80211_S_RUN;
    bool ic_wcl_enterprise = true;
    ItlEnterprise::Diag ic_enterprise;
};
struct HalStub { ieee80211com ic; ieee80211com *get80211Controller() { return &ic; } } hal;
static void itlWCLTrace(char, uint32_t, uint32_t, uint32_t) {}
static void XYLog(const char *, ...) {}
struct Interface {
    HalStub *fHalService = &hal;
    void enterprisePublish(const ieee80211com *ic) { published[0] = 'p'; }
''' + r'''
    IOReturn installWCLKey(apple80211_key *key)
''' + install_body + r'''
    IOReturn setCipherKeySonoma(apple80211_key *key)
    {
        switch (key->key_cipher_type) {
''' + case_body + r'''
        }
        return kIOReturnSuccess;
    }
};
'''

# Both bodies call ieee80211_pmksa_add directly. The two enterprise adds wrap their AKM into a
# comma expression; the personal add to plain 802.1X opens a paren the closing replace shuts.
program = program.replace("auto pmk = ieee80211_pmksa_add(ic, (enum ieee80211_akm)akms,",
                         "auto pmk = (cachedAkms |= akms, ieee80211_pmksa_add(ic, (enum ieee80211_akm)akms,")
program = program.replace("pmk = ieee80211_pmksa_add(ic, (enum ieee80211_akm)(1u << bit),",
                         "pmk = (cachedAkms |= (1u << bit), ieee80211_pmksa_add(ic, (enum ieee80211_akm)(1u << bit),")
# Open the paren here; the closing replace below matches every add's tail, this one included.
program = program.replace("ieee80211_pmksa_add(ic, IEEE80211_AKM_8021X, ni->ni_macaddr, key->key, 0);",
                         "(cachedAkms |= IEEE80211_AKM_8021X, ieee80211_pmksa_add(ic, IEEE80211_AKM_8021X,"
                         " ni->ni_macaddr, key->key, 0);")
program = program.replace("ni->ni_macaddr, key->key, 0);", "ni->ni_macaddr, key->key, 0));")

main = r'''
static apple80211_key keyPool;
static apple80211_key *makeKey(uint32_t cipher, uint32_t length, const uint8_t *bssid) {
    apple80211_key &key = keyPool;
    memset(&key, 0, sizeof(key));
    key.key_cipher_type = cipher; key.key_len = length;
    if (bssid) memcpy(key.key_ea.octet, bssid, 6);
    return &key;
}
static void reset() {
    cachedAkms = 0; answeredStashed = false; published[0] = 0;
    hal.ic.ic_state = IEEE80211_S_RUN; hal.ic.ic_enterprise = ItlEnterprise::Diag();
}
int main() {
    Interface self;
    ieee80211_node ni;
    memcpy(ni.ni_bssid, "\x01\x02\x03\x04\x05\x06", 6);
    memcpy(ni.ni_macaddr, "\x01\x02\x03\x04\x05\x06", 6);
    hal.ic.ic_bss = &ni;

    // A SHA256-802.1X association: the PMK is cached under exactly that AKM (G3), on both paths.
    ni.ni_rsnakms = 4;
    reset();
    assert(self.installWCLKey(makeKey(APPLE80211_CIPHER_MSK, 64, ni.ni_bssid)) == kIOReturnSuccess);
    assert(cachedAkms == 4 && answeredStashed && published[0] == 'p');
    reset();
    assert(self.setCipherKeySonoma(makeKey(APPLE80211_CIPHER_MSK, 64, ni.ni_bssid)) == kIOReturnSuccess);
    assert(cachedAkms == 4 && answeredStashed);
    // A personal network's supplicant hands its PMK here too; the legacy path only logs.
    reset();
    assert(self.setCipherKeySonoma(makeKey(APPLE80211_CIPHER_PMK, 32, ni.ni_bssid)) == kIOReturnSuccess);
    assert(cachedAkms == 0 && !answeredStashed);
    // Plain 802.1X: cached under 802.1X.
    ni.ni_rsnakms = 1;
    reset();
    assert(self.installWCLKey(makeKey(APPLE80211_CIPHER_PMKSA, 32, nullptr)) == kIOReturnSuccess);
    assert(cachedAkms == 1);
    // A key named for another BSS is refused, and nothing is cached.
    reset();
    uint8_t other[6] = {7, 8, 9, 10, 11, 12};
    assert(self.installWCLKey(makeKey(APPLE80211_CIPHER_PMK, 32, other)) == kIOReturnBadArgument);
    assert(cachedAkms == 0 && !answeredStashed);
    reset();
    assert(self.setCipherKeySonoma(makeKey(APPLE80211_CIPHER_MSK, 48, other)) == kIOReturnBadArgument);
    assert(cachedAkms == 0);
    // Before the association is up there is nothing to install into — except the legacy PMK,
    // which is accepted with just a log even pre-RUN, exactly as HEAD did.
    reset(); hal.ic.ic_state = 0;
    assert(self.installWCLKey(makeKey(APPLE80211_CIPHER_PMK, 32, nullptr)) == kIOReturnNotReady);
    reset(); hal.ic.ic_state = 0;
    assert(self.setCipherKeySonoma(makeKey(APPLE80211_CIPHER_PMK, 32, nullptr)) == kIOReturnSuccess);
    hal.ic.ic_state = IEEE80211_S_RUN;
    // A personal association is not a place for an enterprise PMK.
    ni.ni_rsnakms = 2;
    reset();
    assert(self.installWCLKey(makeKey(APPLE80211_CIPHER_PMK, 32, nullptr)) == kIOReturnBadArgument);
    // A personal supplicant's PMKSA on the legacy path: cached under plain 802.1X, accepted.
    reset();
    assert(self.setCipherKeySonoma(makeKey(APPLE80211_CIPHER_PMKSA, 32, nullptr)) == kIOReturnSuccess);
    assert(cachedAkms == 1);
    ni.ni_rsnakms = 1;
    // Legacy PTK/GTK is not PMK material: validCipherKey refuses it up front.
    reset();
    assert(self.installWCLKey(makeKey(4, 32, nullptr)) == kIOReturnBadArgument);
    // A short MSK is refused before anything else is consulted.
    reset();
    assert(self.installWCLKey(makeKey(APPLE80211_CIPHER_MSK, 31, nullptr)) == kIOReturnBadArgument);
    reset();
    assert(self.setCipherKeySonoma(makeKey(APPLE80211_CIPHER_MSK, 65, nullptr)) == kIOReturnBadArgument);
    puts("enterprise_set_cipher_key: PMK cached under the negotiated AKM, other BSS and states refused (host)");
}
'''
program += main
with tempfile.TemporaryDirectory(prefix="enterprise-set-cipher-key-") as directory:
    cpp = Path(directory) / "test.cpp"
    exe = Path(directory) / "test"
    cpp.write_text(program)
    subprocess.run(["clang++", "-std=c++14", "-I", str(root / "include"), "-I", str(root / "AirportItlwm" / "WCL"), "-Wall", "-Wextra", "-fsanitize=address,undefined",
                    str(cpp), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
