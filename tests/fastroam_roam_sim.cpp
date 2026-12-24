// An FT (802.11r) roam end to end on the host: the real itl80211/.../ieee80211_fastroam.c, compiled
// against a small kernel shim, driven the way net80211 and the iwx state task drive it, between two
// simulated FT-PSK access points of one mobility domain.
//
// The station side runs the driver's code: AKM choice, initial mobility domain association, the 4-way
// handshake's FT PTK, the roam started at the end of a background scan (802.11v request or RSSI), the
// FT authentication and reassociation frames, the keys installed at RUN, and the ItlwmFastRoam string.
// The model around it (end_scan, switch_bss, join_bss, ieee80211_newstate, a deferred card task) follows
// ieee80211_node.c, ieee80211_proto.c and ItlIwx.cpp's iwx_newstate/iwx_newstate_task step by step; it
// is a model, not those files. The access points derive their keys on their own (FastRoam.hpp's
// derivations on CommonCrypto) and check every MIC and name the station sends.
//
// Scenarios: a clean roam (RSSI and 802.11v), a roam started by weak signal on a join that named its
// BSSID (as every macOS join does) and staying put when nothing is better, the card failing the
// RUN -> AUTH change (the firmware restart path), a SCAN request overtaking the pending AUTH change, an
// AP that never answers the FT authentication, a refused reassociation, and 802.11v requests the station
// can't follow (no 802.11r, an AP it can't join by FT, a much weaker one). Each checks the counters and the state trail that the
// hardware build publishes, so a trail read from the X1C8 can be matched against them.
//
// Built by tests/fastroam_roam_sim.py (stub kernel headers, ASan/UBSan).
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonSymmetricKeywrap.h>
#include "../AirportItlwm/WCL/WCL.hpp"
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/types.h>
#include <vector>

// ---------------------------------------------------------------- kernel shim

static bool gVerbose = false;
static std::vector<std::string> gLog;
static void simLog(const char *format, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, format);
    vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    gLog.push_back(line);
    if (gVerbose) fputs(line, stdout);
}
#define XYLog(...) simLog(__VA_ARGS__)
static void simBzero(void *p, size_t n) { volatile uint8_t *q = (volatile uint8_t *)p; while (n--) *q++ = 0; }
#define explicit_bzero(p, n) simBzero(p, n)

struct sim_mbuf { uint8_t buf[2304]; size_t len; };
typedef sim_mbuf *mbuf_t;
#define MBUF_DONTWAIT 0
#define MT_DATA 1
#define mtod(m, t) ((t)((m)->buf))
static inline void mbuf_pkthdr_setlen(mbuf_t m, size_t l) { m->len = l; }
static inline void mbuf_setlen(mbuf_t m, size_t l) { m->len = l; }
static inline size_t mbuf_len(mbuf_t m) { return m->len; }

#define IEEE80211_ADDR_LEN 6
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, 6)
#define IEEE80211_NUM_TID 16
#define LE_READ_6(p) ((uint64_t)(p)[0] | (uint64_t)(p)[1] << 8 | (uint64_t)(p)[2] << 16 | \
    (uint64_t)(p)[3] << 24 | (uint64_t)(p)[4] << 32 | (uint64_t)(p)[5] << 40)
#define LE_WRITE_2(p, v) do { (p)[0] = (uint8_t)(v); (p)[1] = (uint8_t)((v) >> 8); } while (0)

enum ieee80211_state { IEEE80211_S_INIT, IEEE80211_S_SCAN, IEEE80211_S_AUTH, IEEE80211_S_ASSOC, IEEE80211_S_RUN };
enum { IEEE80211_M_STA = 1 };
enum ieee80211_akm {
    IEEE80211_AKM_NONE = 0, IEEE80211_AKM_8021X = 1 << 0, IEEE80211_AKM_PSK = 1 << 1,
    IEEE80211_AKM_SHA256_8021X = 1 << 2, IEEE80211_AKM_SHA256_PSK = 1 << 3, IEEE80211_AKM_SAE = 1 << 4,
    IEEE80211_AKM_FT_8021X = 1 << 6, IEEE80211_AKM_FT_PSK = 1 << 7,
};
enum ieee80211_cipher { IEEE80211_CIPHER_NONE = 0, IEEE80211_CIPHER_TKIP = 1 << 2, IEEE80211_CIPHER_CCMP = 1 << 3,
    IEEE80211_CIPHER_BIP = 1 << 5 };
enum { IEEE80211_PROTO_RSN = 1 << 0, IEEE80211_PROTO_WPA = 1 << 1 };
enum { RSNA_SUPP_INITIALIZE, RSNA_SUPP_PTKSTART, RSNA_SUPP_PTKNEGOTIATING, RNSA_SUPP_PTKDONE };
enum : unsigned {
    IEEE80211_F_RSNON = 1 << 0, IEEE80211_F_PSK = 1 << 1, IEEE80211_F_BGSCAN = 1 << 2,
    IEEE80211_F_DISABLE_BG_AUTO_CONNECT = 1 << 3, IEEE80211_F_MFPR = 1 << 4, IEEE80211_F_PBAR = 1 << 5,
    IEEE80211_F_DESBSSID = 1 << 6,
};
enum { IEEE80211_BGSCAN_FAIL_MAX = 360 };
enum : unsigned { IEEE80211_F_TX_MGMT_ONLY = 1 << 0 };
enum : unsigned { IEEE80211_C_MFP = 1 << 0 };
enum : unsigned {
    IEEE80211_NODE_HT = 1 << 0, IEEE80211_NODE_VHT = 1 << 1, IEEE80211_NODE_HE = 1 << 2,
    IEEE80211_NODE_MFP = 1 << 3, IEEE80211_NODE_PMKID = 1 << 4, IEEE80211_NODE_RXPROT = 1 << 5,
    IEEE80211_NODE_TXPROT = 1 << 6, IEEE80211_NODE_TXRXPROT = (1 << 5) | (1 << 6),
    IEEE80211_NODE_RXMGMTPROT = 1 << 7, IEEE80211_NODE_TXMGMTPROT = 1 << 8, IEEE80211_NODE_RSN_NEW_PTK = 1 << 9,
};
enum : uint16_t {
    IEEE80211_RSNCAP_PTKSA_RCNT_MASK = 0x000c, IEEE80211_RSNCAP_GTKSA_RCNT_MASK = 0x0030,
    IEEE80211_RSNCAP_MFPR = 0x0040, IEEE80211_RSNCAP_MFPC = 0x0080, IEEE80211_RSNCAP_PBAC = 0x1000,
};
enum : uint16_t { IEEE80211_CAPINFO_RADIO_MEASUREMENT = 0x1000 };
enum {
    IEEE80211_FC0_SUBTYPE_ASSOC_REQ = 0x00, IEEE80211_FC0_SUBTYPE_REASSOC_REQ = 0x20,
    IEEE80211_FC0_SUBTYPE_AUTH = 0xb0, IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0, IEEE80211_FC0_SUBTYPE_ACTION = 0xd0,
};
enum { IEEE80211_AUTH_OPEN_REQUEST = 1, IEEE80211_AUTH_OPEN_RESPONSE = 2 };
enum { IEEE80211_STATUS_SUCCESS = 0 };
enum { IEEE80211_REASON_UNSPECIFIED = 1, IEEE80211_REASON_AUTH_LEAVE = 3 };
enum { IEEE80211_KEY_GROUP = 1, IEEE80211_KEY_IGTK = 4 };

enum { LINK_STATE_DOWN = 2, LINK_STATE_UP = 4 };
struct _ifnet { int if_flags; int if_link_state; };
struct ieee80211_channel { int num; };
struct ieee80211_frame { uint8_t i_fc[2], i_dur[2], i_addr1[6], i_addr2[6], i_addr3[6], i_seq[2]; };
struct ieee80211_key {
    uint8_t k_id; ieee80211_cipher k_cipher; u_int k_flags, k_len;
    uint64_t k_rsc[IEEE80211_NUM_TID], k_mgmt_rsc, k_tsc; uint8_t k_key[32]; void *k_priv;
};
struct ieee80211_ptk { uint8_t kck[16], kek[16], tk[32]; };
struct ieee80211_pmk { ieee80211_akm pmk_akm; uint32_t pmk_lifetime; uint8_t pmk_pmkid[16], pmk_macaddr[6], pmk_key[32]; };
struct ieee80211_node {
    uint8_t ni_macaddr[6], ni_bssid[6], ni_essid[32], ni_esslen, ni_rssi, ni_tstamp[8];
    u_int ni_flags, ni_rsnakms, ni_rsnprotos, ni_rsnciphers;
    ieee80211_cipher ni_rsncipher, ni_rsngroupcipher, ni_rsngroupmgmtcipher;
    uint16_t ni_rsncaps, ni_intval, ni_capinfo;
    uint8_t *ni_rsnie, *ni_rsnie_tlv; uint32_t ni_rsnie_tlv_len;
    ieee80211_ptk ni_ptk; ieee80211_key ni_pairwise_key;
    int ni_port_valid, ni_rsn_supp_state, ni_replaycnt_ok; uint8_t ni_assoc_fail;
    ieee80211_channel *ni_chan;
    u_int ni_refcnt;
    void (*ni_unref_cb)(struct ieee80211com *, struct ieee80211_node *);
    void *ni_unref_arg; u_int ni_unref_arg_size;
};
struct ieee80211com {
    _ifnet ic_if;   // first, as net80211 casts the ifnet to the com
    ieee80211_node *ic_bss;
    unsigned ic_flags, ic_xflags, ic_caps;
    int ic_opmode, ic_wpa3;
    ieee80211_state ic_state;
    std::vector<ieee80211_node *> *ic_tree;
    u_int ic_rsnakms, ic_rsnprotos;
    ieee80211_cipher ic_rsngroupcipher;
    uint8_t ic_myaddr[6];
    int ic_igtk_kid, ic_deauth_reason, ic_assoc_status, ic_mgt_timer, ic_des_esslen;
    uint32_t ic_roam_starts;
    ieee80211_key ic_nw_keys[6];
    int (*ic_set_key)(ieee80211com *, ieee80211_node *, ieee80211_key *);
    void (*ic_delete_key)(ieee80211com *, ieee80211_node *, ieee80211_key *);
    int (*ic_newstate)(ieee80211com *, ieee80211_state, int);
    uint8_t ic_des_bssid[6];
    int ic_bgscan_fail;
    int (*ic_node_checkrssi)(ieee80211com *, const ieee80211_node *);
    int (*ic_bgscan_start)(ieee80211com *);
    struct CTimeout *ic_bgscan_timeout;
};
#define RB_FOREACH(x, name, head) \
    for (size_t rb_i = 0; rb_i < (*(head))->size() && (((x) = (**(head))[rb_i]), true); ++rb_i)

static const char *ether_sprintf(const uint8_t *a)
{
    static char b[4][18];
    static int i;
    i = (i + 1) & 3;
    snprintf(b[i], sizeof(b[i]), "%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5]);
    return b[i];
}
static int ieee80211_chan2ieee(ieee80211com *, const ieee80211_channel *c) { return c ? c->num : 0; }
// boot-args: none, so the roams run on the defaults. bootArgs() below checks each flag's rule.
static const char *const *gBootArgs;
static bool PE_parse_boot_argn(const char *name, void *, int)
{
    for (const char *const *a = gBootArgs; a && *a; ++a)
        if (!strcmp(*a, name))
            return true;
    return false;
}

// crypto/sha2.h, crypto/cmac.h, crypto/key_wrap.h on CommonCrypto
typedef CC_SHA256_CTX SHA2_CTX;
static void SHA256Init(SHA2_CTX *c) { CC_SHA256_Init(c); }
static void SHA256Update(SHA2_CTX *c, const uint8_t *p, size_t n) { CC_SHA256_Update(c, p, (CC_LONG)n); }
static void SHA256Final(uint8_t *out, SHA2_CTX *c) { CC_SHA256_Final(out, c); }
static void aesBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    size_t moved = 0;
    assert(CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 16, nullptr, in, 16, out, 16, &moved) == 0);
}
static void aesCmac(const uint8_t key[16], const uint8_t *data, size_t length, uint8_t out[16])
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
    const bool complete = length && length % 16 == 0;
    uint8_t x[16] = {}, y[16], last[16] = {};
    for (size_t b = 0; b + 1 < blocks; ++b) {
        for (int i = 0; i < 16; ++i) y[i] = uint8_t(x[i] ^ data[b * 16 + i]);
        aesBlock(key, y, x);
    }
    const size_t rest = length - (blocks - 1) * 16;
    memcpy(last, data + (blocks - 1) * 16, rest);
    if (!complete) last[rest] = 0x80;
    for (int i = 0; i < 16; ++i) last[i] ^= complete ? k1[i] : k2[i];
    for (int i = 0; i < 16; ++i) y[i] = uint8_t(x[i] ^ last[i]);
    aesBlock(key, y, out);
}
struct AES_CMAC_CTX { uint8_t key[16]; uint8_t data[2048]; size_t len; };
static void AES_CMAC_Init(AES_CMAC_CTX *c) { c->len = 0; }
static void AES_CMAC_SetKey(AES_CMAC_CTX *c, const uint8_t key[16]) { memcpy(c->key, key, 16); }
static void AES_CMAC_Update(AES_CMAC_CTX *c, const uint8_t *p, u_int n)
{
    assert(c->len + n <= sizeof(c->data));
    memcpy(c->data + c->len, p, n);
    c->len += n;
}
static void AES_CMAC_Final(uint8_t out[16], AES_CMAC_CTX *c) { aesCmac(c->key, c->data, c->len, out); }
struct aes_key_wrap_ctx { uint8_t kek[16]; };
static void aes_key_wrap_set_key(aes_key_wrap_ctx *c, const uint8_t *k, size_t) { memcpy(c->kek, k, 16); }
static int aes_key_unwrap(aes_key_wrap_ctx *c, const uint8_t *in, uint8_t *out, size_t n)
{
    size_t outLength = n * 8;
    return CCSymmetricKeyUnwrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, c->kek, 16, in, (n + 1) * 8, out,
                                &outLength) == 0 ? 0 : -1;
}
static void ieee80211_kdf(const uint8_t *key, size_t keyLen, const uint8_t *label, size_t labelLen,
                          const uint8_t *context, size_t contextLen, uint8_t *out, size_t outLen)
{
    const uint16_t bits = uint16_t(outLen * 8);
    for (uint16_t i = 1; outLen; ++i) {
        CCHmacContext h;
        CCHmacInit(&h, kCCHmacAlgSHA256, key, keyLen);
        const uint8_t counter[2] = {uint8_t(i), uint8_t(i >> 8)}, length[2] = {uint8_t(bits), uint8_t(bits >> 8)};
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

// net80211 functions the file calls; the model below implements them.
static int gPlainPtkDerivations;
static void ieee80211_derive_ptk(ieee80211_akm, const uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *,
                                 const uint8_t *, ieee80211_ptk *ptk)
{
    ++gPlainPtkDerivations;
    memset(ptk, 0, sizeof(*ptk));
}
static uint8_t *ieee80211_add_rsn(uint8_t *frm, ieee80211com *, ieee80211_node *)
{
    static const uint8_t plain[] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0};
    memcpy(frm, plain, sizeof(plain));
    return frm + sizeof(plain);
}
static ieee80211_pmk *ieee80211_pmksa_find(ieee80211com *, ieee80211_node *, const uint8_t *) { return nullptr; }
static mbuf_t ieee80211_getmgmt(int, int, u_int length)
{
    assert(length <= sizeof(sim_mbuf::buf));
    mbuf_t m = new sim_mbuf();
    m->len = 0;
    return m;
}
static int ieee80211_mgmt_output(_ifnet *, ieee80211_node *, mbuf_t, int);
static void ieee80211_begin_bgscan(_ifnet *);
static int simSendMgmt(ieee80211com *, ieee80211_node *, int, int);
#define IEEE80211_SEND_MGMT(ic, ni, type, arg) simSendMgmt(ic, ni, type, arg)
static void ieee80211_new_state(ieee80211com *ic, ieee80211_state nstate, int mgt) { (*ic->ic_newstate)(ic, nstate, mgt); }

// sys/timeout.h: a timeout only records that it is pending; fireTimeout() runs it.
struct CTimeout { void (*fn)(void *); void *arg; bool pending; int msec; };
static int timeout_pending(CTimeout **t) { return *t && (*t)->pending; }
static void timeout_set(CTimeout **t, void (*fn)(void *), void *arg) { if (!*t) *t = new CTimeout(); **t = {fn, arg, false, 0}; }
static int timeout_add_msec(CTimeout **t, int msec) { (*t)->pending = true; (*t)->msec = msec; return 1; }
static int splnet() { return 0; }
static void splx(int) {}
static void fireTimeout(CTimeout *t) { if (t && t->pending) { t->pending = false; t->fn(t->arg); } }
// node.c's switch: the model's switchBss() below.
void ieee80211_node_switch_bss(ieee80211com *, ieee80211_node *);

#include "ieee80211_fastroam.h"
#include "ieee80211_fastroam.c"

// ---------------------------------------------------------------- the network

static const uint8_t kSta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t kSsid[] = "sim-ft";
static const size_t kSsidLength = 6;
static const uint8_t kMdid[2] = {0xf4, 0x3a};
static const uint8_t kR0kh[] = "ap-a.r0kh";
static uint8_t kPsk[32];

struct SimAp {
    const char *name;
    uint8_t bssid[6];
    ieee80211_channel chan;
    std::vector<uint8_t> ies;     // beacon IEs: RSNE (PSK + FT-PSK), MDE, RM caps, extended caps
    ieee80211_node *node;         // its entry in the scan table
    R0 r0;
    uint8_t pmkR1[32], pmkR1Name[16], ptk[48], anonce[32], snonce[32], gtk[16];
    bool ftAuthed = false, associated = false;
    // behaviour
    bool answersFtAuth = true, refusesReassoc = false;
    // what it saw
    int openAuths = 0, ftAuths = 0, assocs = 0, reassocs = 0, reassocMicOk = 0, deauths = 0, actions = 0;
    std::vector<uint8_t> lastAction;
};

static const Crypto &apCrypto() { return fr_crypto; }   // the APs derive with the same primitives
static RsnParams apRsn() { RsnParams p; p.akm = kAkmFtPsk; return p; }
static Mde apMde() { Mde m; memcpy(m.mdid, kMdid, 2); m.capability = 0; return m; }

static std::vector<uint8_t> wrapKey(const uint8_t kek[16], const uint8_t *plain, size_t length)
{
    std::vector<uint8_t> out(length + 8);
    size_t outLength = out.size();
    assert(CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, kek, 16, plain, length, out.data(),
                              &outLength) == 0);
    return out;
}

// ---------------------------------------------------------------- the world: net80211 + card model

struct World {
    ieee80211com ic{};
    ieee80211_node bss{};         // ic_bss is its own node, filled by node_copy as in net80211
    std::vector<ieee80211_node *> tree;
    SimAp ap[2];
    // iwx: newstate requests run later from a task (iwx_newstate -> iwx_newstate_task)
    bool taskPending = false;
    ieee80211_state nsNstate = IEEE80211_S_INIT;
    int nsArg = 0;
    int failTransition = -1;      // (ostate << 4 | nstate) the card fails, as iwx_auth/iwx_deauth erroring
    int fwRestarts = 0;
    // end_scan's switch callback, armed until the old BSS's last reference goes
    bool switchArmed = false;
    u_int bssRefs = 1;
    uint8_t selMac[6], curMac[6];
    bool linkUp = false;
    int linkUps = 0, linkDowns = 0, scansStarted = 0;
    std::vector<std::string> sent;   // management frames the station sent, in order
    // WCL and macOS: the BSSID macOS joined (joinBSSID), whether it is still on the network, roams adopted.
    // macOS gets link quality only while ic_bss is joinBSSID (updateWCLLinkQuality); after about a minute
    // without it, it leaves (X1C8 2026-12-15 08:02 and 08:23).
    uint8_t joinBssid[6] = {};
    bool macJoined = false;
    int adopts = 0;
    bool rejoinRequested = false;    // recv_deauth's own new_state(AUTH)
};
static World *W;
static void setLink(bool up);

static SimAp *apFor(const uint8_t *bssid)
{
    for (SimAp &a : W->ap) if (IEEE80211_ADDR_EQ(a.bssid, bssid)) return &a;
    return nullptr;
}
static ieee80211_node *findNode(const uint8_t *mac)
{
    for (ieee80211_node *n : W->tree) if (IEEE80211_ADDR_EQ(n->ni_macaddr, mac)) return n;
    return nullptr;
}
static int setKey(ieee80211com *, ieee80211_node *, ieee80211_key *) { return 0; }
// ieee80211_node_checkrssi on iwx (ic_max_rssi 67, 5 GHz ratio 40%): at least -73 dBm is strong enough.
static int checkRssi(ieee80211com *, const ieee80211_node *ni) { return ni->ni_rssi * 100 / 67 >= 40; }
static int bgscanStart(ieee80211com *) { return 0; }
static void bgscanTimeout(void *arg) { ieee80211_begin_bgscan(&((ieee80211com *)arg)->ic_if); }
static void deleteKey(ieee80211com *, ieee80211_node *, ieee80211_key *k) { memset(k, 0, sizeof(*k)); }

static void stationRxAuth(SimAp &ap, uint16_t alg, uint16_t seq, uint16_t status, const uint8_t *ies, size_t n);
static void stationRxAssocResp(SimAp &ap, uint16_t status, const std::vector<uint8_t> &ies);
static void protoNewstate(ieee80211com *ic, ieee80211_state nstate, int mgt);

// ieee80211_mgmt_output: action frames (11k/11v answers) go to the AP.
static int ieee80211_mgmt_output(_ifnet *, ieee80211_node *ni, mbuf_t m, int)
{
    SimAp *ap = apFor(ni->ni_bssid);
    if (ap) { ap->actions++; ap->lastAction.assign(m->buf, m->buf + m->len); }
    W->sent.push_back("action");
    delete m;
    return 0;
}
// ieee80211_begin_bgscan as ieee80211.c: RUN, port valid, no scan yet.
static void ieee80211_begin_bgscan(_ifnet *ifp)
{
    ieee80211com *ic = (ieee80211com *)ifp;
    if (ic->ic_state != IEEE80211_S_RUN || ic->ic_mgt_timer != 0) return;
    if ((ic->ic_flags & IEEE80211_F_RSNON) && !ic->ic_bss->ni_port_valid) return;
    if (ic->ic_flags & IEEE80211_F_BGSCAN) { ic->ic_flags &= ~IEEE80211_F_DISABLE_BG_AUTO_CONNECT; return; }
    ic->ic_flags |= IEEE80211_F_BGSCAN;
    ic->ic_flags &= ~IEEE80211_F_DISABLE_BG_AUTO_CONNECT;
    W->scansStarted++;
}

// The access point's side of a management frame from the station.
static void apRxAuth(SimAp &ap, const uint8_t *body, size_t length)
{
    const uint16_t alg = uint16_t(body[0] | body[1] << 8), seq = uint16_t(body[2] | body[3] << 8);
    assert(seq == 1);
    if (alg == 0) {
        ap.openAuths++;
        stationRxAuth(ap, 0, 2, 0, nullptr, 0);
        return;
    }
    assert(alg == kAuthAlgFt);
    ap.ftAuths++;
    const uint8_t *ies = body + 6;
    const size_t n = length - 6;
    const uint8_t *r0name = nullptr;
    assert(rsneFtAkms(findElement(ies, n, kElemRsn), &r0name) && r0name);
    Fte f;
    assert(parseFte(findElement(ies, n, kElemFte), f) && f.r0khLength == sizeof(kR0kh) - 1);
    assert(deriveR0(apCrypto(), kPsk, kSsid, kSsidLength, kMdid, kR0kh, sizeof(kR0kh) - 1, kSta, ap.r0));
    assert(!memcmp(r0name, ap.r0.pmkR0Name, 16));      // the AP finds PMK-R0 by its name
    if (!ap.answersFtAuth) return;
    memcpy(ap.snonce, f.snonce, 32);
    deriveR1(apCrypto(), ap.r0, ap.bssid, kSta, ap.pmkR1, ap.pmkR1Name);
    for (int i = 0; i < 32; ++i) ap.anonce[i] = uint8_t(0x5a ^ i ^ ap.bssid[5]);
    derivePtk(apCrypto(), ap.pmkR1, ap.snonce, ap.anonce, ap.bssid, kSta, ap.ptk);
    uint8_t out[600];
    size_t m = writeRsne(out, apRsn(), ap.r0.pmkR0Name);
    m += writeMde(out + m, apMde());
    static const uint8_t control[2] = {0, 0};
    m += writeFte(out + m, control, nullptr, ap.anonce, ap.snonce, ap.bssid, kR0kh, sizeof(kR0kh) - 1);
    ap.ftAuthed = true;
    stationRxAuth(ap, kAuthAlgFt, 2, 0, out, m);
}

static std::vector<uint8_t> apReassocResponse(SimAp &ap)
{
    std::vector<uint8_t> out(800);
    uint8_t *p = out.data();
    size_t n = writeRsne(p, apRsn(), ap.pmkR1Name);
    const size_t mdeAt = n;
    n += writeMde(p + n, apMde());
    const size_t fteAt = n;
    const uint8_t control[2] = {0, 3};
    n += writeFte(p + n, control, nullptr, ap.anonce, ap.snonce, ap.bssid, kR0kh, sizeof(kR0kh) - 1);
    std::vector<uint8_t> wrapped = wrapKey(ap.ptk + 16, ap.gtk, 16);
    std::vector<uint8_t> sub = {2, uint8_t(11 + wrapped.size()), 0x01, 0x00, 16, 7, 0, 0, 0, 0, 0, 0, 0};
    sub.insert(sub.end(), wrapped.begin(), wrapped.end());
    memcpy(p + n, sub.data(), sub.size());
    p[fteAt + 1] = uint8_t(p[fteAt + 1] + sub.size());
    n += sub.size();
    std::vector<uint8_t> all(kSta, kSta + 6);
    all.insert(all.end(), ap.bssid, ap.bssid + 6);
    all.push_back(6);
    all.insert(all.end(), p, p + mdeAt);
    all.insert(all.end(), p + mdeAt, p + fteAt);
    std::vector<uint8_t> zeroed(p + fteAt, p + n);
    memset(zeroed.data() + 4, 0, 16);
    all.insert(all.end(), zeroed.begin(), zeroed.end());
    uint8_t mic[16];
    aesCmac(ap.ptk, all.data(), all.size(), mic);
    memcpy(p + fteAt + 4, mic, 16);
    out.resize(n);
    return out;
}

static void apRxAssoc(SimAp &ap, bool reassoc, const uint8_t *ies, size_t n)
{
    if (!reassoc) {
        // Initial mobility domain association: answer with RSNE, MDE and an FTE naming R0KH and R1KH.
        ap.assocs++;
        assert(rsneFtAkms(findElement(ies, n, kElemRsn)) & 2);
        Mde m;
        assert(parseMde(findElement(ies, n, kElemMde), m) && !memcmp(m.mdid, kMdid, 2));
        std::vector<uint8_t> resp(600);
        size_t k = writeRsne(resp.data(), apRsn(), nullptr);
        k += writeMde(resp.data() + k, apMde());
        static const uint8_t control[2] = {0, 0};
        k += writeFte(resp.data() + k, control, nullptr, nullptr, nullptr, ap.bssid, kR0kh, sizeof(kR0kh) - 1);
        resp.resize(k);
        ap.associated = true;
        stationRxAssocResp(ap, 0, resp);
        return;
    }
    ap.reassocs++;
    assert(ap.ftAuthed);
    const uint8_t *rsne = findElement(ies, n, kElemRsn), *mde = findElement(ies, n, kElemMde),
                  *f = findElement(ies, n, kElemFte);
    Fte parsed;
    assert(rsne && mde && parseFte(f, parsed) && parsed.micControl[1] == 3);
    std::vector<uint8_t> all(kSta, kSta + 6);
    all.insert(all.end(), ap.bssid, ap.bssid + 6);
    all.push_back(5);
    all.insert(all.end(), rsne, rsne + 2 + rsne[1]);
    all.insert(all.end(), mde, mde + 2 + mde[1]);
    std::vector<uint8_t> zeroed(f, f + 2 + f[1]);
    memset(zeroed.data() + 4, 0, 16);
    all.insert(all.end(), zeroed.begin(), zeroed.end());
    uint8_t mic[16];
    aesCmac(ap.ptk, all.data(), all.size(), mic);
    assert(!memcmp(mic, parsed.mic, 16));
    const uint8_t *r1name = nullptr;
    assert(rsneFtAkms(rsne, &r1name) && r1name && !memcmp(r1name, ap.pmkR1Name, 16));
    ap.reassocMicOk++;
    if (ap.refusesReassoc) {
        stationRxAssocResp(ap, 53, {});    // invalid PMKID
        return;
    }
    ap.associated = true;
    stationRxAssocResp(ap, 0, apReassocResponse(ap));
}

// ieee80211_send_mgmt for the frames the roam path sends (ieee80211_output.c's hooks in order).
static int simSendMgmt(ieee80211com *ic, ieee80211_node *ni, int type, int arg)
{
    SimAp *ap = apFor(ni->ni_bssid);
    char line[64];
    switch (type) {
    case IEEE80211_FC0_SUBTYPE_AUTH: {
        const uint16_t seq = uint16_t(arg & 0xffff);
        mbuf_t m;
        if (ieee80211_fr_auth_wanted(ic, ni, seq)) {
            m = ieee80211_fr_get_auth(ic, ni);
            snprintf(line, sizeof(line), "auth(ft) -> %s", ap ? ap->name : "?");
        } else {
            m = ieee80211_getmgmt(0, 0, 6);
            uint8_t *p = mtod(m, uint8_t *);
            LE_WRITE_2(p, 0); LE_WRITE_2(p + 2, seq); LE_WRITE_2(p + 4, 0);
            m->len = 6;
            snprintf(line, sizeof(line), "auth(open) -> %s", ap ? ap->name : "?");
        }
        W->sent.push_back(line);
        if (ap) apRxAuth(*ap, m->buf, m->len);
        delete m;
        return 0;
    }
    case IEEE80211_FC0_SUBTYPE_ASSOC_REQ:
    case IEEE80211_FC0_SUBTYPE_REASSOC_REQ: {
        // ieee80211_get_assoc_req: capinfo, listen interval, current AP (reassoc), SSID, rates, then
        // RSNE (+MDE, +FTE) through ieee80211_fr_add_rsn and the RM/extended capabilities.
        const bool reassoc = type == IEEE80211_FC0_SUBTYPE_REASSOC_REQ;
        uint8_t frame[1024];
        uint8_t *frm = frame;
        if (reassoc) {
            const uint8_t *current = ieee80211_fr_current_ap(ic);
            assert(current && !IEEE80211_ADDR_EQ(current, ni->ni_bssid));
        }
        assert(ieee80211_fr_assoc_extra(ic, ni) > 0);
        frm = ieee80211_fr_add_rsn(frm, ic, ni);
        frm = ieee80211_fr_add_caps(frm, ic, ni);
        snprintf(line, sizeof(line), "%s -> %s", reassoc ? "reassoc" : "assoc", ap ? ap->name : "?");
        W->sent.push_back(line);
        if (ap) apRxAssoc(*ap, reassoc, frame, size_t(frm - frame));
        return 0;
    }
    case IEEE80211_FC0_SUBTYPE_DEAUTH:
        snprintf(line, sizeof(line), "deauth -> %s", ap ? ap->name : "?");
        W->sent.push_back(line);
        if (ap) { ap->deauths++; ap->associated = false; }
        return 0;
    }
    return 0;
}

// iwx_newstate: remember the request, run it from the task later.
static int iwxNewstate(ieee80211com *, ieee80211_state nstate, int arg)
{
    if (W->nsNstate == nstate && nstate != IEEE80211_S_SCAN && nstate != IEEE80211_S_AUTH) return 0;
    W->nsNstate = nstate;
    W->nsArg = arg;
    W->taskPending = true;
    return 0;
}
// iwx_newstate_task: the card's part (run_stop/deauth/auth/...), the trail hook, then net80211's.
static bool runTask()
{
    if (!W->taskPending) return false;
    W->taskPending = false;
    ieee80211com *ic = &W->ic;
    const ieee80211_state ostate = ic->ic_state, nstate = W->nsNstate;
    const int err = W->failTransition == (ostate << 4 | nstate) ? 35 : 0;
    ieee80211_fr_trace(ic, ostate, nstate, err);
    if (err) {
        // itlFwNoteRestart + init_task: iwx_stop (state INIT), iwx_init, a fresh scan.
        W->failTransition = -1;
        W->fwRestarts++;
        ic->ic_state = IEEE80211_S_INIT;
        W->nsNstate = IEEE80211_S_INIT;
        setLink(false);
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return true;
    }
    protoNewstate(ic, nstate, W->nsArg);
    return true;
}
static void drain() { while (runTask()) {} }

// 4-way handshake of the initial mobility domain association (pae_input's calls in order).
static void fourWay(SimAp &ap)
{
    ieee80211com *ic = &W->ic;
    ieee80211_node *ni = ic->ic_bss;
    // The AP's FT key hierarchy for this association.
    assert(deriveR0(apCrypto(), kPsk, kSsid, kSsidLength, kMdid, kR0kh, sizeof(kR0kh) - 1, kSta, ap.r0));
    deriveR1(apCrypto(), ap.r0, ap.bssid, kSta, ap.pmkR1, ap.pmkR1Name);
    for (int i = 0; i < 32; ++i) { ap.anonce[i] = uint8_t(i * 7 + ap.bssid[5]); ap.snonce[i] = uint8_t(0x33 + i); }
    derivePtk(apCrypto(), ap.pmkR1, ap.snonce, ap.anonce, ap.bssid, kSta, ap.ptk);
    // Message 1: PMK lookup (FT-PSK: the PSK), the PTK through the FT hierarchy.
    assert(ieee80211_fr_pmksa_find(ic, ni, nullptr) == nullptr);
    ieee80211_ptk ptk;
    ieee80211_fr_derive_ptk(ic, ni, (int)ni->ni_rsnakms, kPsk, ap.bssid, kSta, ap.anonce, ap.snonce, &ptk);
    assert(!memcmp(ptk.kck, ap.ptk, 16) && !memcmp(ptk.tk, ap.ptk + 32, 16));
    memcpy(&ni->ni_ptk, &ptk, sizeof(ptk));
    // Message 2's Key Data names PMKR1Name.
    uint8_t keyData[600];
    assert(ieee80211_fr_msg2_extra(ic, ni) > 0);
    const size_t kd = size_t(ieee80211_fr_msg2_ies(keyData, ic, ni) - keyData);
    const uint8_t *pmkid = nullptr;
    assert(rsneFtAkms(findElement(keyData, kd, kElemRsn), &pmkid) && pmkid && !memcmp(pmkid, ap.pmkR1Name, 16));
    // Message 3: the AP's RSNE is its beacon's (no mismatch); another one is refused.
    const uint8_t *beaconRsne = findElement(ap.ies.data(), ap.ies.size(), kElemRsn);
    assert(ieee80211_fr_rsnie_mismatch(ic, ni, beaconRsne, 1) == 0);
    uint8_t other[64];
    writeRsne(other, apRsn(), nullptr);
    assert(ieee80211_fr_rsnie_mismatch(ic, ni, other, 0) == 1);
    ni->ni_port_valid = 1;
    ni->ni_rsn_supp_state = RNSA_SUPP_PTKDONE;
    setLink(true);
}

// ieee80211_set_link_state: what macOS hears (a change only; on WCL a down makes it leave the network).
static void setLink(bool up)
{
    const int state = up ? LINK_STATE_UP : LINK_STATE_DOWN;
    if (W->ic.ic_if.if_link_state != state) {
        W->ic.ic_if.if_link_state = state;
        if (up) W->linkUps++; else W->linkDowns++;
    }
    W->linkUp = up;
    if (!up) W->macJoined = false;       // WCL reports it; macOS leaves the network
}

// ieee80211_newstate (proto.c), the station transitions the roam takes.
static void protoNewstate(ieee80211com *ic, ieee80211_state nstate, int mgt)
{
    const ieee80211_state ostate = ic->ic_state;
    ic->ic_state = nstate;
    ieee80211_node *ni = ic->ic_bss;
    if (!ieee80211_fr_keep_link(ic, nstate)) setLink(false);   // ieee80211_set_link_state(DOWN)
    ic->ic_xflags &= ~IEEE80211_F_TX_MGMT_ONLY;
    switch (nstate) {
    case IEEE80211_S_INIT:
    case IEEE80211_S_SCAN:
        W->scansStarted++;
        break;
    case IEEE80211_S_AUTH:
        ni->ni_rsn_supp_state = RSNA_SUPP_INITIALIZE;
        if (ostate == IEEE80211_S_SCAN)
            IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH, 1);
        else if (ostate == IEEE80211_S_AUTH || ostate == IEEE80211_S_ASSOC) {
            if (mgt == IEEE80211_FC0_SUBTYPE_AUTH) IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH, 1);
        } else if (ostate == IEEE80211_S_RUN) {
            if (mgt == IEEE80211_FC0_SUBTYPE_DEAUTH) IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH, 1);
        }
        break;
    case IEEE80211_S_ASSOC:
        if (ostate == IEEE80211_S_AUTH)
            IEEE80211_SEND_MGMT(ic, ni, ieee80211_fr_assoc_type(ic, ni), 0);
        break;
    case IEEE80211_S_RUN:
        if (ostate == IEEE80211_S_ASSOC) {
            if (ieee80211_fr_run(ic, ni)) setLink(true);
            else fourWay(*apFor(ni->ni_bssid));
        }
        break;
    }
}

// ieee80211_recv_auth / ieee80211_recv_assoc_resp, the STA paths.
static void stationRxAuth(SimAp &ap, uint16_t alg, uint16_t seq, uint16_t status, const uint8_t *ies, size_t n)
{
    // Frames arrive later than the request that caused them: the card task runs first.
    drain();
    ieee80211com *ic = &W->ic;
    ieee80211_frame wh = {};
    IEEE80211_ADDR_COPY(wh.i_addr2, ap.bssid);
    IEEE80211_ADDR_COPY(wh.i_addr3, ap.bssid);
    if (alg == kAuthAlgFt && ieee80211_fr_recv_auth(ic, &wh, ies, int(n), ic->ic_bss, seq, status)) { drain(); return; }
    if (ic->ic_state != IEEE80211_S_AUTH || seq != IEEE80211_AUTH_OPEN_RESPONSE) return;
    if (status) { ieee80211_new_state(ic, IEEE80211_S_SCAN, -1); return; }
    ieee80211_new_state(ic, IEEE80211_S_ASSOC, IEEE80211_FC0_SUBTYPE_AUTH);
    drain();
}
static void stationRxAssocResp(SimAp &ap, uint16_t status, const std::vector<uint8_t> &ies)
{
    drain();
    ieee80211com *ic = &W->ic;
    if (ic->ic_state != IEEE80211_S_ASSOC || !IEEE80211_ADDR_EQ(ic->ic_bss->ni_bssid, ap.bssid)) return;
    if (status) {
        // A refused (re)association: ieee80211_recv_assoc_resp counts it, tells the FT hook and returns.
        // Without the hook the state stays ASSOC until the management timeout (5 s).
        ieee80211_frame wh = {};
        IEEE80211_ADDR_COPY(wh.i_addr2, ap.bssid);
        IEEE80211_ADDR_COPY(wh.i_addr3, ap.bssid);
        ieee80211_fr_assoc_refused(ic, &wh, ic->ic_bss, status);
        drain();
        return;
    }
    if (ieee80211_fr_assoc_resp(ic, ic->ic_bss, ies.data(), ies.data() + ies.size()) < 0) { drain(); return; }
    ieee80211_new_state(ic, IEEE80211_S_RUN, IEEE80211_FC0_SUBTYPE_ASSOC_REQ);
    drain();
}

// ieee80211_choose_rsnparams (node.c), the part a PSK network takes.
static void chooseRsnParams(ieee80211com *ic)
{
    ieee80211_node *ni = ic->ic_bss;
    ni->ni_rsnprotos &= ic->ic_rsnprotos;
    ni->ni_rsnprotos = (ni->ni_rsnprotos & IEEE80211_PROTO_RSN) ? IEEE80211_PROTO_RSN : IEEE80211_PROTO_WPA;
    ni->ni_rsnakms &= ic->ic_rsnakms;
    if (!ieee80211_fr_choose(ic, ni))
        ni->ni_rsnakms = (ni->ni_rsnakms & IEEE80211_AKM_PSK) ? IEEE80211_AKM_PSK : IEEE80211_AKM_SHA256_PSK;
    ni->ni_rsncipher = IEEE80211_CIPHER_CCMP;
    ni->ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
}

// ieee80211_node_join_bss (node.c).
static void joinBss(ieee80211_node *selbs)
{
    ieee80211com *ic = &W->ic;
    *ic->ic_bss = *selbs;                                // ic_node_copy
    ieee80211_node *ni = ic->ic_bss;
    ni->ni_flags &= ~(IEEE80211_NODE_MFP | IEEE80211_NODE_RXMGMTPROT | IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_PMKID);
    if (ic->ic_flags & IEEE80211_F_RSNON) chooseRsnParams(ic);
    const bool bgscan = (ic->ic_flags & IEEE80211_F_BGSCAN) && ic->ic_state == IEEE80211_S_RUN;
    const bool roamscan = bgscan && !(ic->ic_flags & IEEE80211_F_DISABLE_BG_AUTO_CONNECT);
    const bool authNext = ic->ic_state == IEEE80211_S_AUTH;
    ic->ic_flags &= ~IEEE80211_F_BGSCAN;
    const int mgt = roamscan ? IEEE80211_FC0_SUBTYPE_DEAUTH : authNext ? IEEE80211_FC0_SUBTYPE_AUTH : -1;
    ieee80211_new_state(ic, IEEE80211_S_AUTH, mgt);
}

// ieee80211_node_switch_bss: the old BSS's last reference went.
static void switchBss()
{
    ieee80211com *ic = &W->ic;
    assert(W->switchArmed);
    W->switchArmed = false;
    ic->ic_bss->ni_unref_cb = nullptr;
    ieee80211_fr_note(ic, 0x60);
    if (!(ic->ic_flags & IEEE80211_F_BGSCAN)) { ieee80211_fr_note(ic, 0x61); return; }
    ic->ic_xflags &= ~IEEE80211_F_TX_MGMT_ONLY;
    ieee80211_node *selbs = findNode(W->selMac), *curbs = findNode(W->curMac);
    if (!selbs || !curbs) {
        ieee80211_fr_note(ic, !selbs ? 0x62 : 0x63);
        ic->ic_flags &= ~IEEE80211_F_BGSCAN;
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return;
    }
    ic->ic_roam_starts++;
    joinBss(selbs);
}

void ieee80211_node_switch_bss(ieee80211com *, ieee80211_node *) { switchBss(); }

// ieee80211_end_scan (node.c): the strongest BSS of the network is chosen; on a join that named its
// BSSID (IEEE80211_F_DESBSSID, every macOS join) ieee80211_match_bss lets only that one through.
static void endScan(bool bgscan)
{
    ieee80211com *ic = &W->ic;
    const bool roamscan = bgscan && !(ic->ic_flags & IEEE80211_F_DISABLE_BG_AUTO_CONNECT);
    ieee80211_node *selbs = nullptr, *curbs = nullptr;
    for (ieee80211_node *n : W->tree) {
        if (bgscan && IEEE80211_ADDR_EQ(n->ni_macaddr, ic->ic_bss->ni_macaddr)) curbs = n;
        if ((ic->ic_flags & IEEE80211_F_DESBSSID) && !IEEE80211_ADDR_EQ(n->ni_bssid, ic->ic_des_bssid))
            continue;
        if (!selbs || n->ni_rssi > selbs->ni_rssi) selbs = n;
    }
    selbs = ieee80211_fr_end_scan(ic, selbs, &curbs, bgscan);
    if (bgscan) {
        ic->ic_flags &= ~IEEE80211_F_DISABLE_BG_AUTO_CONNECT;
        if (!roamscan) { ic->ic_flags &= ~IEEE80211_F_BGSCAN; return; }
        if (!selbs || !curbs) { ic->ic_flags &= ~IEEE80211_F_BGSCAN; return; }
        if (selbs == curbs) {                            // nothing better: the next scan waits longer
            if (ic->ic_bgscan_fail < IEEE80211_BGSCAN_FAIL_MAX) ic->ic_bgscan_fail++;
            ic->ic_flags &= ~IEEE80211_F_BGSCAN;
            return;
        }
        ic->ic_bgscan_fail = 0;
        if (!ieee80211_fr_roaming(ic))                   // an FT roam leaves the old AP untold
            IEEE80211_SEND_MGMT(ic, ic->ic_bss, IEEE80211_FC0_SUBTYPE_DEAUTH, IEEE80211_REASON_AUTH_LEAVE);
        ic->ic_xflags |= IEEE80211_F_TX_MGMT_ONLY;
        IEEE80211_ADDR_COPY(W->curMac, curbs->ni_macaddr);
        IEEE80211_ADDR_COPY(W->selMac, selbs->ni_macaddr);
        W->switchArmed = true;
        ic->ic_bss->ni_refcnt = W->bssRefs;              // the queued deauth (and data frames on hardware)
        ic->ic_bss->ni_unref_cb = ieee80211_node_switch_bss;
        ieee80211_fr_switch_armed(ic);
        return;
    }
    if (selbs) joinBss(selbs);
}

// A beacon from an AP: the scan table entry (ieee80211_recv_probe_resp), then ic_bss's hook.
static void beacon(SimAp &ap)
{
    ieee80211com *ic = &W->ic;
    ap.node->ni_rsnakms = ieee80211_fr_beacon_akms(ic, ap.node, IEEE80211_AKM_PSK | IEEE80211_AKM_FT_PSK);
    if (ic->ic_state == IEEE80211_S_RUN && IEEE80211_ADDR_EQ(ic->ic_bss->ni_bssid, ap.bssid))
        ieee80211_fr_beacon(ic, ic->ic_bss);
    // WCL: the beacon event carries the scan table's node, never ic_bss itself (node_copy).
    assert(ap.node != ic->ic_bss);
    const bool portAuthorized = W->macJoined && ic->ic_bss->ni_port_valid;
    if (AirportWCL::beaconWantsRoamAdopt(portAuthorized, false, ic->ic_state == IEEE80211_S_RUN,
            ap.node->ni_bssid, ic->ic_bss->ni_bssid, W->joinBssid) &&
        AirportWCL::canAdoptRoamedBss(false, false, portAuthorized, W->linkUp, ic->ic_state == IEEE80211_S_RUN,
            ic->ic_bss->ni_port_valid, ic->ic_bss->ni_bssid, W->joinBssid)) {
        IEEE80211_ADDR_COPY(W->joinBssid, ic->ic_bss->ni_bssid);
        W->adopts++;
    }
}
// What macOS sees: on the network, link up and quality reported (ic_bss is the BSSID it was told).
static bool macosHappy()
{
    return W->macJoined && W->linkUp && W->ic.ic_state == IEEE80211_S_RUN &&
        IEEE80211_ADDR_EQ(W->ic.ic_bss->ni_bssid, W->joinBssid);
}
// leaveWCLNetwork: macOS drops the network (des_esslen 0) and net80211 scans.
static void macosLeaves()
{
    W->macJoined = false;
    W->ic.ic_des_esslen = 0;
    ieee80211_new_state(&W->ic, IEEE80211_S_SCAN, -1);
}

// A deauthentication from an AP (ieee80211_recv_deauth). Unless the roam drops it, WCL tells macOS and
// macOS leaves the network (leaveWCLNetwork -> SCAN). Returns whether it got through.
static bool apDeauth(SimAp &ap)
{
    ieee80211_frame wh = {};
    IEEE80211_ADDR_COPY(wh.i_addr2, ap.bssid);
    IEEE80211_ADDR_COPY(wh.i_addr3, ap.bssid);
    ieee80211com *ic = &W->ic;
    if (ieee80211_fr_from_old_ap(ic, &wh))
        return false;
    // The deauth event: WCL tells macOS, which leaves inside the handler (leaveWCLNetwork).
    if (W->macJoined) macosLeaves();
    // Then net80211 rejoins by itself unless macOS left (it would rejoin without keys: status 45).
    if (!ieee80211_fr_left(ic)) W->rejoinRequested = true;
    return true;
}

// An action frame from the associated AP (ieee80211_recv_action -> ieee80211_fr_action).
static void apAction(SimAp &ap, const std::vector<uint8_t> &body)
{
    mbuf_t m = new sim_mbuf();
    ieee80211_frame wh = {};
    IEEE80211_ADDR_COPY(wh.i_addr2, ap.bssid);
    IEEE80211_ADDR_COPY(wh.i_addr3, ap.bssid);
    memcpy(m->buf, &wh, sizeof(wh));
    memcpy(m->buf + sizeof(wh), body.data(), body.size());
    m->len = sizeof(wh) + body.size();
    ieee80211_fr_action(&W->ic, m, W->ic.ic_bss);
    delete m;
}

// ---------------------------------------------------------------- setup and helpers

static void makeAp(SimAp &ap, const char *name, uint8_t last, int channel, uint8_t rssi)
{
    ap.name = name;
    const uint8_t bssid[6] = {0x0a, 0x0a, 0x0a, 0x00, 0x00, last};
    memcpy(ap.bssid, bssid, 6);
    ap.chan.num = channel;
    for (int i = 0; i < 16; ++i) ap.gtk[i] = uint8_t(0x70 + i + last);
    ap.ies.resize(200);
    RsnParams beaconRsn;
    beaconRsn.akm = 2;                                   // PSK, then FT-PSK appended below
    size_t n = writeRsne(ap.ies.data(), beaconRsn, nullptr);
    // Two AKMs: PSK (00-0f-ac:2) and FT-PSK (00-0f-ac:4).
    std::vector<uint8_t> rsne(ap.ies.begin(), ap.ies.begin() + n);
    const uint8_t two[] = {2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 4};
    // RSNE body: version(2) group(4) pcount(2) pairwise(4) acount(2) akm(4) caps(2)
    std::vector<uint8_t> body(rsne.begin() + 2, rsne.end());
    std::vector<uint8_t> nb(body.begin(), body.begin() + 12);
    nb.insert(nb.end(), two, two + sizeof(two));
    nb.insert(nb.end(), body.begin() + 18, body.end());
    std::vector<uint8_t> ies = {kElemRsn, uint8_t(nb.size())};
    ies.insert(ies.end(), nb.begin(), nb.end());
    uint8_t buf[16];
    size_t k = writeMde(buf, apMde());
    ies.insert(ies.end(), buf, buf + k);
    const uint8_t rm[] = {kElemRmCaps, 5, 0x73, 0, 0, 0, 0};       // neighbour report, beacon reports
    const uint8_t ext[] = {kElemExtCaps, 3, 0, 0, 0x08};            // BSS transition
    ies.insert(ies.end(), rm, rm + sizeof(rm));
    ies.insert(ies.end(), ext, ext + sizeof(ext));
    ap.ies = ies;
    assert((rsneFtAkms(findElement(ap.ies.data(), ap.ies.size(), kElemRsn)) & 2) != 0);

    ieee80211_node *node = new ieee80211_node();
    IEEE80211_ADDR_COPY(node->ni_macaddr, ap.bssid);
    IEEE80211_ADDR_COPY(node->ni_bssid, ap.bssid);
    memcpy(node->ni_essid, kSsid, kSsidLength);
    node->ni_esslen = kSsidLength;
    node->ni_rssi = rssi;
    node->ni_rsnprotos = IEEE80211_PROTO_RSN;
    node->ni_rsnakms = IEEE80211_AKM_PSK | IEEE80211_AKM_FT_PSK;
    node->ni_rsnciphers = IEEE80211_CIPHER_CCMP;
    node->ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
    node->ni_rsnie = findElement(ap.ies.data(), ap.ies.size(), kElemRsn) ? ap.ies.data() : nullptr;
    node->ni_rsnie_tlv = ap.ies.data();
    node->ni_rsnie_tlv_len = uint32_t(ap.ies.size());
    node->ni_chan = &ap.chan;
    ap.node = node;
    W->tree.push_back(node);
}

static std::string describe()
{
    char buf[700];
    ieee80211_fr_describe(buf, sizeof(buf));
    return buf;
}
static std::string field(const char *name)
{
    const std::string d = " " + describe(), key = std::string(" ") + name + "=";
    const size_t at = d.find(key);
    assert(at != std::string::npos);
    const size_t start = at + key.size(), end = d.find(' ', start);
    return d.substr(start, end == std::string::npos ? std::string::npos : end - start);
}
static unsigned num(const char *name) { return unsigned(strtoul(field(name).c_str(), nullptr, 0)); }

// A fresh station associated to A by an initial mobility domain association, link up.
static void setup(World &w)
{
    W = &w;
    // fastroam.c's statics persist across scenarios: start each from a new join and zero counters.
    delete fr_switch_to;
    fr_switch_to = nullptr;
    ieee80211_fr_join_reset(&w.ic);
    memset(&fr_stats, 0, sizeof(fr_stats));
    fr_trail_n = 0;
    ieee80211com &ic = w.ic;
    ic.ic_bss = &w.bss;
    ic.ic_tree = &w.tree;
    ic.ic_opmode = IEEE80211_M_STA;
    ic.ic_flags = IEEE80211_F_RSNON | IEEE80211_F_PSK;
    ic.ic_rsnakms = IEEE80211_AKM_PSK | IEEE80211_AKM_SHA256_PSK;    // what a WPA2-Personal join configures
    ic.ic_rsnprotos = IEEE80211_PROTO_RSN;
    IEEE80211_ADDR_COPY(ic.ic_myaddr, kSta);
    ic.ic_set_key = setKey;
    ic.ic_delete_key = deleteKey;
    ic.ic_newstate = iwxNewstate;
    ic.ic_node_checkrssi = checkRssi;
    ic.ic_bgscan_start = bgscanStart;
    timeout_set(&ic.ic_bgscan_timeout, bgscanTimeout, &ic);
    ic.ic_state = IEEE80211_S_SCAN;
    w.nsNstate = IEEE80211_S_SCAN;
    makeAp(w.ap[0], "A", 1, 36, 60);
    makeAp(w.ap[1], "B", 2, 149, 40);
    endScan(false);                                      // A is the stronger: join it
    drain();
    assert(ic.ic_state == IEEE80211_S_RUN && w.linkUp && IEEE80211_ADDR_EQ(ic.ic_bss->ni_bssid, w.ap[0].bssid));
    assert(ic.ic_bss->ni_rsnakms == IEEE80211_AKM_FT_PSK && w.ap[0].assocs == 1 && w.ap[0].openAuths == 1);
    assert(num("initial") == 1 && num("initialFailed") == 0 && num("r0") == 1 && field("session") == "on");
    beacon(w.ap[0]);                                     // first beacon after the link: neighbour request
    assert(num("nrRequests") == 1);
    w.ic.ic_des_esslen = kSsidLength;                    // macOS joined the network ...
    IEEE80211_ADDR_COPY(w.joinBssid, w.ap[0].bssid);     // ... on A
    IEEE80211_ADDR_COPY(w.ic.ic_des_bssid, w.ap[0].bssid);   // and named A (WCL.cpp startWCLJoin)
    w.ic.ic_flags |= IEEE80211_F_DESBSSID;
    w.macJoined = true;
    assert(macosHappy());
    w.sent.clear();
}

// An AP's signal as the scan table and, while it is ic_bss, every frame from it record it (input.c).
static void setRssi(World &w, int ap, uint8_t rssi)
{
    w.ap[ap].node->ni_rssi = rssi;
    if (IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[ap].bssid)) w.ic.ic_bss->ni_rssi = rssi;
}
static void moveAway(World &w)
{
    setRssi(w, 0, 20);                                   // walking: A weak (-80 dBm), B strong (-30)
    setRssi(w, 1, 70);
}
// A beacon from ic_bss (ieee80211_recv_probe_resp -> ieee80211_fr_beacon). On a join that named its
// BSSID, ieee80211_input.c never arms the background scan timeout; fastroam.c does when ic_bss is weak.
// Returns whether this beacon armed it (the timeout is cleared first, as input.c does on good signal).
static bool beaconArmsBgscan(World &w)
{
    ieee80211com *ic = &w.ic;
    ic->ic_bgscan_timeout->pending = false;
    ieee80211_fr_beacon(ic, ic->ic_bss);
    return ic->ic_bgscan_timeout->pending;
}
// The armed timeout runs: ieee80211_begin_bgscan.
static void bgscanFires(World &w)
{
    assert(w.ic.ic_bgscan_timeout && w.ic.ic_bgscan_timeout->pending);
    fireTimeout(w.ic.ic_bgscan_timeout);
    assert(w.ic.ic_flags & IEEE80211_F_BGSCAN);
}
// A background scan that ends now (the driver's bgscan done -> ieee80211_end_scan).
static void bgscanEnds(World &w)
{
    w.ic.ic_flags |= IEEE80211_F_BGSCAN;
    w.ic.ic_flags &= ~IEEE80211_F_DISABLE_BG_AUTO_CONNECT;
    endScan(true);
}
static void cleanup(World &w)
{
    for (ieee80211_node *n : w.tree) delete n;
    w.tree.clear();
    delete w.ic.ic_bgscan_timeout;
    w.ic.ic_bgscan_timeout = nullptr;
}
static void show(const char *name, World &w)
{
    printf("  %-44s trail=%s roams=%u roamsDone=%u authSent=%u reassocSent=%u aborts=%u lastAbort=%u "
           "lastAbortPhase=%u\n", name, field("trail").c_str(), num("roams"), num("roamsDone"), num("authSent"),
           num("reassocSent"), num("aborts"), num("lastAbort"), num("lastAbortPhase"));
    if (gVerbose) {
        for (const std::string &s : w.sent) printf("    sent: %s\n", s.c_str());
        printf("    %s\n", describe().c_str());
    }
}

// A BSS Transition Management Request (token 7), with B as its one candidate when `named`.
static std::vector<uint8_t> btmRequest(uint8_t mode, bool named)
{
    std::vector<uint8_t> req = {kCatWnm, kWnmBtmReq, 7, mode, 10, 0, 50};
    static const uint8_t candidateB[] = {kElemNeighbor, 16, 0x0a, 0x0a, 0x0a, 0, 0, 2, 0, 0, 0, 0, 115, 149, 9, 3, 1, 200};
    if (named) req.insert(req.end(), candidateB, candidateB + sizeof(candidateB));
    return req;
}
// The AP as a plain WPA2-PSK one: no FT AKM, no Mobility Domain element; 802.11k and 802.11v stay.
static void plainPsk(SimAp &ap)
{
    std::vector<uint8_t> ies(80);
    RsnParams rsn;
    rsn.akm = 2;
    ies.resize(writeRsne(ies.data(), rsn, nullptr));
    const uint8_t rm[] = {kElemRmCaps, 5, 0x73, 0, 0, 0, 0}, ext[] = {kElemExtCaps, 3, 0, 0, 0x08};
    ies.insert(ies.end(), rm, rm + sizeof(rm));
    ies.insert(ies.end(), ext, ext + sizeof(ext));
    ap.ies = ies;
    ap.node->ni_rsnie = ap.node->ni_rsnie_tlv = ap.ies.data();
    ap.node->ni_rsnie_tlv_len = uint32_t(ap.ies.size());
    ap.node->ni_rsnakms = IEEE80211_AKM_PSK;
}

// ---------------------------------------------------------------- scenarios

// A clean roam after an RSSI-driven background scan.
static void clean(bool btm)
{
    World w;
    setup(w);
    moveAway(w);
    if (btm) {
        // A's BSS Transition Management request naming B, as the hardware walks got (btmRequests=1).
        apAction(w.ap[0], btmRequest(0x01 | 0x04, true));
        assert(num("btmRequests") == 1 && (w.ic.ic_flags & IEEE80211_F_BGSCAN));
        endScan(true);
        assert(num("btmAccepted") == 1 && num("lastBtmStatus") == 0);
        assert(num("weakScans") == 0);                   // the 802.11v answer chose; the weak-signal rule kept out
    } else
        bgscanEnds(w);
    assert(num("roams") == 1 && w.switchArmed && w.ap[0].deauths == 0);   // FT: no deauth to the old AP
    const int downsBefore = w.linkDowns;
    beacon(w.ap[1]);                                     // beacons keep coming during the switch
    switchBss();
    assert(w.ic.ic_roam_starts == 1 && w.taskPending && w.ic.ic_state == IEEE80211_S_RUN);
    beacon(w.ap[1]);                                     // ... and while the card task waits on firmware
    drain();
    assert(w.ic.ic_state == IEEE80211_S_RUN && w.linkUp);
    assert(w.linkDowns == downsBefore);                  // macOS never hears the link go down (WCL would leave)
    assert(!macosHappy() && w.adopts == 0);              // macOS still names A: no link quality
    beacon(w.ap[1]);                                     // B's first beacon after the roam: adopted
    assert(macosHappy() && w.adopts == 1 && IEEE80211_ADDR_EQ(w.joinBssid, w.ap[1].bssid));
    beacon(w.ap[0]);                                     // A's beacons (scan table) change nothing
    beacon(w.ap[1]);
    assert(w.adopts == 1);
    assert(IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid) && w.ic.ic_bss->ni_port_valid);
    assert(w.ap[1].ftAuths == 1 && w.ap[1].openAuths == 0 && w.ap[1].reassocs == 1 && w.ap[1].reassocMicOk == 1);
    assert(w.ap[1].assocs == 0);                         // no full association, no 4-way
    assert(num("roamsDone") == 1 && num("authSent") == 1 && num("authRx") == 1 && num("authIgnored") == 0);
    assert(num("reassocSent") == 1 && num("aborts") == 0 && num("phase") == 0);
    // Trail: RUN->AUTH, AUTH->ASSOC (the reassociation), ASSOC->RUN is after the session went idle.
    assert(field("trail") == "51,60,42,65,23");
    // GTK from the reassociation response installed as the group key.
    assert(!memcmp(w.ic.ic_nw_keys[1].k_key, w.ap[1].gtk, 16));
    assert(!memcmp(w.ic.ic_bss->ni_pairwise_key.k_key, w.ap[1].ptk + 32, 16));
    show(btm ? "802.11v request -> FT roam" : "RSSI bgscan -> FT roam", w);
    // And back to A later: the second roam uses the same R0 (no new initial association).
    setRssi(w, 0, 80);
    setRssi(w, 1, 20);
    bgscanEnds(w);
    switchBss();
    drain();
    assert(num("roamsDone") == 2 && w.ap[0].ftAuths == 1 && w.ap[0].assocs == 1 && w.linkUp);
    beacon(w.ap[0]);
    assert(macosHappy() && w.adopts == 2);
    cleanup(w);
}

// The card fails the RUN -> AUTH change (iwx_run_stop / iwx_deauth / iwx_auth error): firmware restart.
static void cardFailsAuth()
{
    World w;
    setup(w);
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    w.failTransition = IEEE80211_S_RUN << 4 | IEEE80211_S_AUTH;
    drain();
    assert(w.fwRestarts == 1 && w.ic.ic_state == IEEE80211_S_SCAN && !w.linkUp);
    assert(num("authSent") == 0 && num("aborts") == 0 && num("phase") == 1);   // still pending, as on hardware
    show("card fails RUN->AUTH (before the next scan)", w);
    // The restart's scan ends: the stale roam is ended (6, phase 1), and the rejoin is an FT initial
    // association, with open authentication and a full 4-way handshake, to the AP macOS named (A: the
    // join's BSSID still holds, so ieee80211_match_bss passes no other).
    endScan(false);
    drain();
    assert(num("aborts") == 1 && num("lastAbort") == 6 && num("lastAbortPhase") == 1);
    assert(field("trail") == "51,60,c2,01" && num("lastAbortState") == 0x01);
    assert(w.ic.ic_state == IEEE80211_S_RUN && w.linkUp && w.ap[0].openAuths == 2 && w.ap[0].assocs == 2);
    show("card fails RUN->AUTH (after the rescan)", w);
    cleanup(w);
}

// A SCAN request lands before the card task runs (a macOS join or disassociation through WCL, or the
// beacon-miss timer): iwx_newstate overwrites the pending AUTH.
static void scanOvertakesAuth()
{
    World w;
    setup(w);
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    assert(w.nsNstate == IEEE80211_S_AUTH);
    ieee80211_new_state(&w.ic, IEEE80211_S_SCAN, -1);
    drain();
    assert(num("authSent") == 0 && field("trail") == "51,60,41");
    endScan(false);
    drain();
    assert(num("aborts") == 1 && num("lastAbort") == 6 && num("lastAbortPhase") == 1 && num("lastAbortState") == 0x41);
    assert(w.linkUp);
    show("SCAN overtakes the pending AUTH", w);
    cleanup(w);
}

// The target AP takes the FT authentication but never answers: net80211's AUTH timeout rescans.
static void apSilent()
{
    World w;
    setup(w);
    w.ap[1].answersFtAuth = false;
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    drain();
    assert(num("authSent") == 1 && num("authRx") == 0 && w.ic.ic_state == IEEE80211_S_AUTH);
    const int downsBefore = w.linkDowns;
    assert(w.ic.ic_if.if_link_state == LINK_STATE_UP);   // held through the FT authentication
    ieee80211_new_state(&w.ic, IEEE80211_S_SCAN, -1);    // ieee80211_watchdog's mgt timeout
    drain();
    assert(w.linkDowns == downsBefore + 1);              // the failed roam's SCAN reports it
    w.ap[1].answersFtAuth = true;
    endScan(false);
    drain();
    assert(num("aborts") == 1 && num("lastAbort") == 6 && num("lastAbortPhase") == 1 && field("trail") == "51,60,42,65,21");
    assert(w.linkUp);
    show("target AP never answers the FT auth", w);
    cleanup(w);
}

// The target refuses the reassociation (status 53): the roam ends at once, the link goes down (macOS
// rejoins) instead of staying up with no data until the 5 s management timeout, and that AP gets no
// further FT roam until the next join.
static void reassocRefused()
{
    World w;
    setup(w);
    w.ap[1].refusesReassoc = true;
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    drain();
    assert(num("authSent") == 1 && num("reassocSent") == 1 && w.ap[1].reassocMicOk == 1);
    assert(w.ic.ic_state == IEEE80211_S_SCAN && !w.linkUp && !w.macJoined);
    assert(num("reassocFailed") == 1 && num("blocked") == 1 && num("roamsDone") == 0 && num("phase") == 0);
    assert(num("aborts") == 1 && num("lastAbort") == 4 && num("lastAbortPhase") == 3 && w.ap[1].deauths == 1);
    w.ap[1].refusesReassoc = false;
    endScan(false);
    drain();
    assert(num("aborts") == 1 && w.linkUp && IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[0].bssid));
    moveAway(w);                                         // B is stronger again, but it refused
    bgscanEnds(w);
    assert(num("weakScans") == 2 && num("roams") == 1 && !w.switchArmed && w.linkUp);
    apAction(w.ap[0], btmRequest(0x01 | 0x04, true));    // not on an 802.11v request either
    endScan(true);
    assert(num("btmAccepted") == 0 && num("roams") == 1 && !w.switchArmed && w.linkUp);
    show("target refuses the reassociation", w);
    cleanup(w);
}

// Only the target's own refusal of a reassociation ends the roam: another AP's frame, one that comes
// before the reassociation went out, and one with no roam on change nothing.
static void refusalFromElsewhere()
{
    World w;
    setup(w);
    ieee80211_frame a = {}, b = {};
    IEEE80211_ADDR_COPY(a.i_addr2, w.ap[0].bssid);
    IEEE80211_ADDR_COPY(a.i_addr3, w.ap[0].bssid);
    IEEE80211_ADDR_COPY(b.i_addr2, w.ap[1].bssid);
    IEEE80211_ADDR_COPY(b.i_addr3, w.ap[1].bssid);
    ieee80211_fr_assoc_refused(&w.ic, &a, w.ic.ic_bss, 1);       // no roam
    assert(!w.taskPending && w.linkUp && num("blocked") == 0);
    w.ap[1].answersFtAuth = false;
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    drain();
    assert(w.ic.ic_state == IEEE80211_S_AUTH);
    ieee80211_fr_assoc_refused(&w.ic, &b, w.ic.ic_bss, 1);       // still authenticating
    assert(!w.taskPending && num("phase") == 1 && num("blocked") == 0);
    w.ic.ic_state = IEEE80211_S_ASSOC;                           // the reassociation is out ...
    fr_session.phase = Session::ReassocSent;
    ieee80211_fr_assoc_refused(&w.ic, &a, w.ic.ic_bss, 1);       // ... and the old AP answers
    assert(!w.taskPending && num("phase") == 3 && num("blocked") == 0);
    ieee80211_fr_assoc_refused(&w.ic, &b, w.ic.ic_bss, 1);       // the target does
    assert(w.taskPending && w.nsNstate == IEEE80211_S_SCAN && num("phase") == 0 && num("blocked") == 1);
    drain();
    printf("  only the target's refusal ends the roam\n");
    cleanup(w);
}

// An 802.11v request the station can't follow: it answers "no suitable candidate" and stays on A with the
// link up. Each case also shows what the request would have cost.
static void assertStays(World &w, const char *name)
{
    assert(num("btmRequests") == 1 && num("btmAccepted") == 0 && num("btmRejected") == 1);
    assert(num("lastBtmStatus") == kBtmRejectNoCandidate && num("roams") == 0);
    const std::vector<uint8_t> &answer = w.ap[0].lastAction;     // it went to A, with the request's token
    assert(answer.size() == 5 && answer[0] == kCatWnm && answer[1] == kWnmBtmResp && answer[2] == 7 &&
           answer[3] == kBtmRejectNoCandidate);
    assert(!w.switchArmed && !w.taskPending && w.ap[0].deauths == 0);
    assert(!(w.ic.ic_flags & IEEE80211_F_BGSCAN) && !(w.ic.ic_xflags & IEEE80211_F_TX_MGMT_ONLY));
    beacon(w.ap[0]);
    assert(macosHappy() && IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[0].bssid));
    show(name, w);
}

// A network without 802.11r (a mesh or an office that steers its clients). v2.4.0 accepted: it
// deauthenticated from A, the link went down and macOS left the network.
static void btmWithoutFt()
{
    World w;
    setup(w);
    for (SimAp &ap : w.ap) plainPsk(ap);
    ieee80211_fr_join_reset(&w.ic);                      // the association a plain WPA2 AP gives
    *w.ic.ic_bss = *w.ap[0].node;
    chooseRsnParams(&w.ic);
    w.ic.ic_bss->ni_port_valid = 1;
    assert(field("session") == "off" && w.ic.ic_bss->ni_rsnakms == IEEE80211_AKM_PSK);
    // Such an association doesn't offer 802.11v; 802.11k stays.
    uint8_t caps[64];
    const size_t n = size_t(ieee80211_fr_add_caps(caps, &w.ic, w.ic.ic_bss) - caps);
    assert(!findElement(caps, n, kElemExtCaps) && findElement(caps, n, kElemRmCaps));
    assert(n <= ieee80211_fr_assoc_extra(&w.ic, w.ic.ic_bss));
    const int scans = w.scansStarted;
    apAction(w.ap[0], btmRequest(0x01 | 0x04, true));    // an AP that asks all the same
    assert(w.scansStarted == scans);                     // answered without a scan
    assertStays(w, "802.11v request without 802.11r: stays");
    // If the station did leave, macOS would hear it: nothing holds the link for a move that isn't FT.
    assert(ieee80211_fr_keep_link(&w.ic, IEEE80211_S_AUTH) == 0);
    cleanup(w);
}

// The FT association offers 802.11v (it can follow a request).
static void ftOffersBtm()
{
    World w;
    setup(w);
    uint8_t caps[64];
    const size_t n = size_t(ieee80211_fr_add_caps(caps, &w.ic, w.ic.ic_bss) - caps);
    assert(findElement(caps, n, kElemExtCaps) && findElement(caps, n, kElemRmCaps));
    cleanup(w);
}

// The AP asked for (B) has the SSID but the station can't roam to it by FT. `spoil` makes it so.
static void btmUnfitTarget(const char *name, void (*spoil)(World &))
{
    World w;
    setup(w);
    spoil(w);
    apAction(w.ap[0], btmRequest(0x01 | 0x04, true));    // B named, and A is ending the association
    assert(w.ic.ic_flags & IEEE80211_F_BGSCAN);
    endScan(true);
    assertStays(w, name);
    // Weak signal doesn't move it there either.
    moveAway(w);
    bgscanEnds(w);
    assert(num("weakScans") == 1 && num("weakRoams") == 0 && !w.switchArmed && macosHappy());
    cleanup(w);
}
static void btmUnfitTargets()
{
    btmUnfitTarget("802.11v names an open AP: stays", [](World &w) {
        ieee80211_node *n = w.ap[1].node;
        n->ni_rsnprotos = n->ni_rsnakms = n->ni_rsnciphers = 0;
        n->ni_rsnie = n->ni_rsnie_tlv = nullptr;
        n->ni_rsnie_tlv_len = 0;
    });
    btmUnfitTarget("802.11v names an AP without FT: stays", [](World &w) { plainPsk(w.ap[1]); });
    btmUnfitTarget("802.11v names another mobility domain: stays", [](World &w) {
        uint8_t *mde = const_cast<uint8_t *>(findElement(w.ap[1].ies.data(), w.ap[1].ies.size(), kElemMde));
        mde[2] ^= 0xff;
    });
    btmUnfitTarget("802.11v names a WPA (not WPA2) AP: stays", [](World &w) {
        w.ap[1].node->ni_rsnprotos = IEEE80211_PROTO_WPA;
    });
    btmUnfitTarget("802.11v names an AP with a TKIP group key: stays", [](World &w) {
        w.ap[1].node->ni_rsngroupcipher = IEEE80211_CIPHER_TKIP;
    });
    btmUnfitTarget("802.11v names an 802.1X AP: stays", [](World &w) {
        w.ap[1].node->ni_rsnakms = IEEE80211_AKM_8021X;
    });
    btmUnfitTarget("802.11v names an AP that needs PMF, card has none: stays", [](World &w) {
        w.ap[1].node->ni_rsncaps = IEEE80211_RSNCAP_MFPC | IEEE80211_RSNCAP_MFPR;
    });
    btmUnfitTarget("802.11v names an AP without PMF, PMF required: stays", [](World &w) {
        w.ic.ic_caps |= IEEE80211_C_MFP;
        w.ic.ic_flags |= IEEE80211_F_MFPR;
    });
    btmUnfitTarget("802.11v names another network's AP: stays", [](World &w) {
        w.ap[1].node->ni_essid[0] ^= 1;
    });
}

// The signal rule (chooseBtmTarget) through the driver: A at -40 dBm asks; B at `rssiB`.
static void btmSignal(uint8_t mode, bool named, uint8_t rssiB, bool moves, const char *name)
{
    World w;
    setup(w);
    setRssi(w, 1, rssiB);
    apAction(w.ap[0], btmRequest(mode, named));
    endScan(true);
    if (!moves) {
        assertStays(w, name);
    } else {
        assert(num("btmAccepted") == 1 && w.switchArmed && w.ap[0].deauths == 0);
        assert(w.ap[0].lastAction.size() == 11 && !memcmp(&w.ap[0].lastAction[5], w.ap[1].bssid, 6));
        switchBss();
        drain();
        beacon(w.ap[1]);
        assert(num("roamsDone") == 1 && macosHappy() && IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid));
        show(name, w);
    }
    cleanup(w);
}
static void btmSignalRule()
{
    btmSignal(0x00, false, 20, false, "802.11v without a list, B -80 dBm: stays");
    btmSignal(0x00, false, 50, false, "802.11v without a list, B -50 dBm: stays");
    btmSignal(0x00, false, 65, true, "802.11v without a list, B -35 dBm: FT roam");
    btmSignal(0x04, false, 20, true, "... A is leaving, B -80 dBm: FT roam");
    btmSignal(0x01, true, 20, false, "802.11v names B at -80 dBm: stays");
    btmSignal(0x01, true, 35, true, "802.11v names B at -65 dBm: FT roam");
    btmSignal(0x05, true, 20, true, "... A is leaving, B -80 dBm: FT roam");
    btmSignal(0x05, true, 10, false, "... A is leaving, B -90 dBm: stays");
}

// After a roam to B, a rejected request leaves the station on B: not back on A because macOS named it.
static void btmRejectAfterRoam()
{
    World w;
    setup(w);
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    drain();
    beacon(w.ap[1]);
    assert(macosHappy() && num("roamsDone") == 1);
    apAction(w.ap[1], {kCatWnm, kWnmBtmReq, 7, 0x00, 0, 0, 50});
    endScan(true);                                       // B -30 dBm, A -80 dBm
    assert(num("btmRejected") == 1 && num("btmAccepted") == 0 && num("roams") == 1 && !w.switchArmed);
    assert(macosHappy() && IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid));
    show("802.11v rejected after a roam: no return to the named AP", w);
    cleanup(w);
}

// The old AP's node is never released (hardware walk 4: trail 5e, 14 or more references), so the
// unref callback never runs. The FT fallback forces the switch after 100 ms and the roam completes.
static void switchNeverFires()
{
    World w;
    setup(w);
    w.bssRefs = 20;
    moveAway(w);
    bgscanEnds(w);
    assert(w.switchArmed && !w.taskPending && field("trail") == "5e");
    assert(fr_switch_to && fr_switch_to->pending && fr_switch_to->msec == 100);
    fireTimeout(fr_switch_to);
    assert(!w.switchArmed && w.bss.ni_unref_cb == nullptr && w.taskPending);
    drain();
    assert(num("roamsDone") == 1 && num("authSent") == 1 && num("aborts") == 0 && w.linkUp);
    assert(IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid) && w.ap[1].assocs == 0);
    assert(field("trail") == "5e,64,60,42,65,23");
    show("old AP's node never released (forced)", w);
    cleanup(w);
}

// The unref callback runs in time: the pending fallback then finds nothing to do.
static void fallbackAfterSwitch()
{
    World w;
    setup(w);
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    drain();
    assert(num("roamsDone") == 1);
    fireTimeout(fr_switch_to);
    assert(num("roamsDone") == 1 && field("trail") == "51,60,42,65,23" && w.linkUp);
    cleanup(w);
}

// A foreground scan (iwx_scan clears IEEE80211_F_BGSCAN) runs before the old node goes: switch_bss gives
// up silently, the card stays on the old AP with data blocked, and the next scan ends the roam.
static void bgscanClearedFirst()
{
    World w;
    setup(w);
    moveAway(w);
    bgscanEnds(w);
    w.ic.ic_flags &= ~IEEE80211_F_BGSCAN;
    switchBss();
    assert(!w.taskPending && (w.ic.ic_xflags & IEEE80211_F_TX_MGMT_ONLY));
    endScan(false);
    drain();
    assert(num("authSent") == 0 && num("aborts") == 1 && field("trail") == "51,60,61");
    show("background scan cleared before the switch", w);
    cleanup(w);
}

// The old AP deauthenticates the station while the switch waits (reason 7, X1C8 2026-12-15 08:22):
// dropped, so macOS doesn't leave and the roam goes on.
static void oldApDeauths()
{
    World w;
    setup(w);
    moveAway(w);
    bgscanEnds(w);
    assert(!apDeauth(w.ap[0]) && !apDeauth(w.ap[0]));
    switchBss();
    assert(!apDeauth(w.ap[0]));                          // also after the switch, before the reassociation
    drain();
    assert(w.ic.ic_state == IEEE80211_S_RUN && w.linkUp && num("roamsDone") == 1);
    assert(IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid));
    assert(field("trail") == "51,66,66,60,66,42,65,23");
    assert(w.macJoined && !w.rejoinRequested);
    beacon(w.ap[1]);
    assert(macosHappy());
    show("old AP deauths during the roam", w);
    assert(apDeauth(w.ap[1]));                           // the new AP's own deauth still gets through ...
    assert(!w.macJoined && !w.rejoinRequested);          // ... macOS leaves, net80211 doesn't rejoin keyless
    drain();
    cleanup(w);
}

// The X1C8 at 08:23: a roam completes, then nothing tells macOS; it leaves about a minute later.
// With the adoption, the roamed AP's beacons keep macOS on the network for as long as they come.
static void staysJoinedAfterRoam()
{
    World w;
    setup(w);
    moveAway(w);
    bgscanEnds(w);
    switchBss();
    drain();
    assert(num("roamsDone") == 1 && w.macJoined);
    for (int second = 0; second < 120; ++second) {     // two minutes of beacons (one a second here)
        beacon(w.ap[1]);
        assert(macosHappy());
    }
    assert(w.adopts == 1);
    show("macOS follows the roam for two minutes", w);
    cleanup(w);
}

// The X1C8 at 08:00:50, no roam: a weak AP deauthenticates (reason 7). macOS leaves in the event
// handler; net80211 must not then start its own keyless AUTH (refused, status 45, 14 s lost).
static void deauthNoRoam()
{
    World w;
    setup(w);
    assert(apDeauth(w.ap[0]));
    assert(!w.macJoined && !w.rejoinRequested && w.ic.ic_des_esslen == 0);
    drain();
    show("AP deauths, macOS leaves, no keyless rejoin", w);
    // A deauth while macOS still wants the network (non-WCL path): net80211 rejoins as before.
    World v;
    setup(v);
    v.macJoined = false;                                 // nobody leaves in the event handler
    assert(apDeauth(v.ap[0]) && v.rejoinRequested);
    cleanup(v);
    W = &w;
    cleanup(w);
}

// The X1C8 walk at 23:40 (v2.4.0): RSSI fell from -54 to -83 dBm, the APs sent no 802.11v request,
// and the link died by beacon loss with roams=0. The join named A's BSSID, and input.c armed the
// background scan only without one. Now a weak A starts the scan and the FT neighbour is chosen.
static void weakSignalRoams()
{
    World w;
    setup(w);
    moveAway(w);
    fr_cfg.weakRoam = false;                             // v2.4.0 (or -itlnoweakroam): the walk at 23:40
    assert(!beaconArmsBgscan(w));
    fr_cfg.weakRoam = true;
    assert(beaconArmsBgscan(w) && w.ic.ic_bgscan_timeout->msec == 500);
    bgscanFires(w);
    endScan(true);
    assert(num("weakScans") == 1 && num("weakRoams") == 1 && num("roams") == 1 && num("btmRequests") == 0);
    assert(w.switchArmed && w.ap[0].deauths == 0);
    switchBss();
    drain();
    beacon(w.ap[1]);
    assert(num("roamsDone") == 1 && IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid));
    assert(macosHappy() && w.ap[1].ftAuths == 1 && w.ap[1].assocs == 0 && field("trail") == "51,60,42,65,23");
    assert(!beaconArmsBgscan(w));                         // B is strong: no more scans
    show("weak signal, no 802.11v -> FT roam", w);
    // The X1C8 at 08:43:46: a scan B's weak signal started ends with B good again. choose_bss offers only
    // A, the BSSID macOS named; going back there (out of range on the walk) lost the link. Stay on B.
    setRssi(w, 1, 50);
    setRssi(w, 0, 65);
    bgscanEnds(w);
    assert(num("roams") == 1 && num("weakScans") == 1 && !w.switchArmed && w.ic.ic_bgscan_fail == 1);
    assert(IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid) && w.ic.ic_state == IEEE80211_S_RUN);
    show("signal back during the scan: no return to the named AP", w);
    // Walking back: B weak, A only 4 dB stronger. A is the BSSID macOS named, but that is no reason to
    // go back; under the 8 dB margin the station stays (and the next scan waits longer).
    setRssi(w, 1, 20);
    setRssi(w, 0, 24);
    assert(beaconArmsBgscan(w));
    bgscanFires(w);
    endScan(true);
    assert(num("weakScans") == 2 && num("weakRoams") == 1 && num("roams") == 1 && !w.switchArmed);
    assert(w.ic.ic_bgscan_fail == 2 && IEEE80211_ADDR_EQ(w.ic.ic_bss->ni_bssid, w.ap[1].bssid));
    // A clearly stronger: back to A by FT, the same R0.
    setRssi(w, 0, 60);
    assert(beaconArmsBgscan(w) && w.ic.ic_bgscan_timeout->msec == 1500);   // two scans found nothing
    bgscanFires(w);
    endScan(true);
    switchBss();
    drain();
    beacon(w.ap[0]);
    assert(num("weakRoams") == 2 && num("roamsDone") == 2 && w.ic.ic_bgscan_fail == 0 && macosHappy());
    assert(w.ap[0].ftAuths == 1 && w.ap[0].assocs == 1);
    show("... and back when the first AP is 8 dB better", w);
    cleanup(w);
}

// Weak, and no other AP is better: the station stays, and the scans back off to at most about 10 s
// apart (net80211 alone lets them grow to 3 minutes, too slow for a walk).
static void weakNothingBetter()
{
    World w;
    setup(w);
    setRssi(w, 0, 20);                                   // A -80 dBm
    setRssi(w, 1, 15);                                   // B -85 dBm, under the -75 floor too
    for (int scan = 1; scan <= 3; ++scan) {
        assert(beaconArmsBgscan(w) && w.ic.ic_bgscan_timeout->msec == 500 * scan);
        bgscanFires(w);
        endScan(true);
        assert(num("weakScans") == unsigned(scan) && num("weakRoams") == 0 && num("roams") == 0);
        assert(!w.switchArmed && w.ic.ic_bgscan_fail == scan && w.ic.ic_state == IEEE80211_S_RUN);
    }
    w.ic.ic_bgscan_fail = 300;
    assert(beaconArmsBgscan(w) && w.ic.ic_bgscan_fail == 10 && w.ic.ic_bgscan_timeout->msec == 5500);
    // -itlnoweakroam: never started here.
    fr_cfg.weakRoam = false;
    assert(!beaconArmsBgscan(w));
    fr_cfg.weakRoam = true;
    // No BSSID named (not a macOS join): input.c arms it as before, fastroam.c leaves it alone.
    w.ic.ic_flags &= ~IEEE80211_F_DESBSSID;
    assert(!beaconArmsBgscan(w));
    w.ic.ic_flags |= IEEE80211_F_DESBSSID;
    // Not an FT session (a plain PSK join): left alone too.
    w.ic.ic_bss->ni_rsnakms = IEEE80211_AKM_PSK;
    assert(!beaconArmsBgscan(w));
    show("weak, nothing better: stays, scans <= ~10 s apart", w);
    cleanup(w);
}

// chooseWeakRoamTarget on its own: the margin, the floor, the current AP never chosen.
static void weakTargetRule()
{
    Bss b[3];
    const uint8_t cur[6] = {1, 1, 1, 1, 1, 1};
    memcpy(b[0].bssid, cur, 6); b[0].rssi = -40;
    b[1].bssid[0] = 2; b[1].rssi = -71;
    b[2].bssid[0] = 3; b[2].rssi = -74;
    assert(chooseWeakRoamTarget(b, 3, cur, -80) == 1);   // -71 is 9 dB better
    assert(chooseWeakRoamTarget(b, 3, cur, -78) == -1);  // -71 is only 7 dB better
    b[1].rssi = -60;
    assert(chooseWeakRoamTarget(b, 3, cur, -78) == 1);
    b[1].rssi = -77; b[2].rssi = -76;
    assert(chooseWeakRoamTarget(b, 3, cur, -95) == -1);  // 18 dB better but under -75
    assert(chooseWeakRoamTarget(b, 1, cur, -95) == -1);
    printf("  weak-signal target: 8 dB margin, -75 dBm floor, never the current AP\n");
}

// fr_load_config's rule (docs/BOOT-FLAGS.md, as AirDrop's flags): the tested set on by default, each
// part's own flag still read, -itlno<part> and -itlfastroamoff off, -itlfastroamnodefaults the old rule.
static void bootArgs()
{
    struct Case { std::vector<const char *> args; bool ft, rrm, wnm, ft8021x, forced; const char *rule; };
    // -itlnoweakroam turns off the weak-signal scan only; it follows FT otherwise.
    struct Weak { std::vector<const char *> args; bool weakRoam; };
    const Weak weak[] = {
        {{}, true}, {{"-itlnoweakroam"}, false}, {{"-itlnoft"}, false}, {{"-itlfastroamoff"}, false},
        {{"-itlfastroamnodefaults"}, false}, {{"-itlfastroamnodefaults", "-itlft"}, true},
        {{"-itlfastroamnodefaults", "-itlft", "-itlnoweakroam"}, false},
    };
    for (const Weak &c : weak) {
        std::vector<const char *> args = c.args;
        args.push_back(nullptr);
        gBootArgs = args.data();
        fr_cfg = {};
        fr_load_config();
        assert(fr_cfg.weakRoam == c.weakRoam);
    }
    const Case cases[] = {
        {{}, true, true, true, false, false, "defaults"},
        {{"-itlfastroam"}, true, true, true, false, false, "defaults"},
        {{"-itlft", "-itlrrm", "-itlwnm"}, true, true, true, false, false, "defaults"},
        {{"-itlft8021x"}, true, true, true, true, false, "defaults"},
        {{"-itlnoft", "-itlft8021x"}, false, true, true, false, false, "defaults"},
        {{"-itlnoft", "-itlft"}, false, true, true, false, false, "defaults"},
        {{"-itlnorrm"}, true, false, true, false, false, "defaults"},
        {{"-itlnownm", "-itlwnm"}, true, true, false, false, false, "defaults"},
        {{"-itlfastroamoff"}, false, false, false, false, false, "off"},
        {{"-itlfastroamoff", "-itlfastroam", "-itlft8021x"}, false, false, false, false, false, "off"},
        {{"-itlfastroamnodefaults"}, false, false, false, false, false, "nodefaults"},
        {{"-itlfastroamnodefaults", "-itlfastroam"}, true, true, true, true, false, "nodefaults"},
        {{"-itlfastroamnodefaults", "-itlft"}, true, false, false, true, false, "nodefaults"},
        {{"-itlfastroamnodefaults", "-itlft", "-itlft8021x"}, true, false, false, true, true, "nodefaults"},
        {{"-itlfastroamnodefaults", "-itlft8021x"}, false, false, false, false, false, "nodefaults"},
        {{"-itlfastroamnodefaults", "-itlrrm", "-itlnorrm"}, false, false, false, false, false, "nodefaults"},
    };
    for (const Case &c : cases) {
        std::vector<const char *> args = c.args;
        args.push_back(nullptr);
        gBootArgs = args.data();
        fr_cfg = {};
        fr_load_config();
        assert(fr_cfg.ft == c.ft && fr_cfg.rrm == c.rrm && fr_cfg.wnm == c.wnm);
        assert(fr_cfg.ft8021x == c.ft8021x && fr_cfg.ft8021xForced == c.forced);
        assert(!strcmp(fr_cfg.rule, c.rule));
    }
    gBootArgs = nullptr;
    fr_cfg = {};
    printf("  boot-args: %zu combinations follow the default/off/nodefaults rule\n", sizeof(cases) / sizeof(cases[0]));
}

int main(int argc, char **argv)
{
    gVerbose = argc > 1 && !strcmp(argv[1], "-v");
    for (int i = 0; i < 32; ++i) kPsk[i] = uint8_t(0xa5 ^ (i * 13));
    printf("fastroam_roam_sim: the driver's ieee80211_fastroam.c through a modelled roam\n");
    bootArgs();
    clean(false);
    clean(true);
    cardFailsAuth();
    scanOvertakesAuth();
    apSilent();
    reassocRefused();
    refusalFromElsewhere();
    ftOffersBtm();
    btmWithoutFt();
    btmUnfitTargets();
    btmSignalRule();
    btmRejectAfterRoam();
    switchNeverFires();
    fallbackAfterSwitch();
    bgscanClearedFirst();
    oldApDeauths();
    staysJoinedAfterRoam();
    deauthNoRoam();
    weakTargetRule();
    weakSignalRoams();
    weakNothingBetter();
    printf("fastroam_roam_sim: ok\n");
    return 0;
}
