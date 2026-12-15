/*
 * WPA3-Enterprise 192-bit mode (802.1X Suite-B, AKM 00-0F-AC:12) for WCL joins:
 * docs/WPA2-ENTERPRISE-PLAN.md G10.
 *
 * - GCMP-256 (802.11-2020 12.5.5) and BIP-GMAC-256 (12.5.4) in software: iwx offloads only
 *   CCMP and hands every other cipher to net80211 (iwx_set_key, iwx_tx, iwx_rx_hwdecrypt);
 * - the RSN element, BSS match and parameter choice for AKM 12, GCMP-256 and BIP-GMAC-256;
 * - the 4-way and group key handshakes for AKM 12 (12.7.6, 12.7.7): SHA-384, a 48-byte PMK,
 *   KCK 24, KEK 32, TK 32 and a 24-byte MIC. They have their own handler so that the shared
 *   16-byte structures (struct ieee80211_eapol_key, ieee80211_ptk, ieee80211_pmk) and the code
 *   of every other join stay as they were.
 *
 * Nothing here runs unless ieee80211_suiteb_configure turned a Suite-B join on; the hooks in
 * ieee80211_suiteb.h call in only then. The math is in include/SuiteB.hpp, which
 * tests/suiteb_crypto.cpp checks against the IEEE 802.11 and NIST vectors.
 */
#ifdef AIRPORT_WCL

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/malloc.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/errno.h>
#include <sys/endian.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <sys/_arc4random.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>

#include <crypto/aes.h>
#include <crypto/sha2.h>
#include <crypto/key_wrap.h>

#include <SuiteB.hpp>
#include <EAPOLMsg1Stash.hpp>

int ieee80211_must_update_group_key(struct ieee80211_key *, const uint8_t *, int);
mbuf_t ieee80211_get_eapol_key(int, int, u_int);

int ieee80211_suiteb_active;

namespace {

struct KernelAes {
    AES_CTX *ctx;
    void operator()(const uint8_t in[16], uint8_t out[16]) const { AES_Encrypt(ctx, in, out); }
};

struct KernelSha384 {
    typedef SHA2_CTX Ctx;
    static void init(Ctx &c) { SHA384Init(&c); }
    static void update(Ctx &c, const uint8_t *p, size_t n) { SHA384Update(&c, p, n); }
    static void final(Ctx &c, uint8_t out[48]) { SHA384Final(out, &c); }
};

/* The software key context of a GCMP-256 or BIP-GMAC-256 key. */
struct SuiteBKey {
    AES_CTX aes;
};

/*
 * The handshake state of the one Suite-B association (one interface per kext, as the G5 stash).
 * The replay counter, nonces and supplicant state live in the node as for every RSN join.
 */
struct SuiteBState {
    uint8_t pmk[SuiteB::kPmkLen];
    uint8_t pmkBssid[IEEE80211_ADDR_LEN];
    bool pmkValid;
    uint8_t ptk[SuiteB::kPtkLen];
    bool ptkValid;
};

SuiteBState suiteb;
ItlEAPOL::Msg1Stash suitebStash;

uint32_t
uptimeMs(void)
{
    uint64_t abstime, ns;

    clock_get_uptime(&abstime);
    absolutetime_to_nanoseconds(abstime, &ns);
    return (uint32_t)(ns / 1000000);
}

const uint8_t *kck(const uint8_t *ptk) { return ptk; }
const uint8_t *kek(const uint8_t *ptk) { return ptk + SuiteB::kKckLen; }
const uint8_t *tk(const uint8_t *ptk) { return ptk + SuiteB::kKckLen + SuiteB::kKekLen; }

}  // namespace

/* ---- RSN element, BSS match, parameter choice ---- */

enum ieee80211_cipher
ieee80211_suiteb_parse_cipher(const u_int8_t selector[4])
{
    if (!ieee80211_suiteb_active || memcmp(selector, IEEE80211_OUI, 3) != 0)
        return IEEE80211_CIPHER_NONE;
    if (selector[3] == SuiteB::kSuiteGcmp256)
        return IEEE80211_CIPHER_GCMP_256;
    if (selector[3] == SuiteB::kSuiteBipGmac256)
        return IEEE80211_CIPHER_BIP_GMAC_256;
    return IEEE80211_CIPHER_NONE;
}

enum ieee80211_akm
ieee80211_suiteb_parse_akm(const u_int8_t selector[4])
{
    if (ieee80211_suiteb_active && memcmp(selector, IEEE80211_OUI, 3) == 0 &&
        selector[3] == SuiteB::kAkmSuiteB192)
        return IEEE80211_AKM_8021X_SUITEB_192;
    return IEEE80211_AKM_NONE;
}

/* What ieee80211_match_bss checks for RSN, for a Suite-B join: all of it is mandatory. */
int
ieee80211_suiteb_match(struct ieee80211com *ic, const struct ieee80211_node *ni)
{
    if (!(ic->ic_flags & IEEE80211_F_RSNON) ||
        !(ni->ni_rsnprotos & IEEE80211_PROTO_RSN) ||
        !(ni->ni_rsnakms & IEEE80211_AKM_8021X_SUITEB_192) ||
        ni->ni_rsngroupcipher != IEEE80211_CIPHER_GCMP_256 ||
        !(ni->ni_rsnciphers & IEEE80211_CIPHER_GCMP_256) ||
        !(ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC) ||
        ni->ni_rsngroupmgmtcipher != IEEE80211_CIPHER_BIP_GMAC_256 ||
        !(ic->ic_caps & IEEE80211_C_MFP))
        return IEEE80211_NODE_ASSOCFAIL_WPA_PROTO;
    return 0;
}

void
ieee80211_suiteb_choose(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    ni->ni_rsnprotos = IEEE80211_PROTO_RSN;
    ni->ni_rsnakms = IEEE80211_AKM_8021X_SUITEB_192;
    ni->ni_rsnciphers = IEEE80211_CIPHER_GCMP_256;
    ni->ni_rsncipher = IEEE80211_CIPHER_GCMP_256;
    /* No PMKSA caching in v1: every association runs EAP and gets a fresh PMK. */
    ni->ni_flags &= ~IEEE80211_NODE_PMKID;
    ni->ni_flags |= IEEE80211_NODE_MFP;
}

u_int8_t *
ieee80211_suiteb_add_rsn_body(u_int8_t *frm, struct ieee80211com *ic,
    const struct ieee80211_node *ni)
{
    const uint16_t replay = ni->ni_rsncaps &
        (IEEE80211_RSNCAP_PTKSA_RCNT_MASK | IEEE80211_RSNCAP_GTKSA_RCNT_MASK);
    const bool pbac = (ic->ic_caps & IEEE80211_C_MFP) && (ni->ni_rsncaps & IEEE80211_RSNCAP_PBAC);
    return frm + SuiteB::rsnBody(frm, replay, pbac);
}

/* ---- Keys ---- */

int
ieee80211_suiteb_is_cipher(enum ieee80211_cipher cipher)
{
    return cipher == IEEE80211_CIPHER_GCMP_256 || cipher == IEEE80211_CIPHER_BIP_GMAC_256;
}

int
ieee80211_suiteb_keylen(enum ieee80211_cipher cipher)
{
    return ieee80211_suiteb_is_cipher(cipher) ? 32 : 0;
}

int
ieee80211_suiteb_set_key(struct ieee80211com *ic, struct ieee80211_key *k)
{
    if (!ieee80211_suiteb_is_cipher(k->k_cipher) || k->k_len != 32)
        return EINVAL;
    SuiteBKey *ctx = (SuiteBKey *)malloc(sizeof(*ctx), 0, 0);
    if (ctx == NULL)
        return ENOMEM;
    AES_Setkey(&ctx->aes, k->k_key, 32);
    k->k_priv = ctx;
    return 0;
}

void
ieee80211_suiteb_delete_key(struct ieee80211com *ic, struct ieee80211_key *k)
{
    if (!ieee80211_suiteb_is_cipher(k->k_cipher))
        return;
    if (k->k_priv != NULL) {
        explicit_bzero(k->k_priv, sizeof(SuiteBKey));
        free(k->k_priv);
    }
    k->k_priv = NULL;
}

/* ---- GCMP-256 (as ieee80211_crypto_ccmp.c walks the mbuf chain) ---- */

static mbuf_t
ieee80211_gcmp_encrypt(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_key *k)
{
    SuiteBKey *ctx = (SuiteBKey *)k->k_priv;
    const struct ieee80211_frame *wh;
    u_int8_t aad[30], nonce[12], mic[SuiteB::kGcmpMicLen];
    mbuf_t n0 = NULL, m, n, temp;
    size_t hdrlen, left, moff, noff, len;
    size_t aadlen;

    if (ctx == NULL)
        goto nospace;
    mbuf_get(MBUF_DONTWAIT, mbuf_type(m0), &n0);
    if (n0 == NULL)
        goto nospace;
    if (m_dup_pkthdr(n0, m0, MBUF_DONTWAIT))
        goto nospace;
    mbuf_pkthdr_setlen(n0, mbuf_pkthdr_len(n0) + IEEE80211_GCMP_HDRLEN);
    mbuf_setlen(n0, mbuf_get_mhlen());
    if (mbuf_pkthdr_len(n0) >= mbuf_get_minclsize() - IEEE80211_GCMP_MICLEN) {
        mbuf_mclget(MBUF_DONTWAIT, mbuf_type(n0), &n0);
        if (mbuf_flags(n0) & MBUF_EXT)
            mbuf_setlen(n0, MCLBYTES);
    }
    if (mbuf_len(n0) > mbuf_pkthdr_len(n0))
        mbuf_setlen(n0, mbuf_pkthdr_len(n0));

    /* copy 802.11 header (the Protected bit is already set) */
    wh = mtod(m0, struct ieee80211_frame *);
    hdrlen = ieee80211_get_hdrlen(wh);
    memcpy(mtod(n0, caddr_t), wh, hdrlen);

    k->k_tsc++;    /* increment the 48-bit PN */
    SuiteB::gcmpHeader(k->k_tsc, k->k_id, mtod(n0, u_int8_t *) + hdrlen);
    aadlen = SuiteB::gcmpAad((const uint8_t *)wh, aad);
    SuiteB::gcmpNonce((const uint8_t *)wh, k->k_tsc, nonce);

    {
        KernelAes aes = { &ctx->aes };
        SuiteB::Gcm<KernelAes> gcm(aes, nonce, aad, aadlen);

        m = m0;
        n = n0;
        moff = hdrlen;
        noff = hdrlen + IEEE80211_GCMP_HDRLEN;
        left = mbuf_pkthdr_len(m0) - moff;
        while (left > 0) {
            if (moff == mbuf_len(m)) {
                m = mbuf_next(m);
                moff = 0;
            }
            if (noff == mbuf_len(n)) {
                temp = NULL;
                mbuf_get(MBUF_DONTWAIT, mbuf_type(n), &temp);
                if (temp == NULL)
                    goto nospace;
                mbuf_setnext(n, temp);
                n = mbuf_next(n);
                mbuf_setlen(n, mbuf_get_mlen());
                if (left >= mbuf_get_minclsize() - IEEE80211_GCMP_MICLEN) {
                    mbuf_mclget(MBUF_DONTWAIT, mbuf_type(n), &n);
                    if (mbuf_flags(n) & MBUF_EXT)
                        mbuf_setlen(n, MCLBYTES);
                }
                if (mbuf_len(n) > left)
                    mbuf_setlen(n, left);
                noff = 0;
            }
            len = min(mbuf_len(m) - moff, mbuf_len(n) - noff);
            gcm.crypt(mtod(m, u_int8_t *) + moff, mtod(n, u_int8_t *) + noff, len, true);
            moff += len;
            noff += len;
            left -= len;
        }
        gcm.tag(mic);
    }

    /* reserve trailing space for the MIC */
    if (mbuf_trailingspace(n) < IEEE80211_GCMP_MICLEN) {
        temp = NULL;
        mbuf_get(MBUF_DONTWAIT, mbuf_type(n), &temp);
        if (temp == NULL)
            goto nospace;
        mbuf_setnext(n, temp);
        n = mbuf_next(n);
        mbuf_setlen(n, 0);
    }
    memcpy(mtod(n, u_int8_t *) + mbuf_len(n), mic, IEEE80211_GCMP_MICLEN);
    mbuf_setlen(n, mbuf_len(n) + IEEE80211_GCMP_MICLEN);
    mbuf_pkthdr_setlen(n0, mbuf_pkthdr_len(n0) + IEEE80211_GCMP_MICLEN);

    mbuf_freem(m0);
    return n0;
nospace:
    ic->ic_stats.is_tx_nombuf++;
    mbuf_freem(m0);
    if (n0 != NULL)
        mbuf_freem(n0);
    return NULL;
}

static mbuf_t
ieee80211_gcmp_decrypt(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_key *k)
{
    SuiteBKey *ctx = (SuiteBKey *)k->k_priv;
    struct ieee80211_frame *wh;
    u_int64_t pn, *prsc;
    u_int8_t aad[30], nonce[12], mic[SuiteB::kGcmpMicLen], mic0[SuiteB::kGcmpMicLen];
    mbuf_t n0 = NULL, m, n, temp;
    size_t hdrlen, left, moff, noff, len;
    size_t aadlen;

    wh = mtod(m0, struct ieee80211_frame *);
    hdrlen = ieee80211_get_hdrlen(wh);
    if (ctx == NULL || mbuf_len(m0) < hdrlen + IEEE80211_GCMP_HDRLEN ||
        mbuf_pkthdr_len(m0) < hdrlen + IEEE80211_GCMP_HDRLEN + IEEE80211_GCMP_MICLEN) {
        mbuf_freem(m0);
        return NULL;
    }
    if (!SuiteB::gcmpPn((const uint8_t *)wh + hdrlen, pn)) {
        mbuf_freem(m0);
        return NULL;
    }
    /* last seen PN for this frame type/priority, as ieee80211_ccmp_get_pn picks it */
    if ((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_DATA) {
        u_int8_t tid = ieee80211_has_qos(wh) ? ieee80211_get_qos(wh) & IEEE80211_QOS_TID : 0;
        prsc = &k->k_rsc[tid];
    } else
        prsc = &k->k_mgmt_rsc;
    if (pn <= *prsc) {
        ic->ic_stats.is_ccmp_replays++;
        mbuf_freem(m0);
        return NULL;
    }

    mbuf_get(MBUF_DONTWAIT, mbuf_type(m0), &n0);
    if (n0 == NULL)
        goto nospace;
    if (m_dup_pkthdr(n0, m0, MBUF_DONTWAIT))
        goto nospace;
    mbuf_pkthdr_setlen(n0, mbuf_pkthdr_len(n0) - (IEEE80211_GCMP_HDRLEN + IEEE80211_GCMP_MICLEN));
    mbuf_setlen(n0, mbuf_get_mhlen());
    if (mbuf_pkthdr_len(n0) >= mbuf_get_minclsize()) {
        mbuf_mclget(MBUF_DONTWAIT, mbuf_type(n0), &n0);
        if (mbuf_flags(n0) & MBUF_EXT)
            mbuf_setlen(n0, MCLBYTES);
    }
    if (mbuf_len(n0) > mbuf_pkthdr_len(n0))
        mbuf_setlen(n0, mbuf_pkthdr_len(n0));

    /* AAD and nonce from the received header, then copy it without the Protected bit */
    aadlen = SuiteB::gcmpAad((const uint8_t *)wh, aad);
    SuiteB::gcmpNonce((const uint8_t *)wh, pn, nonce);
    memcpy(mtod(n0, caddr_t), wh, hdrlen);
    mtod(n0, struct ieee80211_frame *)->i_fc[1] &= ~IEEE80211_FC1_PROTECTED;

    {
        KernelAes aes = { &ctx->aes };
        SuiteB::Gcm<KernelAes> gcm(aes, nonce, aad, aadlen);

        m = m0;
        n = n0;
        moff = hdrlen + IEEE80211_GCMP_HDRLEN;
        noff = hdrlen;
        left = mbuf_pkthdr_len(n0) - noff;
        while (left > 0) {
            if (moff == mbuf_len(m)) {
                m = mbuf_next(m);
                moff = 0;
            }
            if (noff == mbuf_len(n)) {
                temp = NULL;
                mbuf_get(MBUF_DONTWAIT, mbuf_type(n), &temp);
                if (temp == NULL)
                    goto nospace;
                mbuf_setnext(n, temp);
                n = mbuf_next(n);
                mbuf_setlen(n, mbuf_get_mlen());
                if (left >= mbuf_get_minclsize()) {
                    mbuf_mclget(MBUF_DONTWAIT, mbuf_type(n), &n);
                    if (mbuf_flags(n) & MBUF_EXT)
                        mbuf_setlen(n, MCLBYTES);
                }
                if (mbuf_len(n) > left)
                    mbuf_setlen(n, left);
                noff = 0;
            }
            len = min(mbuf_len(m) - moff, mbuf_len(n) - noff);
            gcm.crypt(mtod(m, u_int8_t *) + moff, mtod(n, u_int8_t *) + noff, len, false);
            moff += len;
            noff += len;
            left -= len;
        }
        gcm.tag(mic);
    }

    /* check that it matches the MIC in the received frame */
    mbuf_copydata(m, moff, IEEE80211_GCMP_MICLEN, mic0);
    if (timingsafe_bcmp(mic0, mic, IEEE80211_GCMP_MICLEN) != 0) {
        ic->ic_stats.is_ccmp_dec_errs++;
        mbuf_freem(m0);
        mbuf_freem(n0);
        return NULL;
    }
    /* update last seen packet number (MIC is validated) */
    *prsc = pn;

    mbuf_freem(m0);
    return n0;
nospace:
    ic->ic_stats.is_rx_nombuf++;
    mbuf_freem(m0);
    if (n0 != NULL)
        mbuf_freem(n0);
    return NULL;
}

/* ---- BIP-GMAC-256 (as ieee80211_crypto_bip.c; management frames are contiguous) ---- */

static void
ieee80211_bip_gmac_mic(SuiteBKey *ctx, const u_int8_t *frame, size_t length, u_int64_t ipn,
    u_int8_t mic[16])
{
    u_int8_t aad[20], nonce[12];
    KernelAes aes = { &ctx->aes };

    SuiteB::bipAad(frame, aad);
    SuiteB::bipGmacNonce(frame, ipn, nonce);
    SuiteB::Gmac<KernelAes> gmac(aes, nonce);
    gmac.update(aad, sizeof(aad));
    gmac.update(frame + sizeof(struct ieee80211_frame), length - sizeof(struct ieee80211_frame));
    gmac.tag(mic);
}

static mbuf_t
ieee80211_bip_gmac_encap(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_key *k)
{
    SuiteBKey *ctx = (SuiteBKey *)k->k_priv;
    struct ieee80211_frame *wh;
    u_int8_t *mmie, mic[16];

    wh = mtod(m0, struct ieee80211_frame *);
    if (ctx == NULL || mbuf_next(m0) != NULL ||
        mbuf_trailingspace(m0) < (int)SuiteB::kMmieLen ||
        (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) != IEEE80211_FC0_TYPE_MGT) {
        ic->ic_stats.is_tx_nombuf++;
        mbuf_freem(m0);
        return NULL;
    }
    /* clear Protected bit from group management frames */
    wh->i_fc[1] &= ~IEEE80211_FC1_PROTECTED;

    k->k_tsc++;
    mmie = mtod(m0, u_int8_t *) + mbuf_len(m0);
    mmie[0] = IEEE80211_ELEMID_MMIE;
    mmie[1] = SuiteB::kMmieLen - 2;
    LE_WRITE_2(&mmie[2], k->k_id);
    LE_WRITE_6(&mmie[4], k->k_tsc);
    memset(&mmie[10], 0, 16);
    mbuf_setlen(m0, mbuf_len(m0) + SuiteB::kMmieLen);
    mbuf_pkthdr_setlen(m0, mbuf_pkthdr_len(m0) + SuiteB::kMmieLen);

    ieee80211_bip_gmac_mic(ctx, mtod(m0, u_int8_t *), mbuf_len(m0), k->k_tsc, mic);
    memcpy(&mmie[10], mic, 16);
    return m0;
}

static mbuf_t
ieee80211_bip_gmac_decap(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_key *k)
{
    SuiteBKey *ctx = (SuiteBKey *)k->k_priv;
    u_int8_t *frame, *mmie, mic[16], mic0[16];
    u_int64_t ipn;

    /* ieee80211_suiteb_get_igtk checked the length and the MMIE */
    frame = mtod(m0, u_int8_t *);
    if (ctx == NULL || mbuf_len(m0) < sizeof(struct ieee80211_frame) + SuiteB::kMmieLen) {
        mbuf_freem(m0);
        return NULL;
    }
    mmie = frame + mbuf_len(m0) - SuiteB::kMmieLen;
    ipn = LE_READ_6(&mmie[4]);
    if (ipn <= k->k_mgmt_rsc) {
        ic->ic_stats.is_cmac_replays++;
        mbuf_freem(m0);
        return NULL;
    }
    memcpy(mic0, &mmie[10], 16);
    memset(&mmie[10], 0, 16);
    ieee80211_bip_gmac_mic(ctx, frame, mbuf_len(m0), ipn, mic);
    if (timingsafe_bcmp(mic, mic0, 16) != 0) {
        ic->ic_stats.is_cmac_icv_errs++;
        mbuf_freem(m0);
        return NULL;
    }
    mbuf_adj(m0, -(int)SuiteB::kMmieLen);
    k->k_mgmt_rsc = ipn;
    return m0;
}

mbuf_t
ieee80211_suiteb_encrypt(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_key *k)
{
    if (k->k_cipher == IEEE80211_CIPHER_GCMP_256)
        return ieee80211_gcmp_encrypt(ic, m0, k);
    return ieee80211_bip_gmac_encap(ic, m0, k);
}

mbuf_t
ieee80211_suiteb_decrypt(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_key *k)
{
    if (k->k_cipher == IEEE80211_CIPHER_GCMP_256)
        return ieee80211_gcmp_decrypt(ic, m0, k);
    return ieee80211_bip_gmac_decap(ic, m0, k);
}

/* The IGTK of a group-addressed management frame: its MMIE is 26 bytes for BIP-GMAC-256. */
struct ieee80211_key *
ieee80211_suiteb_get_igtk(struct ieee80211com *ic, mbuf_t m)
{
    const u_int8_t *frame = mtod(m, const u_int8_t *), *mmie;
    u_int16_t kid;

    if (mbuf_len(m) < sizeof(struct ieee80211_frame) + SuiteB::kMmieLen)
        return NULL;
    mmie = frame + mbuf_len(m) - SuiteB::kMmieLen;
    if (mmie[0] != IEEE80211_ELEMID_MMIE || mmie[1] != SuiteB::kMmieLen - 2)
        return NULL;
    kid = LE_READ_2(&mmie[2]);
    if (kid != 4 && kid != 5)
        return NULL;
    struct ieee80211_key *k = &ic->ic_nw_keys[kid];
    return k->k_cipher == IEEE80211_CIPHER_BIP_GMAC_256 ? k : NULL;
}

/* ---- The 4-way and group key handshakes for AKM 12 ---- */

/*
 * Send a supplicant frame: Message 2, Message 4 or group Message 2. keyData is the plain Key
 * Data (only Message 2 has one: our RSN element); kckBytes signs it.
 */
static int
ieee80211_suiteb_send(struct ieee80211com *ic, struct ieee80211_node *ni, u_int16_t info,
    const u_int8_t replay[8], const u_int8_t *nonce, const u_int8_t *keyData,
    u_int16_t keyDataLength, const u_int8_t *kckBytes)
{
    struct _ifnet *ifp = &ic->ic_if;
    struct ether_header *eh;
    mbuf_t m;
    size_t length;
    int error;

    /* ieee80211_get_eapol_key reserves the 99-byte standard header; ours is 8 longer */
    m = ieee80211_get_eapol_key(MBUF_DONTWAIT, MT_DATA,
        SuiteB::kHeaderLen - sizeof(struct ieee80211_eapol_key) + keyDataLength);
    if (m == NULL)
        return ENOMEM;
    length = SuiteB::buildFrame(mtod(m, u_int8_t *), info, replay, nonce, keyData, keyDataLength);
    SuiteB::frameMic<KernelSha384>(kckBytes, mtod(m, u_int8_t *), length,
        mtod(m, u_int8_t *) + SuiteB::kOffMic);
    mbuf_pkthdr_setlen(m, length);
    mbuf_setlen(m, length);

    mbuf_prepend(&m, sizeof(struct ether_header), MBUF_DONTWAIT);
    if (m == NULL)
        return ENOMEM;
    eh = mtod(m, struct ether_header *);
    eh->ether_type = htons(ETHERTYPE_PAE);
    IEEE80211_ADDR_COPY(eh->ether_shost, ic->ic_myaddr);
    IEEE80211_ADDR_COPY(eh->ether_dhost, ni->ni_macaddr);

    error = ifq_enqueue(&ifp->if_snd, m);
    if (error) {
        XYLog("%s: enqueue failed\n", __FUNCTION__);
        return error;
    }
    (*ifp->if_start)(ifp);
    return 0;
}

/* Unwrap Key Data with the KEK (AES-256 key wrap, 12.7.2 j). Returns its length, or -1. */
static int
ieee80211_suiteb_unwrap(const u_int8_t *ptk, const u_int8_t *wrapped, size_t length,
    u_int8_t *out, size_t outSize)
{
    aes_key_wrap_ctx ctx;
    int error;

    if (length < 16 || (length % 8) != 0 || length - 8 > outSize)
        return -1;
    aes_key_wrap_set_key(&ctx, kek(ptk), SuiteB::kKekLen);
    error = aes_key_unwrap(&ctx, wrapped, out, (length - 8) / 8);
    explicit_bzero(&ctx, sizeof(ctx));
    return error ? -1 : (int)(length - 8);
}

static void
ieee80211_suiteb_deauth(struct ieee80211com *ic, struct ieee80211_node *ni, u_int16_t reason)
{
    IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH, reason);
    ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
}

static void
ieee80211_suiteb_msg1(struct ieee80211com *ic, const u_int8_t *frame, size_t length,
    struct ieee80211_node *ni)
{
    u_int8_t tptk[SuiteB::kPtkLen], rsn[2 + IEEE80211_RSNIE_MAXLEN];
    u_int8_t *end;

    if (ni->ni_rsn_supp_state == RSNA_SUPP_INITIALIZE)
        return;
    if (ni->ni_replaycnt_ok && SuiteB::read64be(frame + SuiteB::kOffReplay) <= ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    if (!suiteb.pmkValid || !IEEE80211_ADDR_EQ(suiteb.pmkBssid, ni->ni_macaddr)) {
        /* The PMK comes after EAP-Success through eapolclient and airportd (G5). */
        if (suitebStash.stash(frame, (uint16_t)length, ni->ni_macaddr, uptimeMs()))
            XYLog("%s: Message 1 kept until the PMK arrives\n", __FUNCTION__);
        return;
    }
    ni->ni_flags |= IEEE80211_NODE_PMK;
    memcpy(ni->ni_nonce, frame + SuiteB::kOffNonce, EAPOL_KEY_NONCE_LEN);
    arc4random_buf(ic->ic_nonce, EAPOL_KEY_NONCE_LEN);
    SuiteB::derivePtk<KernelSha384>(suiteb.pmk, ni->ni_macaddr, ic->ic_myaddr, ni->ni_nonce,
        ic->ic_nonce, tptk);
    ni->ni_flags |= IEEE80211_NODE_RSN_NEW_PTK;
    ni->ni_rsn_supp_state = RSNA_SUPP_PTKNEGOTIATING;

    end = ieee80211_add_rsn(rsn, ic, ni);
    XYLog("%s: answering Message 1 of the Suite-B 4-way handshake\n", __FUNCTION__);
    (void)ieee80211_suiteb_send(ic, ni, EAPOL_KEY_PAIRWISE | EAPOL_KEY_KEYMIC,
        frame + SuiteB::kOffReplay, ic->ic_nonce, rsn, (u_int16_t)(end - rsn), kck(tptk));
    explicit_bzero(tptk, sizeof(tptk));
}

/* Install a GTK KDE (GCMP-256) or an IGTK KDE (BIP-GMAC-256). Returns a deauth reason or 0. */
static u_int16_t
ieee80211_suiteb_install_group(struct ieee80211com *ic, struct ieee80211_node *ni,
    const u_int8_t *gtk, const u_int8_t *igtk, const u_int8_t rsc[8], int *deferlink)
{
    struct ieee80211_key *k;

    if (gtk[1] != SuiteB::kGtkKdeLength)
        return IEEE80211_REASON_AUTH_LEAVE;
    u_int8_t kid = gtk[6] & 3;
    k = &ic->ic_nw_keys[kid];
    if (ieee80211_must_update_group_key(k, &gtk[8], SuiteB::kGtkLen)) {
        if (k->k_cipher != IEEE80211_CIPHER_NONE)
            (*ic->ic_delete_key)(ic, ni, k);
        memset(k, 0, sizeof(*k));
        k->k_id = kid;
        k->k_cipher = IEEE80211_CIPHER_GCMP_256;
        k->k_flags = IEEE80211_KEY_GROUP;
        if (gtk[6] & (1 << 2))
            k->k_flags |= IEEE80211_KEY_TX;
        k->k_rsc[0] = LE_READ_6(rsc);
        k->k_len = SuiteB::kGtkLen;
        memcpy(k->k_key, &gtk[8], k->k_len);
        switch ((*ic->ic_set_key)(ic, ni, k)) {
        case 0:
            break;
        case EBUSY:
            *deferlink = 1;
            break;
        default:
            return IEEE80211_REASON_AUTH_LEAVE;
        }
    }
    if (igtk[1] != SuiteB::kIgtkKdeLength)
        return IEEE80211_REASON_AUTH_LEAVE;
    u_int16_t ikid = LE_READ_2(&igtk[6]);
    if (ikid != 4 && ikid != 5)
        return IEEE80211_REASON_AUTH_LEAVE;
    k = &ic->ic_nw_keys[ikid];
    if (ieee80211_must_update_group_key(k, &igtk[14], SuiteB::kIgtkLen)) {
        if (k->k_cipher != IEEE80211_CIPHER_NONE)
            (*ic->ic_delete_key)(ic, ni, k);
        memset(k, 0, sizeof(*k));
        k->k_id = ikid;
        k->k_cipher = IEEE80211_CIPHER_BIP_GMAC_256;
        k->k_flags = IEEE80211_KEY_IGTK;
        k->k_mgmt_rsc = LE_READ_6(&igtk[8]);    /* IPN */
        k->k_len = SuiteB::kIgtkLen;
        memcpy(k->k_key, &igtk[14], k->k_len);
        switch ((*ic->ic_set_key)(ic, ni, k)) {
        case 0:
            ni->ni_flags |= IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT;
            ic->ic_igtk_kid = ikid;
            break;
        case EBUSY:
            *deferlink = 1;
            break;
        default:
            return IEEE80211_REASON_AUTH_LEAVE;
        }
    } else
        ic->ic_igtk_kid = ikid;
    return 0;
}

static void
ieee80211_suiteb_msg3(struct ieee80211com *ic, const u_int8_t *frame, size_t length,
    struct ieee80211_node *ni)
{
    u_int8_t tptk[SuiteB::kPtkLen], kd[512];
    struct ieee80211_key *k;
    u_int16_t info, reason = 0;
    int kdlen, deferlink = 0;

    if (ni->ni_rsn_supp_state != RSNA_SUPP_PTKNEGOTIATING &&
        ni->ni_rsn_supp_state != RNSA_SUPP_PTKDONE)
        return;
    if (ni->ni_replaycnt_ok && SuiteB::read64be(frame + SuiteB::kOffReplay) <= ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    if (!(ni->ni_flags & IEEE80211_NODE_PMK) || !suiteb.pmkValid)
        return;
    /* check that ANonce matches that of Message 1 */
    if (memcmp(frame + SuiteB::kOffNonce, ni->ni_nonce, EAPOL_KEY_NONCE_LEN) != 0)
        return;
    SuiteB::derivePtk<KernelSha384>(suiteb.pmk, ni->ni_macaddr, ic->ic_myaddr, ni->ni_nonce,
        ic->ic_nonce, tptk);
    if (!SuiteB::micValid<KernelSha384>(kck(tptk), frame, length)) {
        XYLog("%s: Message 3 MIC failed\n", __FUNCTION__);
        ic->ic_stats.is_rx_eapol_badmic++;
        explicit_bzero(tptk, sizeof(tptk));
        return;
    }
    memcpy(suiteb.ptk, tptk, sizeof(tptk));
    suiteb.ptkValid = true;
    explicit_bzero(tptk, sizeof(tptk));

    info = SuiteB::read16be(frame + SuiteB::kOffInfo);
    /* Key Data carries the GTK, so it must be encrypted; a pairwise key needs Install */
    if (!(info & EAPOL_KEY_ENCRYPTED) || !(info & EAPOL_KEY_INSTALL))
        return;
    kdlen = ieee80211_suiteb_unwrap(suiteb.ptk, frame + SuiteB::kHeaderLen,
        SuiteB::read16be(frame + SuiteB::kOffKeyDataLength), kd, sizeof(kd));
    if (kdlen < 0) {
        XYLog("%s: Key Data unwrap failed\n", __FUNCTION__);
        return;
    }
    SuiteB::KeyData parsed = SuiteB::parseKeyData(kd, kdlen);
    /* The RSN element must match the beacon's; GTK and IGTK are mandatory (MFP is). */
    if (parsed.rsn1 == NULL || parsed.gtk == NULL || parsed.igtk == NULL) {
        explicit_bzero(kd, sizeof(kd));
        return;
    }
    if (ni->ni_rsnie == NULL || parsed.rsn1[1] != ni->ni_rsnie[1] ||
        memcmp(parsed.rsn1, ni->ni_rsnie, 2 + parsed.rsn1[1]) != 0) {
        reason = IEEE80211_REASON_RSN_DIFFERENT_IE;
        goto deauth;
    }
    if (parsed.rsn2 != NULL) {
        struct ieee80211_rsnparams rsn;
        if (ieee80211_parse_rsn(ic, parsed.rsn2, &rsn) != 0 ||
            rsn.rsn_akms != IEEE80211_AKM_8021X_SUITEB_192 ||
            rsn.rsn_groupcipher != IEEE80211_CIPHER_GCMP_256 ||
            rsn.rsn_ciphers != IEEE80211_CIPHER_GCMP_256) {
            reason = IEEE80211_REASON_BAD_PAIRWISE_CIPHER;
            goto deauth;
        }
    }
    if (SuiteB::read16be(frame + SuiteB::kOffKeyLength) != SuiteB::kTkLen) {
        reason = IEEE80211_REASON_AUTH_LEAVE;
        goto deauth;
    }

    ni->ni_replaycnt = SuiteB::read64be(frame + SuiteB::kOffReplay);
    ni->ni_replaycnt_ok = 1;

    /* Message 4 goes out before the new pairwise key is in place, as for every RSN join. */
    ni->ni_rsn_supp_state = RNSA_SUPP_PTKDONE;
    {
        u_int8_t replay[8];
        memcpy(replay, frame + SuiteB::kOffReplay, 8);
        if (ieee80211_suiteb_send(ic, ni, EAPOL_KEY_PAIRWISE | EAPOL_KEY_KEYMIC | EAPOL_KEY_SECURE,
            replay, NULL, NULL, 0, kck(suiteb.ptk)) != 0) {
            explicit_bzero(kd, sizeof(kd));
            return;    /* ..authenticator will retry */
        }
    }

    /* A retransmitted Message 3 must not reinstall the key (and reset its PN): KRACK. */
    if (ni->ni_flags & IEEE80211_NODE_RSN_NEW_PTK) {
        k = &ni->ni_pairwise_key;
        if (k->k_cipher != IEEE80211_CIPHER_NONE)
            (*ic->ic_delete_key)(ic, ni, k);
        memset(k, 0, sizeof(*k));
        k->k_cipher = IEEE80211_CIPHER_GCMP_256;
        k->k_len = SuiteB::kTkLen;
        memcpy(k->k_key, tk(suiteb.ptk), k->k_len);
        switch ((*ic->ic_set_key)(ic, ni, k)) {
        case 0:
            break;
        case EBUSY:
            deferlink = 1;
            break;
        default:
            reason = IEEE80211_REASON_AUTH_LEAVE;
            goto deauth;
        }
        ni->ni_flags &= ~(IEEE80211_NODE_RSN_NEW_PTK | IEEE80211_NODE_TXRXPROT);
        ni->ni_flags |= IEEE80211_NODE_RXPROT;
    }
    reason = ieee80211_suiteb_install_group(ic, ni, parsed.gtk, parsed.igtk,
        frame + SuiteB::kOffRsc, &deferlink);
    if (reason)
        goto deauth;
    ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
    if (info & EAPOL_KEY_SECURE) {
        if (deferlink == 0) {
            ni->ni_port_valid = 1;
            ieee80211_set_link_state(ic, LINK_STATE_UP);
        }
        ni->ni_assoc_fail = 0;
        ic->ic_rsngroupcipher = ni->ni_rsngroupcipher;
    }
    XYLog("%s: Suite-B 4-way handshake done\n", __FUNCTION__);
deauth:
    explicit_bzero(kd, sizeof(kd));
    if (reason != 0) {
        XYLog("%s: deauthenticating, reason %d\n", __FUNCTION__, reason);
        ieee80211_suiteb_deauth(ic, ni, reason);
    }
}

static void
ieee80211_suiteb_group_msg1(struct ieee80211com *ic, const u_int8_t *frame, size_t length,
    struct ieee80211_node *ni)
{
    u_int8_t kd[512];
    u_int16_t info, reason;
    int kdlen, deferlink = 0;

    if (ni->ni_rsn_supp_state != RNSA_SUPP_PTKDONE || !suiteb.ptkValid)
        return;
    if (SuiteB::read64be(frame + SuiteB::kOffReplay) <= ni->ni_replaycnt) {
        ic->ic_stats.is_rx_eapol_replay++;
        return;
    }
    if (!SuiteB::micValid<KernelSha384>(kck(suiteb.ptk), frame, length)) {
        ic->ic_stats.is_rx_eapol_badmic++;
        return;
    }
    info = SuiteB::read16be(frame + SuiteB::kOffInfo);
    if (!(info & EAPOL_KEY_ENCRYPTED))
        return;
    kdlen = ieee80211_suiteb_unwrap(suiteb.ptk, frame + SuiteB::kHeaderLen,
        SuiteB::read16be(frame + SuiteB::kOffKeyDataLength), kd, sizeof(kd));
    if (kdlen < 0)
        return;
    SuiteB::KeyData parsed = SuiteB::parseKeyData(kd, kdlen);
    if (parsed.gtk == NULL || parsed.igtk == NULL) {
        explicit_bzero(kd, sizeof(kd));
        return;
    }
    reason = ieee80211_suiteb_install_group(ic, ni, parsed.gtk, parsed.igtk,
        frame + SuiteB::kOffRsc, &deferlink);
    explicit_bzero(kd, sizeof(kd));
    if (reason) {
        ieee80211_suiteb_deauth(ic, ni, reason);
        return;
    }
    if (info & EAPOL_KEY_SECURE) {
        ni->ni_port_valid = 1;
        ieee80211_set_link_state(ic, LINK_STATE_UP);
        ni->ni_assoc_fail = 0;
    }
    ni->ni_replaycnt = SuiteB::read64be(frame + SuiteB::kOffReplay);
    {
        u_int8_t replay[8];
        memcpy(replay, frame + SuiteB::kOffReplay, 8);
        (void)ieee80211_suiteb_send(ic, ni, EAPOL_KEY_KEYMIC | EAPOL_KEY_SECURE, replay, NULL,
            NULL, 0, kck(suiteb.ptk));
    }
}

/*
 * An EAPOL-Key frame of a Suite-B association. m starts at the EAPOL header; this function owns
 * it. Only version-0 IEEE 802.11 descriptors with a 24-byte MIC are taken.
 */
void
ieee80211_suiteb_eapol_input(struct ieee80211com *ic, mbuf_t m, struct ieee80211_node *ni)
{
    const u_int8_t *frame;
    size_t packet = mbuf_pkthdr_len(m), length;

    if (ic->ic_opmode != IEEE80211_M_STA || ni->ni_rsnprotos != IEEE80211_PROTO_RSN ||
        ni->ni_rsnakms != IEEE80211_AKM_8021X_SUITEB_192 ||
        packet < SuiteB::kHeaderLen || packet > MCLBYTES)
        goto done;
    if (mbuf_len(m) < packet && mbuf_pullup(&m, packet)) {
        ic->ic_stats.is_rx_nombuf++;
        return;    /* mbuf_pullup freed the chain */
    }
    frame = mtod(m, const u_int8_t *);
    if (!SuiteB::frameValid(frame, packet, MCLBYTES))
        goto done;
    length = 4 + SuiteB::read16be(frame + 2);
    switch (SuiteB::classify(frame)) {
    case SuiteB::Message::Pairwise1:
        ieee80211_suiteb_msg1(ic, frame, length, ni);
        break;
    case SuiteB::Message::Pairwise3:
        ieee80211_suiteb_msg3(ic, frame, length, ni);
        break;
    case SuiteB::Message::Group1:
        ieee80211_suiteb_group_msg1(ic, frame, length, ni);
        break;
    default:
        break;
    }
done:
    mbuf_freem(m);
}

/*
 * G6 for Suite-B: an EAP-Request/Identity or EAP-Success from the BSS means a new EAP run, so
 * the PMK is no longer the AP's; a Request/Identity also drops a kept Message 1.
 */
void
ieee80211_suiteb_rx_note(struct ieee80211com *ic, struct ieee80211_node *ni, mbuf_t m)
{
    uint8_t hdr[9];

    if (mbuf_pkthdr_len(m) < sizeof(struct ether_header) + sizeof(hdr) ||
        mbuf_copydata(m, sizeof(struct ether_header), sizeof(hdr), hdr) != 0)
        return;
    if (hdr[1] != 0)    /* EAPOL type 0: EAP-Packet */
        return;
    const bool requestIdentity = hdr[4] == 1 && hdr[8] == 1;
    const bool success = hdr[4] == 3;
    if (!requestIdentity && !success)
        return;
    if (requestIdentity)
        suitebStash.clear();
    if (IEEE80211_ADDR_EQ(suiteb.pmkBssid, ni->ni_macaddr)) {
        explicit_bzero(suiteb.pmk, sizeof(suiteb.pmk));
        suiteb.pmkValid = false;
    }
}

void
ieee80211_suiteb_configure(struct ieee80211com *ic, int on)
{
    explicit_bzero(&suiteb, sizeof(suiteb));
    suitebStash.clear();
    ic->ic_wcl_suiteb = on != 0;
    ieee80211_suiteb_active = on != 0;
    if (!on)
        return;
    ic->ic_rsnprotos = IEEE80211_PROTO_RSN;
    ic->ic_rsnakms = IEEE80211_AKM_8021X_SUITEB_192;
    ic->ic_rsnciphers = IEEE80211_CIPHER_GCMP_256;
    ic->ic_rsngroupcipher = IEEE80211_CIPHER_GCMP_256;
}

int
ieee80211_suiteb_install_pmk(struct ieee80211com *ic, struct ieee80211_node *ni,
    const u_int8_t *key, size_t length)
{
    const u_int8_t *bytes;
    uint16_t frameLength;

    if (!ic->ic_wcl_suiteb || ni == NULL || length < SuiteB::kPmkLen)
        return EINVAL;
    memcpy(suiteb.pmk, key, SuiteB::kPmkLen);
    IEEE80211_ADDR_COPY(suiteb.pmkBssid, ni->ni_macaddr);
    suiteb.pmkValid = true;
    /* A Message 1 that arrived before the PMK is answered now (G5). */
    if (suitebStash.take(ni->ni_macaddr, uptimeMs(), &bytes, &frameLength)) {
        uint8_t frame[ItlEAPOL::Msg1Stash::kMaxFrame];
        memcpy(frame, bytes, frameLength);
        XYLog("%s: answering the kept Message 1\n", __FUNCTION__);
        ieee80211_suiteb_msg1(ic, frame, frameLength, ni);
        explicit_bzero(frame, sizeof(frame));
    }
    return 0;
}

#endif    /* AIRPORT_WCL */
