/*
 * 802.11r (Fast BSS Transition), 802.11k (radio measurement) and 802.11v (BSS transition
 * management) for the station: the net80211 side of include/FastRoam.hpp. docs/FAST-ROAMING.md
 * describes the behaviour; ieee80211_fastroam.h lists the hooks and where they sit.
 *
 * Not built for Ventura (Apple's supplicant; tools/build.py leaves this file out of V1 targets).
 * The parts tested on hardware (FT-PSK, 802.11k, 802.11v) are on by default, with the same rule as
 * AirDrop's flags (docs/BOOT-FLAGS.md); see fr_load_config. FT-802.1X stays off unless -itlft8021x
 * is set. With a part off, every hook takes the path the line had before.
 *
 * One station interface: the state below is the associated BSS's.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/errno.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <sys/_arc4random.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>

#include <crypto/sha2.h>
#include <crypto/aes.h>
#include <crypto/cmac.h>
#include <crypto/key_wrap.h>
#include <pexpert/pexpert.h>

#include <FastRoam.hpp>

#ifndef USE_APPLE_SUPPLICANT

using namespace ItlFastRoam;

extern int	ieee80211_mgmt_output(struct _ifnet *, struct ieee80211_node *, mbuf_t, int);
extern mbuf_t	ieee80211_getmgmt(int, int, u_int);
extern void	ieee80211_begin_bgscan(struct _ifnet *);

/* ---------------------------------------------------------------- crypto */

static void
fr_kdf(const uint8_t *key, size_t keyLen, const uint8_t *label, size_t labelLen,
    const uint8_t *context, size_t contextLen, uint8_t *out, size_t outLen)
{
	ieee80211_kdf(key, keyLen, label, labelLen, context, contextLen, out, outLen);
}

static void
fr_sha256(const uint8_t *const *parts, const size_t *lengths, size_t n, uint8_t out[32])
{
	SHA2_CTX ctx;
	SHA256Init(&ctx);
	for (size_t i = 0; i < n; i++)
		SHA256Update(&ctx, parts[i], lengths[i]);
	SHA256Final(out, &ctx);
	explicit_bzero(&ctx, sizeof(ctx));
}

static void
fr_cmac(const uint8_t key[16], const uint8_t *const *parts, const size_t *lengths, size_t n,
    uint8_t out[16])
{
	AES_CMAC_CTX ctx;
	AES_CMAC_Init(&ctx);
	AES_CMAC_SetKey(&ctx, key);
	for (size_t i = 0; i < n; i++)
		AES_CMAC_Update(&ctx, parts[i], (u_int)lengths[i]);
	AES_CMAC_Final(out, &ctx);
	explicit_bzero(&ctx, sizeof(ctx));
}

static bool
fr_unwrap(const uint8_t kek[16], const uint8_t *in, size_t length, uint8_t *out)
{
	aes_key_wrap_ctx ctx;
	if (length < 24 || (length & 7))
		return false;
	aes_key_wrap_set_key(&ctx, kek, 16);
	const int error = aes_key_unwrap(&ctx, in, out, (length - 8) / 8);
	explicit_bzero(&ctx, sizeof(ctx));
	return error == 0;
}

static const Crypto fr_crypto = { fr_kdf, fr_sha256, fr_cmac, fr_unwrap };

/* ---------------------------------------------------------------- state */

static struct {
	bool loaded, ft, rrm, wnm;
	bool ft8021x;		/* FT-802.1X, once macOS has handed over a 64-byte MSK */
	bool ft8021xForced;	/* -itlfastroamnodefaults -itlft8021x: FT-802.1X from the first join */
	bool weakRoam;		/* FT roam on weak signal, not only on an 802.11v request (-itlnoweakroam off) */
	const char *rule;	/* "defaults", "nodefaults" or "off", for ItlwmFastRoam */
} fr_cfg;

static Session fr_session;
static uint8_t fr_assoc_bssid[6];	/* the BSS the FT session's keys belong to */
static uint8_t fr_blocked_bssid[6];	/* an AP whose FT association failed: plain AKM next */
static bool fr_blocked;

static uint8_t fr_xxkey[32];		/* FT-802.1X: the MSK's second 256 bits */
static bool fr_have_xxkey, fr_msk64_seen;
static struct ieee80211_pmk fr_pmk;	/* what ieee80211_fr_pmksa_find hands out */

static bool fr_keys_pending;		/* an FT roam's keys, installed on RUN */
static GroupKey fr_gtk, fr_igtk;
static bool fr_have_igtk;

static Neighbor fr_neighbors[16];
static size_t fr_neighbor_count;
static uint8_t fr_nr_token, fr_nr_bssid[6];
static bool fr_nr_sent;

static BtmRequest fr_btm;
static bool fr_btm_pending;

static struct {
	uint32_t ftInitial, ftInitialFailed, ftRoams, ftRoamsDone, ftAuthFailed, ftReassocFailed;
	uint32_t ftBlocked, rmBeaconReports, rmLinkReports, rmNeighborRequests, rmNeighborReports;
	uint32_t btmRequests, btmAccepted, btmRejected;
	uint32_t weakScans, weakRoams;	/* roam scans weak signal started, and the FT roams they chose */
	uint8_t lastBtmStatus;
	/* Where a roam stops (hardware diagnosis): FT auth frames sent, FT auth responses seen and
	 * ignored (with the reason bits of the last one), reassociation requests sent, and aborts
	 * (where: 1 choose, 2 rsn, 3 fallback, 4 reassoc refused, 5 initial failed, 6 scan; and the
	 * phase it was in). */
	uint32_t ftAuthSent, ftAuthRx, ftAuthIgnored, ftReassocSent, ftAborts;
	uint8_t lastIgnore, lastAbort, lastAbortPhase, lastAbortState;
} fr_stats;

/* The last FT roam's card state changes, oldest first: from << 4 | to, 0x80 when the change failed. */
static uint8_t fr_trail[12];
static uint8_t fr_trail_n;

/* Ends a roam attempt in progress, counting where it ended. */
static void
fr_abort(uint8_t where)
{
	if (fr_session.phase != Session::Idle) {
		fr_stats.ftAborts++;
		fr_stats.lastAbort = where;
		fr_stats.lastAbortPhase = (uint8_t)fr_session.phase;
		fr_stats.lastAbortState = fr_trail_n ? fr_trail[fr_trail_n - 1] : 0xff;
		XYLog("%s: FT roam ended at %u in phase %d\n", __FUNCTION__, where, (int)fr_session.phase);
	}
	fr_session.abortRoam();
}

static bool
fr_flag(const char *name)
{
	int dummy = 0;
	return PE_parse_boot_argn(name, &dummy, sizeof(dummy));
}

/*
 * The same rule as AirDrop's flags (docs/BOOT-FLAGS.md):
 * - the tested set (802.11r with FT-PSK, 802.11k, 802.11v) is on without any flag; -itlfastroam,
 *   -itlft, -itlrrm and -itlwnm are still read and change nothing;
 * - -itlnoft, -itlnorrm, -itlnownm turn one part off, and win over the part's own flag;
 * - -itlfastroamoff turns all of it off and wins over every other flag;
 * - -itlfastroamnodefaults goes back to the old rule: only the flags that are set count, and
 *   -itlft8021x again means FT-802.1X from the first enterprise join;
 * - experimental: FT-802.1X has not met a real access point and needs -itlft8021x (with 802.11r on).
 */
static void
fr_load_config(void)
{
	if (fr_cfg.loaded)
		return;
	const bool off = fr_flag("-itlfastroamoff");
	const bool defaults = !fr_flag("-itlfastroamnodefaults");
	const bool all = defaults || fr_flag("-itlfastroam");
	fr_cfg.ft = !off && !fr_flag("-itlnoft") && (all || fr_flag("-itlft"));
	fr_cfg.rrm = !off && !fr_flag("-itlnorrm") && (all || fr_flag("-itlrrm"));
	fr_cfg.wnm = !off && !fr_flag("-itlnownm") && (all || fr_flag("-itlwnm"));
	const bool ft8021xFlag = fr_flag("-itlft8021x");
	fr_cfg.ft8021x = fr_cfg.ft && (defaults ? ft8021xFlag : true);
	fr_cfg.ft8021xForced = fr_cfg.ft && !defaults && ft8021xFlag;
	fr_cfg.weakRoam = fr_cfg.ft && !fr_flag("-itlnoweakroam");
	fr_cfg.rule = off ? "off" : defaults ? "defaults" : "nodefaults";
	fr_cfg.loaded = true;
}

static const uint8_t *
fr_ies(const struct ieee80211_node *ni, size_t *length)
{
	*length = ni->ni_rsnie_tlv ? ni->ni_rsnie_tlv_len : 0;
	return ni->ni_rsnie_tlv;
}

static bool
fr_node_mde(const struct ieee80211_node *ni, Mde &mde)
{
	size_t length;
	const uint8_t *ies = fr_ies(ni, &length);
	return parseMde(findElement(ies, length, kElemMde), mde);
}

static bool
fr_is_ft_akm(u_int32_t akm)
{
	return akm == IEEE80211_AKM_FT_PSK || akm == IEEE80211_AKM_FT_8021X;
}

/* The FT session belongs to this node's association. */
static bool
fr_ft_node(struct ieee80211com *ic, const struct ieee80211_node *ni)
{
	return ni == ic->ic_bss && fr_session.active && fr_is_ft_akm(ni->ni_rsnakms);
}

/*
 * The FT AKMs (rsneFtAkms: 1 FT-802.1X, 2 FT-PSK) this station can use with the AP: RSN with CCMP, a
 * Mobility Domain element, FT not given up for it, and no SAE preferred instead. 0: none.
 */
static unsigned
fr_usable_ft_akms(struct ieee80211com *ic, const struct ieee80211_node *ni, Mde &mde)
{
	if (!fr_cfg.ft || ic->ic_opmode != IEEE80211_M_STA ||
	    !(ni->ni_rsnprotos & ic->ic_rsnprotos & IEEE80211_PROTO_RSN) || ni->ni_rsnie == NULL ||
	    !fr_node_mde(ni, mde) || !(ni->ni_rsnciphers & IEEE80211_CIPHER_CCMP) ||
	    ni->ni_rsngroupcipher != IEEE80211_CIPHER_CCMP ||
	    (fr_blocked && IEEE80211_ADDR_EQ(fr_blocked_bssid, ni->ni_bssid)) ||
	    (ic->ic_wpa3 && (ni->ni_rsnakms & ic->ic_rsnakms & IEEE80211_AKM_SAE)))
		return 0;
	return rsneFtAkms(ni->ni_rsnie);
}

/*
 * The current association can move to this AP by FT: the only kind of roam started here. Without FT
 * the station would have to leave its AP first, the link would go down, and macOS (WCL) would leave the
 * network. ieee80211_match_bss can't answer this: on WCL it passes nothing once the join is over, and
 * before that only the BSSID macOS named. What it checks for an RSN network is here instead, and
 * canRoamTo compares the SSID and the mobility domain.
 */
static bool
fr_can_roam_to(struct ieee80211com *ic, const struct ieee80211_node *ni)
{
	const bool dot1x = fr_session.akm == kAkmFt8021x;
	const u_int32_t plain = dot1x ? (IEEE80211_AKM_8021X | IEEE80211_AKM_SHA256_8021X) :
	    (IEEE80211_AKM_PSK | IEEE80211_AKM_SHA256_PSK);
	Mde mde;
	if (!fr_ft_node(ic, ic->ic_bss) || !(fr_usable_ft_akms(ic, ni, mde) & (dot1x ? 1u : 2u)) ||
	    !(ni->ni_rsnakms & ic->ic_rsnakms & plain) ||
	    !fr_session.canRoamTo(mde, ni->ni_essid, ni->ni_esslen))
		return false;
	/* Management frame protection: neither side may require what the other lacks. */
	if (!(ic->ic_caps & IEEE80211_C_MFP))
		return !(ni->ni_rsncaps & IEEE80211_RSNCAP_MFPR);
	return !(ic->ic_flags & IEEE80211_F_MFPR) || (ni->ni_rsncaps & IEEE80211_RSNCAP_MFPC);
}

/* The station's RSNE parameters, as ieee80211_add_rsn_body writes them. */
static RsnParams
fr_rsn_params(struct ieee80211com *ic, const struct ieee80211_node *ni)
{
	RsnParams p;
	p.groupCipher = ni->ni_rsngroupcipher == IEEE80211_CIPHER_TKIP ? 2 : 4;
	p.pairwiseCipher = 4;
	p.akm = ni->ni_rsnakms == IEEE80211_AKM_FT_8021X ? kAkmFt8021x : kAkmFtPsk;
	uint16_t caps = ni->ni_rsncaps & (IEEE80211_RSNCAP_PTKSA_RCNT_MASK |
	    IEEE80211_RSNCAP_GTKSA_RCNT_MASK);
	if (ic->ic_caps & IEEE80211_C_MFP) {
		caps |= IEEE80211_RSNCAP_MFPC;
		if (ic->ic_flags & IEEE80211_F_MFPR)
			caps |= IEEE80211_RSNCAP_MFPR;
	}
	if (ic->ic_flags & IEEE80211_F_PBAR)
		caps |= IEEE80211_RSNCAP_PBAC;
	p.capabilities = caps;
	p.groupMgmtCipher = (ic->ic_caps & IEEE80211_C_MFP) != 0;
	return p;
}

static void
fr_send_action(struct ieee80211com *ic, struct ieee80211_node *ni, const uint8_t *body, size_t length)
{
	mbuf_t m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, (u_int)length);
	if (m == NULL)
		return;
	memcpy(mtod(m, u_int8_t *), body, length);
	mbuf_pkthdr_setlen(m, length);
	mbuf_setlen(m, length);
	(void)ieee80211_mgmt_output(&ic->ic_if, ni, m, IEEE80211_FC0_SUBTYPE_ACTION);
}

/* Give up FT for this AP until macOS asks for another join. */
static void
fr_block(struct ieee80211com *ic, const uint8_t *bssid)
{
	IEEE80211_ADDR_COPY(fr_blocked_bssid, bssid);
	fr_blocked = true;
	fr_stats.ftBlocked++;
}

/* ---------------------------------------------------------------- AKM choice */

int
ieee80211_fr_choose(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	fr_load_config();
	/* Only a roam that ieee80211_fr_end_scan just started goes on; a rejoin after a failed
	 * reassociation starts over with an initial mobility domain association. */
	if (fr_session.phase != Session::Idle &&
	    (fr_session.phase != Session::AuthSent || !fr_session.roamingTo(ni->ni_bssid)))
		fr_abort(1);
	const bool roaming = fr_session.roamingTo(ni->ni_bssid);
	Mde mde;
	const unsigned ftAkms = fr_usable_ft_akms(ic, ni, mde);
	u_int32_t akm = 0;
	/* ni_rsnakms already holds what both ends support (PSK or 802.1X, the WCL join's choice). */
	if ((ftAkms & 2) && (ic->ic_flags & IEEE80211_F_PSK) &&
	    (ni->ni_rsnakms & (IEEE80211_AKM_PSK | IEEE80211_AKM_SHA256_PSK)))
		akm = IEEE80211_AKM_FT_PSK;
	else if ((ftAkms & 1) && !(ic->ic_flags & IEEE80211_F_PSK) &&
	    (ni->ni_rsnakms & (IEEE80211_AKM_8021X | IEEE80211_AKM_SHA256_8021X)) &&
	    fr_cfg.ft8021x && (fr_msk64_seen || fr_cfg.ft8021xForced))
		akm = IEEE80211_AKM_FT_8021X;
	if (!akm) {
		if (fr_session.active)
			fr_session.reset();
		return 0;
	}
	ni->ni_rsnakms = akm;
	ni->ni_flags &= ~IEEE80211_NODE_PMKID;
	if (!roaming) {
		fr_session.beginInitial(akm == IEEE80211_AKM_FT_PSK ? kAkmFtPsk : kAkmFt8021x, mde,
		    ni->ni_essid, ni->ni_esslen, ic->ic_myaddr);
		fr_stats.ftInitial++;
	}
	IEEE80211_ADDR_COPY(fr_assoc_bssid, ni->ni_bssid);
	return 1;
}

u_int32_t
ieee80211_fr_beacon_akms(struct ieee80211com *ic, struct ieee80211_node *ni, u_int32_t akms)
{
	/* A background scan refreshes the associated node from its beacon; keep the FT AKM. */
	if (ni == ic->ic_bss && ic->ic_state == IEEE80211_S_RUN && fr_session.active &&
	    IEEE80211_ADDR_EQ(fr_assoc_bssid, ni->ni_bssid))
		return fr_session.akm == kAkmFt8021x ? IEEE80211_AKM_FT_8021X : IEEE80211_AKM_FT_PSK;
	return akms;
}

/* ---------------------------------------------------------------- association request */

static bool
fr_rrm_for(struct ieee80211com *ic, const struct ieee80211_node *ni)
{
	size_t length;
	const uint8_t *ies = fr_ies(ni, &length);
	return fr_cfg.rrm && ic->ic_opmode == IEEE80211_M_STA && apHasRm(ies, length);
}

/* BSS transitions are done by FT only (fr_can_roam_to), so only an FT association offers them. */
static bool
fr_wnm_for(struct ieee80211com *ic, const struct ieee80211_node *ni)
{
	size_t length;
	const uint8_t *ies = fr_ies(ni, &length);
	return fr_cfg.wnm && fr_ft_node(ic, ni) && ic->ic_opmode == IEEE80211_M_STA && apHasBtm(ies, length);
}

u_int8_t *
ieee80211_fr_add_rsn(u_int8_t *frm, struct ieee80211com *ic, struct ieee80211_node *ni)
{
	if (!fr_ft_node(ic, ni))
		return ieee80211_add_rsn(frm, ic, ni);
	const RsnParams rsn = fr_rsn_params(ic, ni);
	if (fr_session.roamingTo(ni->ni_bssid)) {
		const size_t n = fr_session.reassocElements(fr_crypto, rsn, frm);
		if (n) {
			fr_stats.ftReassocSent++;
			return frm + n;
		}
		fr_abort(2);
	}
	frm += writeRsne(frm, rsn, nullptr);
	return frm + writeMde(frm, fr_session.mde);
}

u_int8_t *
ieee80211_fr_add_caps(u_int8_t *frm, struct ieee80211com *ic, struct ieee80211_node *ni)
{
	fr_load_config();
	if (fr_rrm_for(ic, ni))
		frm += writeRmCaps(frm);
	if (fr_wnm_for(ic, ni))
		frm += writeExtCaps(frm);
	return frm;
}

u_int16_t
ieee80211_fr_capinfo(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	fr_load_config();
	return fr_rrm_for(ic, ni) ? IEEE80211_CAPINFO_RADIO_MEASUREMENT : 0;
}

u_int
ieee80211_fr_assoc_extra(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	fr_load_config();
	u_int extra = 0;
	if (fr_ft_node(ic, ni))
		extra += kMaxRsne + 5 + kMaxIe;
	if (fr_rrm_for(ic, ni))
		extra += 7;
	if (fr_wnm_for(ic, ni))
		extra += 5;
	return extra;
}

int
ieee80211_fr_assoc_type(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	if (fr_ft_node(ic, ni) && fr_session.roamingTo(ni->ni_bssid) &&
	    (fr_session.phase == Session::AuthDone || fr_session.phase == Session::ReassocSent))
		return IEEE80211_FC0_SUBTYPE_REASSOC_REQ;
	return IEEE80211_FC0_SUBTYPE_ASSOC_REQ;
}

const u_int8_t *
ieee80211_fr_current_ap(struct ieee80211com *ic)
{
	if (fr_session.phase != Session::Idle && ic->ic_bss &&
	    fr_session.roamingTo(ic->ic_bss->ni_bssid))
		return fr_session.current;
	return ic->ic_bss->ni_bssid;
}

/* ---------------------------------------------------------------- FT authentication */

int
ieee80211_fr_auth_wanted(struct ieee80211com *ic, struct ieee80211_node *ni, u_int16_t seq)
{
	return seq == IEEE80211_AUTH_OPEN_REQUEST && ic->ic_opmode == IEEE80211_M_STA &&
	    fr_ft_node(ic, ni) && fr_session.phase == Session::AuthSent &&
	    fr_session.roamingTo(ni->ni_bssid);
}

mbuf_t
ieee80211_fr_get_auth(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	uint8_t elements[kMaxRsne + 5 + kMaxIe];
	const size_t n = fr_session.authRequestElements(fr_rsn_params(ic, ni), elements);
	mbuf_t m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, (u_int)(6 + n));
	if (m == NULL)
		return NULL;
	u_int8_t *frm = mtod(m, u_int8_t *);
	LE_WRITE_2(frm, kAuthAlgFt); frm += 2;
	LE_WRITE_2(frm, IEEE80211_AUTH_OPEN_REQUEST); frm += 2;
	LE_WRITE_2(frm, IEEE80211_STATUS_SUCCESS); frm += 2;
	memcpy(frm, elements, n);
	mbuf_pkthdr_setlen(m, 6 + n);
	mbuf_setlen(m, 6 + n);
	fr_stats.ftAuthSent++;
	XYLog("%s: FT authentication request to ..:%02x:%02x, %zu bytes of elements\n", __FUNCTION__,
	    ni->ni_bssid[4], ni->ni_bssid[5], n);
	return m;
}

/* FT failed at the target: open authentication and a fresh (FT) association instead. */
static void
fr_roam_fallback(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	fr_abort(3);
	IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_AUTH, IEEE80211_AUTH_OPEN_REQUEST);
}

int
ieee80211_fr_recv_auth(struct ieee80211com *ic, const struct ieee80211_frame *wh,
    const u_int8_t *frm, int length, struct ieee80211_node *ni, u_int16_t seq, u_int16_t status)
{
	struct ieee80211_node *bss = ic->ic_bss;
	fr_stats.ftAuthRx++;
	const uint8_t ignore =
	    (ic->ic_opmode != IEEE80211_M_STA ? 0x01 : 0) | (ic->ic_state != IEEE80211_S_AUTH ? 0x02 : 0) |
	    (bss == NULL ? 0x04 : 0) | (seq != IEEE80211_AUTH_OPEN_RESPONSE ? 0x08 : 0) |
	    (fr_session.phase != Session::AuthSent ? 0x10 : 0) |
	    (bss && !fr_session.roamingTo(bss->ni_bssid) ? 0x20 : 0) |
	    (bss && !IEEE80211_ADDR_EQ(wh->i_addr2, bss->ni_bssid) ? 0x40 : 0) |
	    (bss && !IEEE80211_ADDR_EQ(wh->i_addr3, bss->ni_bssid) ? 0x80 : 0);
	XYLog("%s: FT authentication response, status %u, state %d, phase %d, ignore 0x%02x\n",
	    __FUNCTION__, status, ic->ic_state, (int)fr_session.phase, ignore);
	if (ignore) {
		fr_stats.ftAuthIgnored++;
		fr_stats.lastIgnore = ignore;
		return 0;
	}
	ic->ic_deauth_reason = IEEE80211_REASON_UNSPECIFIED;
	ic->ic_assoc_status = 0xffff;
	if (status != IEEE80211_STATUS_SUCCESS || length < 0 ||
	    !fr_session.onAuthResponse(fr_crypto, frm, (size_t)length)) {
		XYLog("%s: FT authentication with %s failed (status %u), open authentication instead\n",
		    __FUNCTION__, ether_sprintf(bss->ni_bssid), status);
		fr_stats.ftAuthFailed++;
		fr_roam_fallback(ic, bss);
		return 1;
	}
	/* As ieee80211_auth_open: the old pairwise key goes before the association. */
	if (ic->ic_flags & IEEE80211_F_RSNON) {
		bss->ni_flags &= ~IEEE80211_NODE_TXRXPROT;
		bss->ni_port_valid = 0;
		bss->ni_replaycnt_ok = 0;
		(*ic->ic_delete_key)(ic, bss, &bss->ni_pairwise_key);
	}
	ieee80211_new_state(ic, IEEE80211_S_ASSOC, IEEE80211_FC0_SUBTYPE_AUTH);
	return 1;
}

/* ---------------------------------------------------------------- association response */

/* The target won't take this FT roam: stay away from it until the next join, and scan. */
static void
fr_reassoc_refused(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	fr_stats.ftReassocFailed++;
	fr_abort(4);
	fr_block(ic, ni->ni_bssid);
	IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH, IEEE80211_REASON_AUTH_LEAVE);
	ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
}

/*
 * A (re)association response with an error status. net80211 only counts it and waits for the
 * management timeout (5 s). An FT roam holds the link up meanwhile, so macOS would see a working
 * network that passes no data; end the roam now, so the link goes down and the rejoin starts.
 */
void
ieee80211_fr_assoc_refused(struct ieee80211com *ic, const struct ieee80211_frame *wh,
    struct ieee80211_node *ni, u_int16_t status)
{
	/* In STA mode net80211 credits every management frame to ic_bss: only the target's count. */
	if (ic->ic_state != IEEE80211_S_ASSOC || !fr_ft_node(ic, ni) ||
	    fr_session.phase != Session::ReassocSent || !fr_session.roamingTo(ni->ni_bssid) ||
	    !IEEE80211_ADDR_EQ(wh->i_addr2, ni->ni_bssid) || !IEEE80211_ADDR_EQ(wh->i_addr3, ni->ni_bssid))
		return;
	XYLog("%s: %s refused the FT reassociation, status %u\n", __FUNCTION__,
	    ether_sprintf(ni->ni_bssid), status);
	fr_reassoc_refused(ic, ni);
}

int
ieee80211_fr_assoc_resp(struct ieee80211com *ic, struct ieee80211_node *ni,
    const u_int8_t *frm, const u_int8_t *efrm)
{
	const size_t length = efrm > frm ? (size_t)(efrm - frm) : 0;
	/* A new association: neighbour report and transition requests belong to the old one. */
	fr_nr_sent = false;
	fr_neighbor_count = 0;
	fr_btm_pending = false;
	if (!fr_ft_node(ic, ni))
		return 0;
	if (fr_session.phase == Session::ReassocSent && fr_session.roamingTo(ni->ni_bssid)) {
		fr_keys_pending = fr_session.onReassocResponse(fr_crypto, frm, length, fr_gtk, fr_igtk,
		    fr_have_igtk);
		if (fr_keys_pending) {
			fr_stats.ftRoamsDone++;
			IEEE80211_ADDR_COPY(fr_assoc_bssid, ni->ni_bssid);
			/* A later PTK rekey echoes this response's FTE in message 2. */
			const uint8_t *fte = findElement(frm, length, kElemFte);
			if (fte) {
				memcpy(fr_session.assocFte, fte, 2 + fte[1]);
				fr_session.assocFteLength = 2 + fte[1];
			}
			return 0;
		}
		XYLog("%s: FT reassociation response from %s refused\n", __FUNCTION__,
		    ether_sprintf(ni->ni_bssid));
		fr_reassoc_refused(ic, ni);
		return -1;
	} else if (fr_session.phase == Session::Idle && fr_session.onInitialAssocResponse(frm, length)) {
		return 0;
	} else {
		XYLog("%s: %s gave no usable MDE/FTE, FT off for it\n", __FUNCTION__,
		    ether_sprintf(ni->ni_bssid));
		fr_stats.ftInitialFailed++;
		fr_abort(5);
		fr_block(ic, ni->ni_bssid);
	}
	IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH, IEEE80211_REASON_AUTH_LEAVE);
	ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
	return -1;
}

/* ---------------------------------------------------------------- RUN after an FT roam */

int
ieee80211_fr_run(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	if (!fr_keys_pending)
		return 0;
	fr_keys_pending = false;
	if (!fr_ft_node(ic, ni) || !IEEE80211_ADDR_EQ(fr_assoc_bssid, ni->ni_bssid))
		return 0;
	struct ieee80211_key *k;
	int deferlink = 0;

	memset(&ni->ni_ptk, 0, sizeof(ni->ni_ptk));
	memcpy(ni->ni_ptk.kck, fr_session.ptk, 16);
	memcpy(ni->ni_ptk.kek, fr_session.ptk + 16, 16);
	memcpy(ni->ni_ptk.tk, fr_session.ptk + 32, 16);

	k = &ni->ni_pairwise_key;
	memset(k, 0, sizeof(*k));
	k->k_cipher = ni->ni_rsncipher;
	k->k_len = 16;
	memcpy(k->k_key, ni->ni_ptk.tk, 16);
	switch ((*ic->ic_set_key)(ic, ni, k)) {
	case 0: break;
	case EBUSY: deferlink = 1; break;
	default: goto fail;
	}
	ni->ni_flags &= ~IEEE80211_NODE_RSN_NEW_PTK;
	ni->ni_flags |= IEEE80211_NODE_RXPROT;

	k = &ic->ic_nw_keys[fr_gtk.id];
	memset(k, 0, sizeof(*k));
	k->k_id = fr_gtk.id;
	k->k_cipher = ni->ni_rsngroupcipher;
	k->k_flags = IEEE80211_KEY_GROUP;
	k->k_rsc[0] = LE_READ_6(fr_gtk.rsc);
	k->k_len = fr_gtk.length;
	memcpy(k->k_key, fr_gtk.key, fr_gtk.length);
	switch ((*ic->ic_set_key)(ic, ni, k)) {
	case 0: break;
	case EBUSY: deferlink = 1; break;
	default: goto fail;
	}
	if (fr_have_igtk && (ni->ni_flags & IEEE80211_NODE_MFP)) {
		k = &ic->ic_nw_keys[fr_igtk.id];
		memset(k, 0, sizeof(*k));
		k->k_id = fr_igtk.id;
		k->k_cipher = ni->ni_rsngroupmgmtcipher;
		k->k_flags = IEEE80211_KEY_IGTK;
		k->k_mgmt_rsc = LE_READ_6(fr_igtk.rsc);
		k->k_len = 16;
		memcpy(k->k_key, fr_igtk.key, 16);
		switch ((*ic->ic_set_key)(ic, ni, k)) {
		case 0:
			ni->ni_flags |= IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT;
			ic->ic_igtk_kid = fr_igtk.id;
			break;
		case EBUSY: deferlink = 1; break;
		default: goto fail;
		}
	}
	explicit_bzero(&fr_gtk, sizeof(fr_gtk));
	explicit_bzero(&fr_igtk, sizeof(fr_igtk));
	ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
	ni->ni_rsn_supp_state = RNSA_SUPP_PTKDONE;
	ni->ni_replaycnt_ok = 0;
	ni->ni_assoc_fail = 0;
	ic->ic_rsngroupcipher = ni->ni_rsngroupcipher;
	if (deferlink)
		return 0;
	/* The RUN handler raises the link (ieee80211_newstate). */
	ni->ni_port_valid = 1;
	XYLog("%s: FT roam to %s done\n", __FUNCTION__, ether_sprintf(ni->ni_bssid));
	return 1;
fail:
	explicit_bzero(&fr_gtk, sizeof(fr_gtk));
	explicit_bzero(&fr_igtk, sizeof(fr_igtk));
	fr_block(ic, ni->ni_bssid);
	IEEE80211_SEND_MGMT(ic, ni, IEEE80211_FC0_SUBTYPE_DEAUTH, IEEE80211_REASON_AUTH_LEAVE);
	ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
	return 0;
}

/* ---------------------------------------------------------------- 4-way handshake */

void
ieee80211_fr_derive_ptk(struct ieee80211com *ic, struct ieee80211_node *ni, int akm,
    const u_int8_t *pmk, const u_int8_t *aa, const u_int8_t *spa, const u_int8_t *anonce,
    const u_int8_t *snonce, struct ieee80211_ptk *ptk)
{
	if (!fr_ft_node(ic, ni)) {
		ieee80211_derive_ptk((enum ieee80211_akm)akm, pmk, aa, spa, anonce, snonce, ptk);
		return;
	}
	uint8_t out[kPtkLen];
	memset(ptk, 0, sizeof(*ptk));
	if (!fr_session.deriveInitialPtk(fr_crypto, pmk, aa, anonce, snonce, out)) {
		/* Without R0KH/R1KH there is no FT PTK: message 3's MIC fails and the AP retries. */
		XYLog("%s: no FT key holder IDs for %s\n", __FUNCTION__, ether_sprintf(ni->ni_bssid));
		return;
	}
	memcpy(ptk->kck, out, 16);
	memcpy(ptk->kek, out + 16, 16);
	memcpy(ptk->tk, out + 32, 16);
	explicit_bzero(out, sizeof(out));
}

struct ieee80211_pmk *
ieee80211_fr_pmksa_find(struct ieee80211com *ic, struct ieee80211_node *ni, const u_int8_t *pmkid)
{
	if (ni->ni_rsnakms != IEEE80211_AKM_FT_8021X)
		return ieee80211_pmksa_find(ic, ni, pmkid);
	if (!fr_have_xxkey)
		return NULL;   /* message 1 waits for the MSK (plan G5) */
	memset(&fr_pmk, 0, sizeof(fr_pmk));
	fr_pmk.pmk_akm = IEEE80211_AKM_FT_8021X;
	IEEE80211_ADDR_COPY(fr_pmk.pmk_macaddr, ni->ni_macaddr);
	memcpy(fr_pmk.pmk_key, fr_xxkey, sizeof(fr_pmk.pmk_key));
	return &fr_pmk;
}

u_int
ieee80211_fr_msg2_extra(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	return fr_ft_node(ic, ni) ? (u_int)(5 + kMaxIe) : 0;
}

u_int8_t *
ieee80211_fr_msg2_ies(u_int8_t *frm, struct ieee80211com *ic, struct ieee80211_node *ni)
{
	if (!fr_ft_node(ic, ni))
		return ieee80211_add_rsn(frm, ic, ni);
	const size_t n = fr_session.message2KeyData(fr_rsn_params(ic, ni), frm);
	return n ? frm + n : ieee80211_add_rsn(frm, ic, ni);
}

int
ieee80211_fr_rsnie_mismatch(struct ieee80211com *ic, struct ieee80211_node *ni,
    const u_int8_t *rsnie, int plain)
{
	if (!fr_ft_node(ic, ni) || ni->ni_rsnie == NULL)
		return plain;
	/* Message 3 of an FT association carries PMKR1Name; the beacon's RSNE has none. */
	const uint8_t *pmkid = nullptr;
	(void)rsneFtAkms(rsnie, &pmkid);
	if (pmkid && memcmp(pmkid, fr_session.pmkR1Name, kPmkNameLen))
		return 1;
	uint8_t a[kMaxIe], b[kMaxIe];
	size_t alen, blen;
	if (!rsneWithoutPmkid(rsnie, a, &alen) || !rsneWithoutPmkid(ni->ni_rsnie, b, &blen))
		return 1;
	return alen != blen || memcmp(a, b, alen) != 0;
}

/* ---------------------------------------------------------------- scans: transition and FT roam */

/* The BSSs of the current network in the node table, for beacon reports and BTM choices. */
static size_t
fr_collect(struct ieee80211com *ic, Bss *out, struct ieee80211_node **nodes, size_t max, bool sameNetwork)
{
	struct ieee80211_node *ni;
	size_t n = 0;
	const struct ieee80211_node *bss = ic->ic_bss;
	RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
		if (n >= max)
			break;
		if (sameNetwork && bss && (ni->ni_esslen != bss->ni_esslen ||
		    memcmp(ni->ni_essid, bss->ni_essid, ni->ni_esslen)))
			continue;
		Bss &b = out[n];
		b = Bss();
		IEEE80211_ADDR_COPY(b.bssid, ni->ni_bssid);
		b.channel = (uint8_t)ieee80211_chan2ieee(ic, ni->ni_chan);
		b.opClass = opClassFor(b.channel);
		b.rssi = (int8_t)(ni->ni_rssi > 100 ? 0 : (int)ni->ni_rssi - 100);
		b.ssidLength = ni->ni_esslen > 32 ? 32 : ni->ni_esslen;
		memcpy(b.ssid, ni->ni_essid, b.ssidLength);
		b.phyType = (ni->ni_flags & IEEE80211_NODE_HE) ? 14 : (ni->ni_flags & IEEE80211_NODE_VHT) ? 9 :
		    (ni->ni_flags & IEEE80211_NODE_HT) ? 7 : 4;
		for (int i = 0; i < 8; i++) b.tsf |= (uint64_t)ni->ni_tstamp[i] << (8 * i);
		b.beaconInterval = ni->ni_intval;
		b.capinfo = ni->ni_capinfo;
		size_t length;
		b.ies = fr_ies(ni, &length);
		b.iesLength = (uint16_t)(length > 0xffff ? 0xffff : length);
		if (nodes)
			nodes[n] = ni;
		n++;
	}
	return n;
}

static int
fr_rssi(const struct ieee80211_node *ni)
{
	return ni->ni_rssi > 100 ? 0 : (int)ni->ni_rssi - 100;
}

/* The APs of the current network that the station can roam to by FT, without the current one. */
static size_t
fr_roam_targets(struct ieee80211com *ic, const struct ieee80211_node *curbs, Bss *list,
    struct ieee80211_node **nodes, size_t max)
{
	const size_t all = fr_collect(ic, list, nodes, max, true);
	size_t count = 0;
	for (size_t i = 0; i < all; i++) {
		struct ieee80211_node *ni = nodes[i];
		if (ni == curbs || !fr_can_roam_to(ic, ni))
			continue;
		list[count] = list[i];
		nodes[count++] = ni;
	}
	return count;
}

struct ieee80211_node *
ieee80211_fr_end_scan(struct ieee80211com *ic, struct ieee80211_node *selbs,
    struct ieee80211_node **curbsp, int bgscan)
{
	/* A roam that never left (or a scan from SCAN state) ends the old FT attempt. */
	if (fr_session.phase != Session::Idle)
		fr_abort(6);
	if (!bgscan)
		return selbs;
	struct ieee80211_node *curbs = *curbsp;
	const bool roamscan = (ic->ic_flags & IEEE80211_F_DISABLE_BG_AUTO_CONNECT) == 0;
	const bool btmScan = fr_btm_pending;	/* the 802.11v block below clears it */

	if (fr_btm_pending && roamscan && curbs != NULL) {
		static Bss list[48];
		static struct ieee80211_node *nodes[48];
		const size_t count = fr_roam_targets(ic, curbs, list, nodes, 48);
		const int t = chooseBtmTarget(fr_btm, list, count, curbs->ni_bssid, fr_rssi(curbs));
		struct ieee80211_node *target = t >= 0 ? nodes[t] : NULL;
		uint8_t frame[16];
		const uint8_t status = target ? kBtmAccept : kBtmRejectNoCandidate;
		const size_t n = writeBtmResponse(fr_btm.token, status, target ? target->ni_bssid : NULL, frame);
		fr_send_action(ic, ic->ic_bss, frame, n);
		fr_stats.lastBtmStatus = status;
		if (target) {
			fr_stats.btmAccepted++;
			selbs = target;
		} else {
			fr_stats.btmRejected++;
			selbs = curbs;	/* told the AP "no": stay */
		}
		fr_btm_pending = false;
	}

	/*
	 * A roam scan without an 802.11v request on a macOS join. The join named its BSSID, so
	 * ieee80211_node_choose_bss offers only that AP, and after an FT roam that is the AP the station
	 * left: never go back to it just because macOS named it (X1C8 2026-12-16 08:43: the signal recovered
	 * during the scan, the named AP was out of range, three FT authentications went unanswered and the
	 * link dropped). On weak signal the target is chosen here among the FT neighbours of this mobility
	 * domain; otherwise, or with none better, the station stays (selbs = curbs: no switch, and the next
	 * scan waits longer).
	 */
	if (!btmScan && roamscan && curbs != NULL && (ic->ic_flags & IEEE80211_F_DESBSSID) &&
	    fr_ft_node(ic, ic->ic_bss)) {
		if (!fr_cfg.weakRoam || (*ic->ic_node_checkrssi)(ic, curbs)) {
			selbs = curbs;
		} else {
			static Bss list[48];
			static struct ieee80211_node *nodes[48];
			const size_t count = fr_roam_targets(ic, curbs, list, nodes, 48);
			const int currentRssi = fr_rssi(curbs);
			const int t = chooseWeakRoamTarget(list, count, curbs->ni_bssid, currentRssi);
			fr_stats.weakScans++;
			XYLog("%s: weak signal %d dBm, %zu FT neighbours heard, %s\n", __FUNCTION__, currentRssi, count,
			    t >= 0 ? ether_sprintf(nodes[t]->ni_bssid) : "staying");
			selbs = t >= 0 ? nodes[t] : curbs;
			if (t >= 0)
				fr_stats.weakRoams++;
		}
	}

	/* An FT roam inside the mobility domain. */
	if (roamscan && selbs != NULL && curbs != NULL && selbs != curbs && fr_can_roam_to(ic, selbs)) {
		uint8_t snonce[kNonceLen];
		arc4random_buf(snonce, sizeof(snonce));
		fr_session.beginRoam(selbs->ni_bssid, curbs->ni_bssid, snonce);
		fr_stats.ftRoams++;
		fr_trail_n = 0;
		XYLog("%s: FT roam %s -> %s\n", __FUNCTION__, ether_sprintf(curbs->ni_bssid),
		    ether_sprintf(selbs->ni_bssid));
	}
	return selbs;
}

/* Scans that find nothing better back off 500 ms more each time; this keeps a walk within about 10 s. */
#define FR_WEAK_ROAM_FAIL_CAP	10

/*
 * A beacon from a weak ic_bss: start the background roam scan that ieee80211_input.c leaves off once
 * the join named a BSSID. macOS joins always do (WCL sets IEEE80211_F_DESBSSID), so without this the
 * station roamed only when the AP sent an 802.11v request (X1C8, 2026-12-15 23:40: -83 dBm, no roam,
 * beacon loss). The same timeout input.c arms for other joins, and cancels on any frame once the
 * signal is good again.
 */
static void
fr_weak_arm(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	if (!fr_cfg.weakRoam || ic->ic_opmode != IEEE80211_M_STA || ic->ic_state != IEEE80211_S_RUN ||
	    ni != ic->ic_bss || !(ic->ic_flags & IEEE80211_F_DESBSSID) || ic->ic_bgscan_start == NULL ||
	    (ic->ic_flags & IEEE80211_F_BGSCAN) || fr_session.phase != Session::Idle || !fr_ft_node(ic, ni) ||
	    timeout_pending(&ic->ic_bgscan_timeout) || (*ic->ic_node_checkrssi)(ic, ni))
		return;
	if (ic->ic_bgscan_fail > FR_WEAK_ROAM_FAIL_CAP)
		ic->ic_bgscan_fail = FR_WEAK_ROAM_FAIL_CAP;
	timeout_add_msec(&ic->ic_bgscan_timeout, 500 * (ic->ic_bgscan_fail + 1));
}

/* ---------------------------------------------------------------- action frames */

void
ieee80211_fr_action(struct ieee80211com *ic, mbuf_t m, struct ieee80211_node *ni)
{
	fr_load_config();
	if (ic->ic_opmode != IEEE80211_M_STA || ic->ic_state != IEEE80211_S_RUN || ni != ic->ic_bss ||
	    !ni->ni_port_valid)
		return;
	const struct ieee80211_frame *wh = mtod(m, const struct ieee80211_frame *);
	/* In STA mode net80211 credits every management frame to ic_bss: only the AP's count. */
	if (mbuf_len(m) < sizeof(*wh) + 2 || !IEEE80211_ADDR_EQ(wh->i_addr2, ni->ni_bssid) ||
	    !IEEE80211_ADDR_EQ(wh->i_addr3, ni->ni_bssid))
		return;
	const u_int8_t *frm = (const u_int8_t *)&wh[1];
	const size_t length = mbuf_len(m) - sizeof(*wh);
	const uint8_t category = frm[0];
	const uint8_t *body = frm + 1;
	const size_t bodyLength = length - 1;

	if (category == kCatRm && fr_cfg.rrm) {
		static uint8_t out[1400];
		size_t n = 0;
		switch (body[0]) {
		case kRmMeasReq: {
			static Bss list[48];
			const size_t count = fr_collect(ic, list, NULL, 48, false);
			n = answerMeasurementRequest(body, bodyLength, list, count, out, sizeof(out));
			if (n)
				fr_stats.rmBeaconReports++;
			break;
		}
		case kRmLinkReq: {
			const int rssi = ni->ni_rssi > 100 ? 0 : (int)ni->ni_rssi - 100;
			n = answerLinkMeasurement(body, bodyLength, rssi, 15, out, sizeof(out));
			if (n)
				fr_stats.rmLinkReports++;
			break;
		}
		case kRmNeighborRep:
			if (fr_nr_sent && IEEE80211_ADDR_EQ(fr_nr_bssid, ni->ni_bssid)) {
				fr_neighbor_count = parseNeighborResponse(body, bodyLength, fr_nr_token,
				    fr_neighbors, sizeof(fr_neighbors) / sizeof(fr_neighbors[0]));
				fr_stats.rmNeighborReports++;
			}
			break;
		}
		if (n)
			fr_send_action(ic, ni, out, n);
		return;
	}
	if (category == kCatWnm && fr_cfg.wnm && body[0] == kWnmBtmReq) {
		BtmRequest request;
		if (!parseBtmRequest(body, bodyLength, request))
			return;
		fr_stats.btmRequests++;
		XYLog("%s: BSS transition request from %s, mode 0x%x, %zu candidates\n", __FUNCTION__,
		    ether_sprintf(ni->ni_bssid), request.mode, request.candidateCount);
		fr_btm = request;
		fr_btm_pending = true;
		/* The answer goes out when the roam scan ends (ieee80211_fr_end_scan). An association
		 * without FT has nowhere to go: say so at once (it doesn't offer 802.11v either). */
		const bool ft = fr_ft_node(ic, ni);
		if (ft)
			ieee80211_begin_bgscan(&ic->ic_if);
		if (!ft || !(ic->ic_flags & IEEE80211_F_BGSCAN)) {
			uint8_t frame[16];
			const uint8_t status = ft ? kBtmRejectUnspecified : kBtmRejectNoCandidate;
			const size_t n = writeBtmResponse(request.token, status, NULL, frame);
			fr_send_action(ic, ni, frame, n);
			fr_stats.btmRejected++;
			fr_stats.lastBtmStatus = status;
			fr_btm_pending = false;
		}
	}
}

void
ieee80211_fr_beacon(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	fr_load_config();
	fr_weak_arm(ic, ni);
	/* Ask for the neighbour report once the link is up. */
	if (fr_nr_sent || ic->ic_state != IEEE80211_S_RUN || ni != ic->ic_bss || !ni->ni_port_valid)
		return;
	size_t length;
	const uint8_t *ies = fr_ies(ni, &length);
	if (!fr_cfg.rrm || !apHasNeighborReport(ies, length))
		return;
	uint8_t frame[3];
	fr_nr_token = (uint8_t)(fr_nr_token + 1) ? (uint8_t)(fr_nr_token + 1) : 1;
	const size_t n = writeNeighborRequest(fr_nr_token, frame);
	fr_send_action(ic, ni, frame, n);
	IEEE80211_ADDR_COPY(fr_nr_bssid, ni->ni_bssid);
	fr_nr_sent = true;
	fr_stats.rmNeighborRequests++;
}

/* ---------------------------------------------------------------- from AirportItlwm */

void
ieee80211_fr_join_reset(struct ieee80211com *ic)
{
	fr_session.reset();
	explicit_bzero(fr_xxkey, sizeof(fr_xxkey));
	fr_have_xxkey = false;
	fr_keys_pending = false;
	fr_blocked = false;
	fr_btm_pending = false;
	fr_nr_sent = false;
	fr_neighbor_count = 0;
}

void
ieee80211_fr_set_msk(struct ieee80211com *ic, const u_int8_t *msk, size_t length)
{
	if (length < 64)
		return;
	memcpy(fr_xxkey, msk + 32, sizeof(fr_xxkey));
	fr_have_xxkey = true;
	fr_msk64_seen = true;
}

void
ieee80211_fr_trace(struct ieee80211com *ic, int ostate, int nstate, int err)
{
	if (fr_session.phase == Session::Idle || fr_trail_n >= sizeof(fr_trail))
		return;
	fr_trail[fr_trail_n++] = (uint8_t)(((ostate & 7) << 4) | (nstate & 7) | (err ? 0x80 : 0));
	XYLog("%s: FT roam phase %d, state %d -> %d, error %d\n", __FUNCTION__, (int)fr_session.phase,
	    ostate, nstate, err);
}

/* A step of the AP switch before the card sees it, in the same trail (state bytes stay below 0x50):
 * 0x5N switch armed with the old node's reference count N (capped at 14; 0 means nothing is left
 * to release it), 0x5f deauth not sent, 0x60 switch ran, 0x61-0x63 switch gave up (background scan
 * already over, new AP gone, old AP gone), 0x64 switch forced by fr_switch_timeout, 0x65 link kept up for the roam, 0x66 deauth or disassoc from the old AP dropped, 0x70 card task
 * finished after a reset or shutdown. */
void
ieee80211_fr_note(struct ieee80211com *ic, int code)
{
	if (fr_session.phase == Session::Idle || fr_trail_n >= sizeof(fr_trail))
		return;
	fr_trail[fr_trail_n++] = (uint8_t)code;
	XYLog("%s: FT roam phase %d, step 0x%02x\n", __FUNCTION__, (int)fr_session.phase, code);
}

/*
 * net80211 switches to the new AP from the old node's unref callback: once the deauth and every data
 * frame still holding ic_bss have completed. On the X1C8 (AX201) ic_bss held 14 or more references
 * when the switch was armed and the callback never ran (trail 5e), so the station stayed on the AP it
 * had just deauthenticated, with data blocked, until a full rescan. Newer OpenBSD has the driver say
 * when Tx has stopped instead; here, for an FT roam only, the switch is forced after kFrSwitchMs.
 * join_bss copies the new AP into ic_bss (node_cleanup frees the argument); the fields are cleared
 * afterwards as ieee80211_release_node does after the callback.
 */
void	ieee80211_node_switch_bss(struct ieee80211com *, struct ieee80211_node *);	/* node.c */
static const int kFrSwitchMs = 100;
static CTimeout *fr_switch_to;

static void
fr_switch_timeout(void *arg)
{
	struct ieee80211com *ic = (struct ieee80211com *)arg;
	int s = splnet();
	struct ieee80211_node *ni = ic->ic_bss;
	if (fr_session.phase != Session::Idle && ni != NULL && ni->ni_unref_cb == ieee80211_node_switch_bss) {
		ieee80211_fr_note(ic, 0x64);
		ni->ni_unref_cb = NULL;
		ieee80211_node_switch_bss(ic, ni);
		ni->ni_unref_arg = NULL;
		ni->ni_unref_arg_size = 0;
	}
	splx(s);
}

void
ieee80211_fr_switch_armed(struct ieee80211com *ic)
{
	const u_int refs = ic->ic_bss->ni_refcnt;
	ieee80211_fr_note(ic, 0x50 | (refs > 14 ? 14 : refs));
	if (fr_session.phase == Session::Idle)
		return;
	if (fr_switch_to == NULL)
		timeout_set(&fr_switch_to, fr_switch_timeout, ic);
	timeout_add_msec(&fr_switch_to, refs ? kFrSwitchMs : 5);   /* nothing left to send: switch now */
}

/*
 * ieee80211_newstate reports the link down on every transition. On Tahoe and Sequoia that reaches
 * macOS's WCL controller as a LinkStatus down, and it answers at once by leaving the network: on the
 * X1C8 a SCAN arrived 2 ms after the FT authentication went out, so the target AP's answer was never
 * waited for. An FT roam keeps the link up through its own steps (RUN -> AUTH -> ASSOC and the
 * ASSOC -> RUN after the reassociation); anything else, a failed roam's SCAN included, reports it.
 * Data stays blocked meanwhile: there is no pairwise key for the new AP until the reassociation.
 */
static bool fr_link_held;

int
ieee80211_fr_keep_link(struct ieee80211com *ic, int nstate)
{
	const bool roamStep = fr_session.phase != Session::Idle &&
	    (nstate == IEEE80211_S_AUTH || nstate == IEEE80211_S_ASSOC);
	if (ic->ic_opmode != IEEE80211_M_STA || ic->ic_if.if_link_state != LINK_STATE_UP ||
	    !(roamStep || (fr_link_held && nstate == IEEE80211_S_RUN))) {
		fr_link_held = false;
		return 0;
	}
	if (!fr_link_held)
		ieee80211_fr_note(ic, 0x65);
	fr_link_held = nstate != IEEE80211_S_RUN;
	return 1;
}

/*
 * net80211's AP switch deauthenticates from the old AP first. FT doesn't (the new AP's distribution
 * system ends the old association), and on the X1C8 the old AP answered every frame after it with a
 * deauthentication (reason 7, class 3 frame from a station it no longer knew). That reached macOS, which
 * left the network in the middle of the roam (2026-12-15 08:22). The AP being left is therefore not
 * told, and what it still sends while the roam runs is dropped (step 0x66).
 */
int
ieee80211_fr_roaming(struct ieee80211com *ic)
{
	return ic->ic_opmode == IEEE80211_M_STA && fr_session.phase != Session::Idle;
}

int
ieee80211_fr_from_old_ap(struct ieee80211com *ic, const struct ieee80211_frame *wh)
{
	if (!ieee80211_fr_roaming(ic) || !IEEE80211_ADDR_EQ(wh->i_addr2, fr_session.current) ||
	    fr_session.roamingTo(wh->i_addr2))
		return 0;
	ieee80211_fr_note(ic, 0x66);
	return 1;
}

size_t
ieee80211_fr_describe(char *buf, size_t size)
{
	fr_load_config();
	char trail[3 * sizeof(fr_trail) + 1] = "-";
	for (uint8_t i = 0; i < fr_trail_n; i++)
		snprintf(trail + 3 * i, sizeof(trail) - 3 * i, "%02x%s", fr_trail[i], i + 1 < fr_trail_n ? "," : "");
	int n = snprintf(buf, size,
	    "ft=%d rrm=%d wnm=%d weakroam=%d ft8021x=%d rule=%s session=%s akm=%u mdid=%02x%02x r0=%d phase=%d "
	    "initial=%u initialFailed=%u roams=%u roamsDone=%u authFailed=%u reassocFailed=%u blocked=%u "
	    "beaconReports=%u linkReports=%u nrRequests=%u nrReports=%u neighbors=%zu "
	    "btmRequests=%u btmAccepted=%u btmRejected=%u lastBtmStatus=%u weakScans=%u weakRoams=%u "
	    "authSent=%u authRx=%u authIgnored=%u lastIgnore=0x%02x reassocSent=%u aborts=%u "
	    "lastAbort=%u lastAbortPhase=%u lastAbortState=0x%02x trail=%s",
	    fr_cfg.ft, fr_cfg.rrm, fr_cfg.wnm, fr_cfg.weakRoam, fr_cfg.ft8021x && (fr_msk64_seen || fr_cfg.ft8021xForced),
	    fr_cfg.rule ? fr_cfg.rule : "unread",
	    fr_session.active ? "on" : "off", fr_session.akm, fr_session.mde.mdid[0], fr_session.mde.mdid[1],
	    fr_session.haveR0, fr_session.phase,
	    fr_stats.ftInitial, fr_stats.ftInitialFailed, fr_stats.ftRoams, fr_stats.ftRoamsDone,
	    fr_stats.ftAuthFailed, fr_stats.ftReassocFailed, fr_stats.ftBlocked,
	    fr_stats.rmBeaconReports, fr_stats.rmLinkReports, fr_stats.rmNeighborRequests,
	    fr_stats.rmNeighborReports, fr_neighbor_count, fr_stats.btmRequests, fr_stats.btmAccepted,
	    fr_stats.btmRejected, fr_stats.lastBtmStatus, fr_stats.weakScans, fr_stats.weakRoams,
	    fr_stats.ftAuthSent, fr_stats.ftAuthRx, fr_stats.ftAuthIgnored, fr_stats.lastIgnore,
	    fr_stats.ftReassocSent, fr_stats.ftAborts, fr_stats.lastAbort, fr_stats.lastAbortPhase,
	    fr_stats.lastAbortState, trail);
	return n < 0 ? 0 : (size_t)n;
}

#endif /* USE_APPLE_SUPPLICANT */
