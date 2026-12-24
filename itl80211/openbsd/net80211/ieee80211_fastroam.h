/*
 * 802.11r/k/v for the station (ieee80211_fastroam.c, protocol in include/FastRoam.hpp,
 * docs/FAST-ROAMING.md). Included at the end of ieee80211_proto.h.
 *
 * Every hook sits on a line that already existed, so the Ventura build (USE_APPLE_SUPPLICANT, Apple's
 * supplicant) keeps its __LINE__ stamps; there each hook below is the expression the line had before.
 */
#ifndef _NET80211_IEEE80211_FASTROAM_H_
#define _NET80211_IEEE80211_FASTROAM_H_

struct ieee80211com;
struct ieee80211_node;
struct ieee80211_frame;
struct ieee80211_ptk;
struct ieee80211_pmk;

#ifndef USE_APPLE_SUPPLICANT

/* ieee80211_choose_rsnparams: pick FT-PSK/FT-802.1X; nonzero skips the plain AKM choice. */
int	ieee80211_fr_choose(struct ieee80211com *, struct ieee80211_node *);
/* A beacon refresh of the associated node puts back the FT AKM the association uses. */
u_int32_t ieee80211_fr_beacon_akms(struct ieee80211com *, struct ieee80211_node *, u_int32_t);
/* (Re)Association Request: RSNE (+MDE, +FTE on an FT roam), RM/extended capabilities. */
u_int8_t *ieee80211_fr_add_rsn(u_int8_t *, struct ieee80211com *, struct ieee80211_node *);
u_int8_t *ieee80211_fr_add_caps(u_int8_t *, struct ieee80211com *, struct ieee80211_node *);
u_int16_t ieee80211_fr_capinfo(struct ieee80211com *, struct ieee80211_node *);
u_int	ieee80211_fr_assoc_extra(struct ieee80211com *, struct ieee80211_node *);
int	ieee80211_fr_assoc_type(struct ieee80211com *, struct ieee80211_node *);
const u_int8_t *ieee80211_fr_current_ap(struct ieee80211com *);
/* FT authentication. */
int	ieee80211_fr_auth_wanted(struct ieee80211com *, struct ieee80211_node *, u_int16_t);
mbuf_t	ieee80211_fr_get_auth(struct ieee80211com *, struct ieee80211_node *);
int	ieee80211_fr_recv_auth(struct ieee80211com *, const struct ieee80211_frame *,
	    const u_int8_t *, int, struct ieee80211_node *, u_int16_t, u_int16_t);
/* (Re)Association Response: negative refuses the association. */
int	ieee80211_fr_assoc_resp(struct ieee80211com *, struct ieee80211_node *,
	    const u_int8_t *, const u_int8_t *);
/* From ieee80211_recv_assoc_resp, an error status: ends an FT roam the target refused. */
void	ieee80211_fr_assoc_refused(struct ieee80211com *, const struct ieee80211_frame *,
	    struct ieee80211_node *, u_int16_t);
/* RUN after an FT roam: installs the keys; nonzero when the port is open. */
int	ieee80211_fr_run(struct ieee80211com *, struct ieee80211_node *);
/* 4-way handshake of an initial mobility domain association. */
void	ieee80211_fr_derive_ptk(struct ieee80211com *, struct ieee80211_node *, int,
	    const u_int8_t *, const u_int8_t *, const u_int8_t *, const u_int8_t *,
	    const u_int8_t *, struct ieee80211_ptk *);
struct ieee80211_pmk *ieee80211_fr_pmksa_find(struct ieee80211com *, struct ieee80211_node *,
	    const u_int8_t *);
u_int	ieee80211_fr_msg2_extra(struct ieee80211com *, struct ieee80211_node *);
u_int8_t *ieee80211_fr_msg2_ies(u_int8_t *, struct ieee80211com *, struct ieee80211_node *);
int	ieee80211_fr_rsnie_mismatch(struct ieee80211com *, struct ieee80211_node *,
	    const u_int8_t *, int);
/* ieee80211_end_scan: BSS transition target, FT roam start. */
struct ieee80211_node *ieee80211_fr_end_scan(struct ieee80211com *, struct ieee80211_node *,
	    struct ieee80211_node **, int);
/* Radio measurement and WNM action frames; beacons of the associated AP. */
void	ieee80211_fr_action(struct ieee80211com *, mbuf_t, struct ieee80211_node *);
void	ieee80211_fr_beacon(struct ieee80211com *, struct ieee80211_node *);
/* From AirportItlwm: a new join, an MSK, the state for the I/O Registry. */
void	ieee80211_fr_join_reset(struct ieee80211com *);
void	ieee80211_fr_set_msk(struct ieee80211com *, const u_int8_t *, size_t);
size_t	ieee80211_fr_describe(char *, size_t);
/* From the iwx state task: each state change (and its error) during an FT roam, for ItlwmFastRoam. */
void	ieee80211_fr_trace(struct ieee80211com *, int, int, int);
/* From node.c and the iwx state task: a step of the AP switch, for the same trail. */
void	ieee80211_fr_note(struct ieee80211com *, int);
/* From node.c once the switch to the new AP waits on the old node: forces it if that never comes. */
void	ieee80211_fr_switch_armed(struct ieee80211com *);
/* From ieee80211_newstate: nonzero to leave the link up for this transition (an FT roam's own steps). */
int	ieee80211_fr_keep_link(struct ieee80211com *, int);
/* From ieee80211_end_scan: nonzero while an FT roam it just started is on (no deauth to the old AP). */
int	ieee80211_fr_roaming(struct ieee80211com *);
/* From ieee80211_recv_deauth/disassoc: nonzero to drop a frame the AP being left sent during an FT roam. */
int	ieee80211_fr_from_old_ap(struct ieee80211com *, const struct ieee80211_frame *);
/*
 * From ieee80211_recv_deauth, after the deauth event reached macOS: nonzero when macOS has left the
 * network in answer (leaveWCLNetwork cleared the wanted SSID, the keys and the PSK and went to SCAN).
 * net80211's own RUN -> AUTH must not follow it: it would rejoin the same AP without security, be
 * refused (status 45 on the X1C8) and hold off the next scan for about 15 s.
 */
#define ieee80211_fr_left(ic)	((ic)->ic_opmode == IEEE80211_M_STA && (ic)->ic_des_esslen == 0)

#else	/* Ventura: the expressions the hooked lines had before */

#define ieee80211_fr_choose(ic, ni)			0
#define ieee80211_fr_beacon_akms(ic, ni, akms)		(akms)
#define ieee80211_fr_add_rsn(frm, ic, ni)		ieee80211_add_rsn(frm, ic, ni)
#define ieee80211_fr_add_caps(frm, ic, ni)		(frm)
#define ieee80211_fr_capinfo(ic, ni)			0
#define ieee80211_fr_assoc_extra(ic, ni)		0
#define ieee80211_fr_assoc_type(ic, ni)			IEEE80211_FC0_SUBTYPE_ASSOC_REQ
#define ieee80211_fr_current_ap(ic)			((ic)->ic_bss->ni_bssid)
#define ieee80211_fr_auth_wanted(ic, ni, seq)		0
#define ieee80211_fr_get_auth(ic, ni)			NULL
#define ieee80211_fr_recv_auth(ic, wh, frm, len, ni, seq, status)	0
#define ieee80211_fr_assoc_resp(ic, ni, frm, efrm)	0
#define ieee80211_fr_assoc_refused(ic, wh, ni, status)	do {} while (0)
#define ieee80211_fr_run(ic, ni)			0
#define ieee80211_fr_derive_ptk(ic, ni, akm, pmk, aa, spa, an, sn, ptk) \
	ieee80211_derive_ptk((enum ieee80211_akm)(akm), pmk, aa, spa, an, sn, ptk)
#define ieee80211_fr_pmksa_find(ic, ni, pmkid)		ieee80211_pmksa_find(ic, ni, pmkid)
#define ieee80211_fr_msg2_extra(ic, ni)			0
#define ieee80211_fr_msg2_ies(frm, ic, ni)		ieee80211_add_rsn(frm, ic, ni)
#define ieee80211_fr_rsnie_mismatch(ic, ni, rsnie, plain)	(plain)
#define ieee80211_fr_end_scan(ic, selbs, curbs, bgscan)	(selbs)
#define ieee80211_fr_action(ic, m, ni)			do {} while (0)
#define ieee80211_fr_beacon(ic, ni)			do {} while (0)
#define ieee80211_fr_trace(ic, ostate, nstate, err)	do {} while (0)
#define ieee80211_fr_note(ic, code)			do {} while (0)
#define ieee80211_fr_switch_armed(ic)			do {} while (0)
#define ieee80211_fr_keep_link(ic, nstate)		0
#define ieee80211_fr_left(ic)				0
#define ieee80211_fr_roaming(ic)			0
#define ieee80211_fr_from_old_ap(ic, wh)		0

#endif	/* USE_APPLE_SUPPLICANT */

#endif	/* _NET80211_IEEE80211_FASTROAM_H_ */
