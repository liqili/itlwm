/*
 * WPA3-Enterprise 192-bit mode (802.1X Suite-B, AKM 00-0F-AC:12) for WCL joins:
 * docs/WPA2-ENTERPRISE-PLAN.md G10.
 *
 * Every hook below sits on a line net80211 already had, and expands to nothing (or to the value
 * that line had before) unless AIRPORT_WCL is defined. On WCL each one acts only while a Suite-B
 * join is configured (ic_wcl_suiteb, or ieee80211_suiteb_active where no ieee80211com is at
 * hand), so every other join runs the code it ran before. Ventura (V1) does not compile
 * ieee80211_suiteb.c and its kext stays byte-identical.
 */
#ifndef _NET80211_IEEE80211_SUITEB_H_
#define _NET80211_IEEE80211_SUITEB_H_

#ifdef AIRPORT_WCL

/* Set by ieee80211_suiteb_configure while a Suite-B join is configured. */
extern int ieee80211_suiteb_active;

enum ieee80211_cipher ieee80211_suiteb_parse_cipher(const u_int8_t selector[4]);
enum ieee80211_akm ieee80211_suiteb_parse_akm(const u_int8_t selector[4]);
int ieee80211_suiteb_keylen(enum ieee80211_cipher);
int ieee80211_suiteb_is_cipher(enum ieee80211_cipher);
int ieee80211_suiteb_set_key(struct ieee80211com *, struct ieee80211_key *);
void ieee80211_suiteb_delete_key(struct ieee80211com *, struct ieee80211_key *);
mbuf_t ieee80211_suiteb_encrypt(struct ieee80211com *, mbuf_t, struct ieee80211_key *);
mbuf_t ieee80211_suiteb_decrypt(struct ieee80211com *, mbuf_t, struct ieee80211_key *);
struct ieee80211_key *ieee80211_suiteb_get_igtk(struct ieee80211com *, mbuf_t);
int ieee80211_suiteb_match(struct ieee80211com *, const struct ieee80211_node *);
void ieee80211_suiteb_choose(struct ieee80211com *, struct ieee80211_node *);
u_int8_t *ieee80211_suiteb_add_rsn_body(u_int8_t *, struct ieee80211com *,
    const struct ieee80211_node *);
void ieee80211_suiteb_eapol_input(struct ieee80211com *, mbuf_t, struct ieee80211_node *);
void ieee80211_suiteb_rx_note(struct ieee80211com *, struct ieee80211_node *, mbuf_t);

/* Turn Suite-B on for the join being configured, or off; off also forgets the PMK and PTK. */
void ieee80211_suiteb_configure(struct ieee80211com *, int on);
/* The PMK for ni (the first 48 bytes of key); answers a Message 1 that arrived before it. */
int ieee80211_suiteb_install_pmk(struct ieee80211com *, struct ieee80211_node *,
    const u_int8_t *key, size_t length);

/* ieee80211_input.c */
#define IEEE80211_SUITEB_CIPHER(selector)	ieee80211_suiteb_parse_cipher(selector)
#define IEEE80211_SUITEB_AKM(selector)		ieee80211_suiteb_parse_akm(selector)
#define IEEE80211_SUITEB_MGMT_OK(c)	((c) == IEEE80211_CIPHER_BIP || \
	(ieee80211_suiteb_active && (c) == IEEE80211_CIPHER_BIP_GMAC_256))
/* ieee80211_node.c */
#define IEEE80211_SUITEB_MATCH(ic, ni, fail)	if ((ic)->ic_wcl_suiteb) \
	(fail) |= ieee80211_suiteb_match(ic, ni); else
#define IEEE80211_SUITEB_CHOOSE(ic, ni)	if ((ic)->ic_wcl_suiteb) { \
	ieee80211_suiteb_choose(ic, ni); return; }
/* ieee80211_output.c */
#define IEEE80211_SUITEB_ADD_RSN(frm, ic, ni, wpa)	if ((ic)->ic_wcl_suiteb && !(wpa)) \
	return ieee80211_suiteb_add_rsn_body(frm, ic, ni);
/* ieee80211_crypto.c */
#define IEEE80211_SUITEB_KEYLEN(c)	ieee80211_suiteb_keylen(c)
#define IEEE80211_SUITEB_SET_KEY(ic, k)	ieee80211_suiteb_set_key(ic, k)
#define IEEE80211_SUITEB_DELETE_KEY(ic, k)	ieee80211_suiteb_delete_key(ic, k)
#define IEEE80211_SUITEB_ENCRYPT(ic, m0, k)	if (ieee80211_suiteb_is_cipher((k)->k_cipher)) { \
	(m0) = ieee80211_suiteb_encrypt(ic, m0, k); break; }
#define IEEE80211_SUITEB_DECRYPT(ic, m0, k)	if (ieee80211_suiteb_is_cipher((k)->k_cipher)) { \
	(m0) = ieee80211_suiteb_decrypt(ic, m0, k); break; }
#define IEEE80211_SUITEB_RXKEY(ic, m)	if ((ic)->ic_wcl_suiteb) \
	return ieee80211_suiteb_get_igtk(ic, m);
/* ieee80211_pae_input.c */
#define IEEE80211_SUITEB_EAPOL(ic, m, ni)	if ((ic)->ic_wcl_suiteb) { \
	ieee80211_suiteb_eapol_input(ic, m, ni); return; }
#define IEEE80211_SUITEB_RX_NOTE(ic, ni, m)	if ((ic)->ic_wcl_suiteb) { \
	ieee80211_suiteb_rx_note(ic, ni, m); return; }

#else	/* !AIRPORT_WCL: the lines as they were */

#define IEEE80211_SUITEB_CIPHER(selector)	IEEE80211_CIPHER_NONE
#define IEEE80211_SUITEB_AKM(selector)		IEEE80211_AKM_NONE
#define IEEE80211_SUITEB_MGMT_OK(c)	((c) == IEEE80211_CIPHER_BIP)
#define IEEE80211_SUITEB_MATCH(ic, ni, fail)
#define IEEE80211_SUITEB_CHOOSE(ic, ni)
#define IEEE80211_SUITEB_ADD_RSN(frm, ic, ni, wpa)
#define IEEE80211_SUITEB_KEYLEN(c)	0
#define IEEE80211_SUITEB_SET_KEY(ic, k)	EINVAL
#define IEEE80211_SUITEB_DELETE_KEY(ic, k)
#define IEEE80211_SUITEB_ENCRYPT(ic, m0, k)
#define IEEE80211_SUITEB_DECRYPT(ic, m0, k)
#define IEEE80211_SUITEB_RXKEY(ic, m)
#define IEEE80211_SUITEB_EAPOL(ic, m, ni)
#define IEEE80211_SUITEB_RX_NOTE(ic, ni, m)

#endif	/* AIRPORT_WCL */

#endif	/* _NET80211_IEEE80211_SUITEB_H_ */
