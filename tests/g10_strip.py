"""The source as it was before WPA3-Enterprise 192-bit mode (docs/WPA2-ENTERPRISE-PLAN.md G10).

strip(path, text) undoes exactly the G10 lines in the shared files, so the older differential tests
(enterprise_pmf.py, enterprise_v2_differential.py) keep checking the joins they cover against the
code as it was. tests/suiteb_differential.py proves strip(new) is byte-for-byte the pre-G10 file, so
nothing else can hide in these files.
"""

# (G10 text, text it replaced), applied in order. Each G10 text must occur exactly once.
REPLACEMENTS = {
    "itl80211/openbsd/net80211/ieee80211_crypto.c": [
        ("\t\treturn IEEE80211_SUITEB_KEYLEN(cipher);\n", "\t\treturn 0;\n"),
        ("        error = IEEE80211_SUITEB_SET_KEY(ic, k);\n", "        error = EINVAL;\n"),
        ("        IEEE80211_SUITEB_DELETE_KEY(ic, k);    /* should not get there */\n",
         "        /* should not get there */\n"),
        ("       IEEE80211_SUITEB_RXKEY(ic, m)    /* retrieve integrity group key id from MMIE */\n",
         "       /* retrieve integrity group key id from MMIE */\n"),
        ("\t\tIEEE80211_SUITEB_ENCRYPT(ic, m0, k)    /* should not get there */\n",
         "\t\t/* should not get there */\n"),
        ("        IEEE80211_SUITEB_DECRYPT(ic, m0, k)    /* key not defined */\n",
         "        /* key not defined */\n"),
    ],
    "itl80211/openbsd/net80211/ieee80211_input.c": [
        ("    return IEEE80211_SUITEB_CIPHER(selector);    /* ignore unknown ciphers (G10: Suite-B on WCL) */\n",
         "    return IEEE80211_CIPHER_NONE;    /* ignore unknown ciphers */\n"),
        ("    return IEEE80211_SUITEB_AKM(selector);    /* ignore unknown AKMs (G10: Suite-B on WCL) */\n",
         "    return IEEE80211_AKM_NONE;    /* ignore unknown AKMs */\n"),
        ("    if (!IEEE80211_SUITEB_MGMT_OK(rsn->rsn_groupmgmtcipher))\n",
         "    if (rsn->rsn_groupmgmtcipher != IEEE80211_CIPHER_BIP)\n"),
    ],
    "itl80211/openbsd/net80211/ieee80211_node.c": [
        ("    IEEE80211_SUITEB_MATCH(ic, ni, fail) if (ic->ic_flags & IEEE80211_F_RSNON) {\n",
         "    if (ic->ic_flags & IEEE80211_F_RSNON) {\n"),
        ("    IEEE80211_SUITEB_CHOOSE(ic, ni)    /* filter out unsupported protocol versions */\n",
         "    /* filter out unsupported protocol versions */\n"),
    ],
    "itl80211/openbsd/net80211/ieee80211_output.c": [
        ("\tIEEE80211_SUITEB_ADD_RSN(frm, ic, ni, wpa) const u_int8_t *oui = wpa ? MICROSOFT_OUI : IEEE80211_OUI;\n",
         "\tconst u_int8_t *oui = wpa ? MICROSOFT_OUI : IEEE80211_OUI;\n"),
    ],
    "itl80211/openbsd/net80211/ieee80211_pae_input.c": [
        ("    ic->ic_stats.is_rx_eapol_key++; IEEE80211_SUITEB_EAPOL(ic, m, ni)\n",
         "    ic->ic_stats.is_rx_eapol_key++;\n"),
        ("\tIEEE80211_SUITEB_RX_NOTE(ic, ni, m)\n", ""),
    ],
    "AirportItlwm/WCL/WCL.cpp": [
        ("""    if (!key)
        return kIOReturnBadArgument;
    auto ic = fHalService->get80211Controller();
    // A 192-bit join takes a 48-byte PMK into its own slot (plan G10).
    if (ic->ic_wcl_suiteb)
        return installWCLSuiteBKey(key);
    if (!AirportWCL::validCipherKey(key->key_cipher_type, key->key_len,
            key->key_flags, key->key_index, key->key_rsc_len))
        return kIOReturnBadArgument;
    auto ni = ic->ic_bss;
""", """    if (!key || !AirportWCL::validCipherKey(key->key_cipher_type, key->key_len,
            key->key_flags, key->key_index, key->key_rsc_len))
        return kIOReturnBadArgument;
    auto ic = fHalService->get80211Controller();
    auto ni = ic->ic_bss;
"""),
        ("""IOReturn AirportItlwmSkywalkInterface::installWCLSuiteBKey(apple80211_key *key)
{
    if (!AirportWCL::validSuiteBKey(key->key_cipher_type, key->key_len, key->key_rsc_len))
        return kIOReturnBadArgument;
    auto ic = fHalService->get80211Controller();
    auto ni = ic->ic_bss;
    if (!ic->ic_wcl_enterprise || !ni || ic->ic_state != IEEE80211_S_RUN)
        return kIOReturnNotReady;
    if (ni->ni_rsnakms != IEEE80211_AKM_8021X_SUITEB_192)
        return kIOReturnBadArgument;
    uint8_t any = 0;
    for (auto byte : key->key_ea.octet) any |= byte;
    if (any && !IEEE80211_ADDR_EQ(key->key_ea.octet, ni->ni_bssid))
        return kIOReturnBadArgument;
    // key[32] is followed by pad[30] in struct apple80211_key, so the first 48 bytes are present.
    static_assert(__offsetof(apple80211_key, key) + 48 <= sizeof(apple80211_key), "Suite-B PMK");
    return ieee80211_suiteb_install_pmk(ic, ni, key->key, AirportWCL::kSuiteBPmkLength) == 0 ?
        kIOReturnSuccess : kIOReturnBadArgument;
}

""", ""),
        ("    bool suiteB = AirportWCL::suiteBJoin(join);   // WPA3-Enterprise 192-bit (plan G10)\n", ""),
        ("    ic->ic_wcl_enterprise = enterprise;\n    ieee80211_suiteb_configure(ic, 0);\n",
         "    ic->ic_wcl_enterprise = enterprise;\n"),
        ("""        itlWCLTrace('E', join.upperAuth, ((ic->ic_caps & IEEE80211_C_MFP) ? 1 : 0) | (suiteB ? 2 : 0),
                    join.rsnLength);
""", "        itlWCLTrace('E', join.upperAuth, (ic->ic_caps & IEEE80211_C_MFP) ? 1 : 0, join.rsnLength);\n"),
        ("""        // 192-bit: AKM 12, GCMP-256 and BIP-GMAC-256 replace what setwpaparms set (plan G10).
        if (suiteB)
            ieee80211_suiteb_configure(ic, 1);
""", ""),
        ("        } else if (!suiteB && join.keyLength == IEEE80211_PMK_LEN) {\n",
         "        } else if (join.keyLength == IEEE80211_PMK_LEN) {\n"),
    ],
}
# Lines G10 added after `ic->ic_wcl_enterprise = false;` (every place a join ends): removed wherever they are.
WCL_CLEAR = "ieee80211_suiteb_configure(ic, 0);   // plan G10\n"
WCL_CLEAR_COUNT = 4


def strip(path, text):
    for new, old in REPLACEMENTS.get(path, []):
        assert text.count(new) == 1, f"{path}: G10 text not found once: {new[:60]!r}"
        text = text.replace(new, old)
    if path == "AirportItlwm/WCL/WCL.cpp":
        lines = text.split("\n")
        kept = [line for line in lines if line.strip() + "\n" != WCL_CLEAR]
        assert len(lines) - len(kept) == WCL_CLEAR_COUNT, "G10 clears moved"
        text = "\n".join(kept)
    return text
