#!/usr/bin/env python3
"""WPA3-Enterprise 192-bit mode (docs/WPA2-ENTERPRISE-PLAN.md G10) leaves every other join as it was.

1. Source: in each shared file G10 touched, undoing exactly the G10 lines (tests/g10_strip.py) gives
   the pre-G10 file (BASE) byte for byte. Nothing else changed there, apart from the LATER lines below.
2. Targets without WCL (Ventura, Sonoma): each hooked line, preprocessed with the header's non-WCL
   macros, is token for token the line it replaced. The two exceptions are checked by value instead:
   MGMT_OK is `!(c == BIP)` for `c != BIP` (every cipher value tried), and DELETE_KEY leaves an empty
   statement. (Ventura's kext is also byte-identical: tools/build.py prints its hash.)
3. WCL targets with no Suite-B join configured:
   - every hook that changes control flow is guarded by ic_wcl_suiteb (or, in the crypto switch
     defaults, by ieee80211_suiteb_is_cipher), so with the flag off the next statement is the old one;
   - the always-called helpers, run from their real bodies in ieee80211_suiteb.c: with Suite-B off,
     every RSN selector (any OUI, every suite type) parses to NONE as before, MGMT_OK is c == BIP,
     and keylen/set_key/delete_key/is_cipher give the old default for every pre-G10 cipher.
4. WCL's join decision: classifyLegacyAuth from BASE and from the working tree over every auth-bit
   pair, key length, key cipher and RSN element: identical except a 48-byte PMK/PMKSA on an element
   with AKM 12 (refused before, now a Suite-B join); suiteBJoin is false for every element without
   AKM 12 and for every non-enterprise join.
"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from g10_strip import REPLACEMENTS, strip

root = Path(__file__).resolve().parents[1]
BASE = sys.argv[1] if len(sys.argv) > 1 else "286840b"
NET = "itl80211/openbsd/net80211/"


def git_show(path):
    return subprocess.run(["git", "-C", str(root), "show", f"{BASE}:{path}"], check=True,
                          capture_output=True, text=True).stdout


def body(source, signature):
    opening = source.index("{", source.index(signature))
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[opening:end]


# --- 1. source ---------------------------------------------------------------------------------
# Lines changed after G10 for something else, (now, before), undone too: each must be there exactly once.
LATER = {
    # Fast roaming: a refused FT reassociation ends the roam (ieee80211_fr_assoc_refused). It acts only
    # while an FT roam waits for its reassociation response; tests/fastroam_roam_sim.py covers it.
    NET + "ieee80211_input.c": [
        ("ic->ic_stats.is_rx_auth_fail++; ieee80211_fr_assoc_refused(ic, wh, ni, status);\n",
         "ic->ic_stats.is_rx_auth_fail++;\n"),
    ],
}
for path in REPLACEMENTS:
    text = (root / path).read_text()
    for now, before in LATER.get(path, []):
        assert text.count(now) == 1, (path, now)
        text = text.replace(now, before)
    assert strip(path, text) == git_show(path), f"{path} changed beyond the G10 lines"

header = (root / NET / "ieee80211_suiteb.h").read_text()
wcl_part, plain_part = header.split("#else\t/* !AIRPORT_WCL: the lines as they were */")


def preprocess(directory, text, defines=()):
    src = Path(directory) / "line.c"
    src.write_text(text)
    out = subprocess.run(["xcrun", "clang", "-E", "-P", *defines, "-I" + str(root / "itl80211/openbsd"), str(src)],
                         check=True, capture_output=True, text=True).stdout
    return out.split()


def tokens(directory, line):
    # Every token, so `a!=b` and `a != b` compare equal and `(c)` does not.
    raw = " ".join(preprocess(directory, "#include <net80211/ieee80211_suiteb.h>\n" + line))
    return re.findall(r"[A-Za-z_]\w*|\d\w*|->|\+\+|--|[!=<>]=|&&|\|\||\S", raw)


# --- 2. targets without WCL ----------------------------------------------------------------------
checked = 0
with tempfile.TemporaryDirectory(prefix="suiteb-diff-") as d:
    for path, pairs in REPLACEMENTS.items():
        if not path.startswith(NET):
            continue
        for new, old in pairs:
            n, o = tokens(d, new), tokens(d, old)
            if "IEEE80211_SUITEB_MGMT_OK" in new:
                assert n == ["if", "(", "!", "(", "(", "rsn", "->", "rsn_groupmgmtcipher", ")", "==",
                             "IEEE80211_CIPHER_BIP", ")", ")"], n
            elif "IEEE80211_SUITEB_DELETE_KEY" in new:
                assert n == o + [";"], (n, o)
            else:
                assert n == o, f"{path}: {new.strip()} -> {n} vs {o}"
            checked += 1

    # --- 3. WCL with no Suite-B join -------------------------------------------------------------
    guarded = {
        "MATCH": r"if \(\(ic\)->ic_wcl_suiteb\) \(fail\) \|= ieee80211_suiteb_match\(ic, ni\); else",
        "CHOOSE": r"if \(\(ic\)->ic_wcl_suiteb\) \{ ieee80211_suiteb_choose\(ic, ni\); return; \}",
        "ADD_RSN": r"if \(\(ic\)->ic_wcl_suiteb && !\(wpa\)\) return ieee80211_suiteb_add_rsn_body\(frm, ic, ni\);",
        "ENCRYPT": r"if \(ieee80211_suiteb_is_cipher\(\(k\)->k_cipher\)\) \{ \(m0\) = ieee80211_suiteb_encrypt\(ic, m0, k\); break; \}",
        "DECRYPT": r"if \(ieee80211_suiteb_is_cipher\(\(k\)->k_cipher\)\) \{ \(m0\) = ieee80211_suiteb_decrypt\(ic, m0, k\); break; \}",
        "RXKEY": r"if \(\(ic\)->ic_wcl_suiteb\) return ieee80211_suiteb_get_igtk\(ic, m\);",
        "EAPOL": r"if \(\(ic\)->ic_wcl_suiteb\) \{ ieee80211_suiteb_eapol_input\(ic, m, ni\); return; \}",
        "RX_NOTE": r"if \(\(ic\)->ic_wcl_suiteb\) \{ ieee80211_suiteb_rx_note\(ic, ni, m\); return; \}",
    }
    called = {"CIPHER": "ieee80211_suiteb_parse_cipher(selector)", "AKM": "ieee80211_suiteb_parse_akm(selector)",
              "KEYLEN": "ieee80211_suiteb_keylen(c)", "SET_KEY": "ieee80211_suiteb_set_key(ic, k)",
              "DELETE_KEY": "ieee80211_suiteb_delete_key(ic, k)"}
    macros = {}
    for m in re.finditer(r"#define IEEE80211_SUITEB_(\w+)\(([^)]*)\)\s*((?:.*\\\n)*.*)", wcl_part):
        macros[m.group(1)] = " ".join(m.group(3).replace("\\\n", " ").split())
    assert set(macros) == set(guarded) | set(called) | {"MGMT_OK"}, sorted(macros)
    for name, pattern in guarded.items():
        assert re.fullmatch(pattern, macros[name]), f"{name} is not guarded: {macros[name]}"
    for name, call in called.items():
        assert macros[name] == call, f"{name}: {macros[name]}"

suiteb = (root / NET / "ieee80211_suiteb.c").read_text()
crypto_h = (root / NET / "ieee80211_crypto.h").read_text()
base_crypto_h = git_show(NET + "ieee80211_crypto.h")
enums = "".join(re.search(r"enum %s \{.*?\};" % name, crypto_h, re.S).group(0) + "\n"
                for name in ("ieee80211_cipher", "ieee80211_akm"))
base_ciphers = re.findall(r"(IEEE80211_CIPHER_\w+)\s*=", re.search(r"enum ieee80211_cipher \{.*?\};",
                                                                    base_crypto_h, re.S).group(0))
base_akms = re.findall(r"(IEEE80211_AKM_\w+)\s*=", re.search(r"enum ieee80211_akm \{.*?\};",
                                                             base_crypto_h, re.S).group(0))


def fn(signature):
    return signature + "\n" + body(suiteb, signature)


program = r'''
#include <SuiteB.hpp>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
typedef uint8_t u_int8_t;
static const u_int8_t IEEE80211_OUI[] = {0x00, 0x0f, 0xac};
''' + enums + r'''
#define IEEE80211_SUITEB_MGMT_OK(c) ''' + " ".join(
    re.search(r"#define IEEE80211_SUITEB_MGMT_OK\(c\)((?:.*\\\n)*.*)", wcl_part).group(1).replace("\\\n", " ").split()) + r'''
struct AES_CTX { int x; };
static void AES_Setkey(AES_CTX *, const uint8_t *, int) { abort(); }
// set_key and delete_key must return before any of these for a pre-G10 cipher.
#define malloc(size, type, flags) (abort(), (void *)0)
#define free(p) abort()
#define explicit_bzero(p, n) abort()
struct SuiteBKey { AES_CTX aes; };
struct ieee80211com { bool ic_wcl_suiteb; };
struct ieee80211_key { enum ieee80211_cipher k_cipher; int k_len; uint8_t k_key[32]; void *k_priv; };
int ieee80211_suiteb_active;
int ieee80211_suiteb_is_cipher(enum ieee80211_cipher cipher);
''' + "\n".join(fn(s) for s in (
    "enum ieee80211_cipher\nieee80211_suiteb_parse_cipher(const u_int8_t selector[4])",
    "enum ieee80211_akm\nieee80211_suiteb_parse_akm(const u_int8_t selector[4])",
    "int\nieee80211_suiteb_is_cipher(enum ieee80211_cipher cipher)",
    "int\nieee80211_suiteb_keylen(enum ieee80211_cipher cipher)",
    "int\nieee80211_suiteb_set_key(struct ieee80211com *ic, struct ieee80211_key *k)",
    "void\nieee80211_suiteb_delete_key(struct ieee80211com *ic, struct ieee80211_key *k)")) + r'''
static const enum ieee80211_cipher kOld[] = {''' + ", ".join(base_ciphers) + r'''};
static const enum ieee80211_akm kOldAkms[] = {''' + ", ".join(base_akms) + r'''};
int main() {
    int selectors = 0;
    // Pre-G10 cipher values must not collide with the new ones.
    for (auto c : kOld) assert(c != IEEE80211_CIPHER_GCMP_256 && c != IEEE80211_CIPHER_BIP_GMAC_256);
    for (auto a : kOldAkms) assert(a != IEEE80211_AKM_8021X_SUITEB_192);
    for (int active : {0, 1}) {
        ieee80211_suiteb_active = active;
        for (int oui = 0; oui < 4; ++oui)
            for (int type = 0; type < 256; ++type) {
                const u_int8_t ouis[4][3] = {{0x00, 0x0f, 0xac}, {0x00, 0x50, 0xf2}, {0x50, 0x6f, 0x9a}, {0x00, 0x0f, 0xad}};
                u_int8_t s[4] = {ouis[oui][0], ouis[oui][1], ouis[oui][2], u_int8_t(type)};
                auto c = ieee80211_suiteb_parse_cipher(s);
                auto a = ieee80211_suiteb_parse_akm(s);
                const bool ours = active && oui == 0;
                assert(c == (ours && type == 9 ? IEEE80211_CIPHER_GCMP_256 :
                             ours && type == 12 ? IEEE80211_CIPHER_BIP_GMAC_256 : IEEE80211_CIPHER_NONE));
                assert(a == (ours && type == 12 ? IEEE80211_AKM_8021X_SUITEB_192 : IEEE80211_AKM_NONE));
                ++selectors;
            }
        for (uint32_t bit = 0; bit < 32; ++bit) {
            auto c = (enum ieee80211_cipher)(1u << bit);
            assert(bool(IEEE80211_SUITEB_MGMT_OK(c)) ==
                   (c == IEEE80211_CIPHER_BIP || (active && c == IEEE80211_CIPHER_BIP_GMAC_256)));
        }
        assert(!IEEE80211_SUITEB_MGMT_OK(IEEE80211_CIPHER_NONE));
    }
    ieee80211com ic = {};
    for (auto c : kOld) {
        assert(!ieee80211_suiteb_is_cipher(c));
        assert(ieee80211_suiteb_keylen(c) == 0);
        ieee80211_key k = {};
        k.k_cipher = c;
        k.k_len = 32;
        assert(ieee80211_suiteb_set_key(&ic, &k) == EINVAL && k.k_priv == nullptr);
        ieee80211_suiteb_delete_key(&ic, &k);   // aborts if it touched anything
    }
    assert(ieee80211_suiteb_keylen(IEEE80211_CIPHER_GCMP_256) == 32);
    assert(ieee80211_suiteb_keylen(IEEE80211_CIPHER_BIP_GMAC_256) == 32);
    printf("%d\n", selectors);
    return 0;
}
'''

# --- 4. WCL's join decision ----------------------------------------------------------------------
classify = r'''
#include <WCL.hpp>
#include <cstdio>
#include <cstring>
#include <initializer_list>
using namespace AirportWCL;
static const uint8_t kIes[][40] = {
    {0},
    {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0},           // WPA2-PSK
    {48, 20, 1, 0, 0, 0x0f, 0xac, 2, 1, 0, 0, 0x0f, 0xac, 2, 1, 0, 0, 0x0f, 0xac, 1, 0, 0},           // TKIP 802.1X
    {48, 24, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 1, 0, 0x0f, 0xac, 5, 0x80, 0}, // 1+5
    {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0},        // SAE
    {48, 26, 1, 0, 0, 0x0f, 0xac, 9, 1, 0, 0, 0x0f, 0xac, 9, 1, 0, 0, 0x0f, 0xac, 12, 0xc0, 0, 0, 0, 0, 0x0f, 0xac, 12},
    {48, 24, 1, 0, 0, 0x0f, 0xac, 9, 1, 0, 0, 0x0f, 0xac, 9, 2, 0, 0, 0x0f, 0xac, 5, 0, 0x0f, 0xac, 12, 0xc0, 0},
    {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x50, 0xf2, 12, 0, 0},          // 12, other OUI
};
static const bool kSuiteB[] = {false, false, false, false, false, true, true, false};
int main() {
    uint32_t uppers[600];
    int n = 0;
    uppers[n++] = 0;
    for (int a = 0; a < 20; ++a) {
        uppers[n++] = 1u << a;
        for (int b = a + 1; b < 20; ++b) uppers[n++] = (1u << a) | (1u << b);
    }
    for (unsigned ie = 0; ie < sizeof(kIes) / sizeof(kIes[0]); ++ie)
        for (int i = 0; i < n; ++i)
            for (uint32_t lower : {0u, 1u, 2u})
                for (uint32_t len : {0u, 5u, 13u, 16u, 32u, 40u, 48u, 63u, 64u})
                    for (uint32_t cipher : {0u, 1u, 3u, 6u, 7u, 9u, 10u}) {
                        JoinRequest j = {};
                        j.lowerAuth = lower;
                        j.upperAuth = uppers[i];
                        j.ssidLength = 3;
                        memcpy(j.ssid, "net", 3);
                        j.keyLength = len;
                        j.keyCipher = cipher;
                        j.rsnLength = kIes[ie][0] ? kIes[ie][1] + 2 : 0;
                        memcpy(j.rsn, kIes[ie], j.rsnLength);
                        int suiteB = -1;
#ifdef NEW
                        suiteB = suiteBJoin(j);
#endif
                        printf("%u %u %u %u %u %d %d\n", ie, kSuiteB[ie] ? 1 : 0, j.upperAuth, len, cipher,
                               int(classifyLegacyAuth(j)), suiteB);
                    }
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="suiteb-diff-") as d:
    d = Path(d)
    (d / "helpers.cpp").write_text(program)
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-fsanitize=address,undefined", "-I" + str(root / "include"),
                    str(d / "helpers.cpp"), "-o", str(d / "helpers")], check=True)
    selectors = int(subprocess.run([str(d / "helpers")], check=True, capture_output=True, text=True).stdout)

    (d / "base").mkdir()
    (d / "base/WCL.hpp").write_text(git_show("AirportItlwm/WCL/WCL.hpp"))
    (d / "classify.cpp").write_text(classify)
    outputs = {}
    for name, inc, defines in (("base", d / "base", []), ("new", root / "AirportItlwm/WCL", ["-DNEW"])):
        subprocess.run(["xcrun", "clang++", "-std=c++14", "-O1", *defines, "-I" + str(inc), str(d / "classify.cpp"),
                        "-o", str(d / ("classify-" + name))], check=True)
        outputs[name] = subprocess.run([str(d / ("classify-" + name))], check=True, capture_output=True,
                                       text=True).stdout.splitlines()

base_rows, new_rows = outputs["base"], outputs["new"]
assert len(base_rows) == len(new_rows)
legacy = re.search(r"enum class LegacyAuth\s*\{([^}]*)\}", (root / "AirportItlwm/WCL/WCL.hpp").read_text())
assert legacy and "=" not in legacy.group(1)
ENTERPRISE = str([v.strip() for v in legacy.group(1).split(",")].index("Enterprise"))
changed = suiteb_joins = 0
for b, n in zip(base_rows, new_rows):
    ie, has12, upper, length, cipher, old, _ = b.split()
    ie2, _, upper2, length2, cipher2, new, suiteB = n.split()
    assert (ie, upper, length, cipher) == (ie2, upper2, length2, cipher2)
    if suiteB == "1":
        suiteb_joins += 1
        assert has12 == "1" and new == ENTERPRISE, n
    if old != new:
        changed += 1
        assert has12 == "1" and length == "48" and cipher in ("6", "7") and new == ENTERPRISE and suiteB == "1", (b, n)
assert changed and suiteb_joins
print(f"suiteb_differential: {len(REPLACEMENTS)} files equal BASE once the G10 lines are undone; {checked} hooked "
      f"lines identical on targets without WCL; WCL hooks guarded; {selectors} RSN selectors parse as before with "
      f"Suite-B off; {len(new_rows)} WCL join requests, {changed} changed (48-byte PMK on an AKM-12 network), "
      f"{suiteb_joins} Suite-B joins, all enterprise with AKM 12")
