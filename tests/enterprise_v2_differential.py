#!/usr/bin/env python3
"""Differential check of the WPA2-Enterprise v2 change against the last working commit (27cea2f).

Every WCL join decision that runs before net80211 sees the join -- classifyLegacyAuth and the
startWCLJoin block that turns the auth bits into WPA protos/AKMs/ciphers -- is compiled twice, from
the base commit and from the working tree, and run over every 16-bit upperAuth value with each kind
of key WCL hands over. A request the base did not classify as Enterprise must come out identical
(personal, SAE, open, WEP and refused joins run the same code). The only differences allowed are
requests with the FT-802.1X / WPA3-Enterprise bits (7, 14, 15), which the base refused, now
Enterprise; and requests with the FT-PSK bit (4, 802.11r: docs/FAST-ROAMING.md), which the base
refused too, now Personal.

The personal key handling after that block (PSK, passphrase, SAE token) is compared as source text.
"""
from pathlib import Path
import subprocess
import sys
import tempfile
from g10_strip import strip   # the code as it was before G10 (192-bit mode); suiteb_differential.py checks it

root = Path(__file__).resolve().parents[1]
BASE = sys.argv[1] if len(sys.argv) > 1 else "27cea2f"


def git_show(path):
    return subprocess.run(["git", "-C", str(root), "show", f"{BASE}:{path}"], check=True,
                          capture_output=True, text=True).stdout


def between(text, start, end):
    i = text.index(start)
    j = text.index(end, i)
    return text[i + len(start):j]


def wpa_block(cpp):
    return between(cpp, "ieee80211_wpaparams wpa = {};", "int error = ieee80211_ioctl_setwpaparms")


def personal_keys(cpp):
    return between(cpp, "        if (sae) {\n            /* Derive the token", "        } else if (join.keyLength == IEEE80211_PMK_LEN)")


HARNESS = r"""
#include <WCL.hpp>
#include <cstdio>
#include <cstring>
#define APPLE80211_AUTHTYPE_WPA (1u << 0)
#define APPLE80211_AUTHTYPE_WPA_PSK (1u << 1)
#define APPLE80211_AUTHTYPE_WPA2 (1u << 2)
#define APPLE80211_AUTHTYPE_WPA2_PSK (1u << 3)
#define APPLE80211_AUTHTYPE_FT_PSK (1u << 4)
#define APPLE80211_AUTHTYPE_FT_8021X (1u << 7)
#define APPLE80211_AUTHTYPE_SHA256_PSK (1u << 10)
#define APPLE80211_AUTHTYPE_SHA256_8021X (1u << 11)
#define APPLE80211_AUTHTYPE_WPA3_ENTERPRISE (1u << 14)
#define APPLE80211_AUTHTYPE_WPA3_FT_ENTERPRISE (1u << 15)
#define IEEE80211_WPA_PROTO_WPA1 0x01
#define IEEE80211_WPA_PROTO_WPA2 0x02
#define IEEE80211_WPA_CIPHER_TKIP 0x04
#define IEEE80211_WPA_CIPHER_CCMP 0x08
#define IEEE80211_WPA_AKM_PSK 0x01
#define IEEE80211_WPA_AKM_8021X 0x02
#define IEEE80211_WPA_AKM_SHA256_PSK 0x04
#define IEEE80211_WPA_AKM_SHA256_8021X 0x08
#define IEEE80211_WPA_AKM_SAE 0x10
#define IEEE80211_ELEMID_RSN 48
struct ieee80211_wpaparams { int i_enabled; unsigned i_protos, i_akms, i_ciphers, i_groupcipher; };
using namespace AirportWCL;

static void run(JoinRequest &join, char *out, size_t size) {
    auto auth = classifyLegacyAuth(join);
    bool personal = auth == LegacyAuth::Personal;
    bool sae = auth == LegacyAuth::PersonalSAE;
    bool enterprise = auth == LegacyAuth::Enterprise;
    (void)personal;
    ieee80211_wpaparams wpa = {};
    if (personal || sae || enterprise) {
BLOCK
    }
    snprintf(out, size, "auth=%d en=%d protos=%x akms=%x ciphers=%x group=%x", int(auth),
             wpa.i_enabled, wpa.i_protos, wpa.i_akms, wpa.i_ciphers, wpa.i_groupcipher);
}

int main() {
    struct Key { unsigned cipher, length; const char *bytes; } keys[] = {
        {0, 0, ""}, {6, 32, "0123456789abcdef0123456789abcdef"}, {7, 32, "0123456789abcdef0123456789abcdef"},
        {10, 8, "password"}, {10, 63, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        {9, 32, "0123456789abcdef0123456789abcdef"}, {6, 16, "0123456789abcdef"}, {1, 5, "abcde"},
        {2, 13, "abcdefghijklm"}};
    const unsigned char rsnCcmp[] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0};
    const unsigned char rsnTkip[] = {48, 20, 1, 0, 0, 0x0f, 0xac, 2, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0};
    char line[160];
    for (unsigned upper = 0; upper < 0x10000; ++upper)
        for (unsigned k = 0; k < sizeof(keys) / sizeof(keys[0]); ++k)
            for (int r = 0; r < 3; ++r) {
                JoinRequest join = {};
                join.lowerAuth = 1;
                join.upperAuth = upper;
                join.ssidLength = 4;
                memcpy(join.ssid, "home", 4);
                join.keyCipher = keys[k].cipher;
                join.keyLength = keys[k].length;
                memcpy(join.key, keys[k].bytes, keys[k].length);
                if (r) {
                    memcpy(join.rsn, r == 1 ? rsnCcmp : rsnTkip, sizeof(rsnCcmp));
                    join.rsnLength = sizeof(rsnCcmp);
                }
                run(join, line, sizeof(line));
                printf("%x %u %d %s\n", upper, k, r, line);
            }
    return 0;
}
"""


def build(directory, wcl_hpp, wcl_cpp, name):
    inc = directory / (name + "-inc")
    inc.mkdir()
    (inc / "WCL.hpp").write_text(wcl_hpp)
    src = directory / (name + ".cpp")
    src.write_text(HARNESS.replace("BLOCK", wpa_block(wcl_cpp)))
    exe = directory / name
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(inc), "-fsanitize=address,undefined",
                    str(src), "-o", str(exe)], check=True)
    return subprocess.run([str(exe)], check=True, capture_output=True, text=True).stdout.splitlines()


base_hpp, base_cpp = git_show("AirportItlwm/WCL/WCL.hpp"), git_show("AirportItlwm/WCL/WCL.cpp")
new_hpp = (root / "AirportItlwm/WCL/WCL.hpp").read_text()
new_cpp = strip("AirportItlwm/WCL/WCL.cpp", (root / "AirportItlwm/WCL/WCL.cpp").read_text())

assert personal_keys(base_cpp) == personal_keys(new_cpp), "personal/SAE key handling changed"

with tempfile.TemporaryDirectory(prefix="enterprise-v2-diff-") as d:
    d = Path(d)
    base = build(d, base_hpp, base_cpp, "base")
    new = build(d, new_hpp, new_cpp, "v2")

assert len(base) == len(new)
PERSONAL, ENTERPRISE = 3, 5   # LegacyAuth::Personal, LegacyAuth::Enterprise
NEW_BITS = (1 << 7) | (1 << 14) | (1 << 15)
FT_PSK = 1 << 4
same = changed = ft_psk = 0
non_enterprise = 0
for b, n in zip(base, new):
    upper = int(b.split()[0], 16)
    base_auth = int(b.split("auth=")[1].split()[0])
    if base_auth != ENTERPRISE:
        non_enterprise += 1
    if b == n:
        same += 1
        continue
    changed += 1
    new_auth = int(n.split("auth=")[1].split()[0])
    # Only requests the base refused, carrying a new enterprise bit, may change -- and only to Enterprise.
    if base_auth == 0 and new_auth == PERSONAL and upper & FT_PSK:
        ft_psk += 1   # FT-PSK, refused by the base: joined as WPA2-PSK, FT chosen in net80211
        assert "protos=2 " in n or "protos=3 " in n, f"FT-PSK without RSN: {n}"
        continue
    assert upper & NEW_BITS, f"changed without a new bit: {b} -> {n}"
    assert base_auth == 0 and new_auth == ENTERPRISE, f"unexpected change: {b} -> {n}"

personal_rows = sum(1 for b in base if " auth=3 " in b or " auth=4 " in b)
print(f"enterprise_v2_differential: {len(base)} join requests; {same} identical "
      f"({personal_rows} personal/SAE, all identical); {changed} changed, all FT/WPA3-Enterprise "
      f"requests the base refused, now Enterprise ({ft_psk} of them FT-PSK requests, now Personal)")
