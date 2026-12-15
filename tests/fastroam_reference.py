#!/usr/bin/env python3
"""The FT key hierarchy of include/FastRoam.hpp against a second implementation.

This one follows hostapd's src/common/wpa_common.c line by line (wpa_derive_pmk_r0,
wpa_derive_pmk_r1_name, wpa_derive_pmk_r1, wpa_pmk_r1_to_ptk with sha256_prf), using only
Python's hashlib/hmac. tests/fastroam.cpp --vectors prints what the C++ code derives from the
same fixed input.
"""
from pathlib import Path
import hashlib
import hmac
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]


def sha256_prf(key, label, data, out_len):
    """hostapd sha256_prf_bits: HMAC-SHA256(key, counter_le16 || label || data || length_le16)."""
    out = b""
    counter = 1
    bits = (out_len * 8).to_bytes(2, "little")
    while len(out) < out_len:
        out += hmac.new(key, counter.to_bytes(2, "little") + label + data + bits, hashlib.sha256).digest()
        counter += 1
    return out[:out_len]


def derive_pmk_r0(xxkey, ssid, mdid, r0kh_id, s0kh_id):
    buf = bytes([len(ssid)]) + ssid + mdid + bytes([len(r0kh_id)]) + r0kh_id + s0kh_id
    r0_key_data = sha256_prf(xxkey, b"FT-R0", buf, 32 + 16)
    pmk_r0 = r0_key_data[:32]
    pmk_r0_name = hashlib.sha256(b"FT-R0N" + r0_key_data[32:48]).digest()[:16]
    return pmk_r0, pmk_r0_name


def derive_pmk_r1(pmk_r0, pmk_r0_name, r1kh_id, s1kh_id):
    pmk_r1 = sha256_prf(pmk_r0, b"FT-R1", r1kh_id + s1kh_id, 32)
    pmk_r1_name = hashlib.sha256(b"FT-R1N" + pmk_r0_name + r1kh_id + s1kh_id).digest()[:16]
    return pmk_r1, pmk_r1_name


def pmk_r1_to_ptk(pmk_r1, snonce, anonce, sta_addr, bssid):
    # KCK 16 + KEK 16 + TK 16 (CCMP-128)
    return sha256_prf(pmk_r1, b"FT-PTK", snonce + anonce + bssid + sta_addr, 48)


def main():
    with tempfile.TemporaryDirectory(prefix="fastroam-ref-") as d:
        exe = Path(d) / "fastroam"
        subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"),
                        str(root / "tests" / "fastroam.cpp"), "-o", str(exe)], check=True)
        printed = dict(line.split("=", 1) for line in
                       subprocess.check_output([str(exe), "--vectors"], text=True).split())
    # The fixed input of testKeyHierarchyMatchesReference.
    xxkey = bytes(0x30 + i for i in range(32))
    ssid = b"ft-test"
    mdid = bytes([0x4f, 0x57])
    r0kh = b"r0kh.example.net"
    sta = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
    ap_b = bytes([0x0a, 0x0a, 0x0a, 0x00, 0x00, 0x02])
    snonce = bytes(0xa0 + i for i in range(32))
    anonce = bytes(0x50 + i for i in range(32))
    pmk_r0, pmk_r0_name = derive_pmk_r0(xxkey, ssid, mdid, r0kh, sta)
    pmk_r1, pmk_r1_name = derive_pmk_r1(pmk_r0, pmk_r0_name, ap_b, sta)
    ptk = pmk_r1_to_ptk(pmk_r1, snonce, anonce, sta, ap_b)
    expected = {"pmk_r0": pmk_r0, "pmk_r0_name": pmk_r0_name, "pmk_r1": pmk_r1,
                "pmk_r1_name": pmk_r1_name, "ptk": ptk}
    for name, value in expected.items():
        assert printed[name] == value.hex(), (name, printed[name], value.hex())
    print("fastroam_reference: the FT key hierarchy matches hostapd's derivation")


if __name__ == "__main__":
    main()
