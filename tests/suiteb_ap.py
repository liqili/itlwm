"""A WPA3-Enterprise 192-bit (Suite-B) access point, written from IEEE 802.11-2020 and the NIST specs
for tests/suiteb_join_sim.py.

Nothing here comes from include/SuiteB.hpp or the kernel: AES-256 is FIPS-197 in plain Python, GCM and
GMAC follow NIST SP 800-38D, the key wrap RFC 3394, the KDF 802.11-2020 12.7.1.6.2 on hashlib/hmac, and
the frame formats 12.5.4 (BIP), 12.5.5 (GCMP), 12.7.2 (EAPOL-Key) and 9.4.2.24 (RSN element).
self_check() runs each primitive against published vectors before the simulation trusts it.
"""
import hashlib
import hmac
import struct

# ---- AES (FIPS-197) ------------------------------------------------------------------------------


def _xtime(a):
    a <<= 1
    return (a ^ 0x11b) & 0xff if a & 0x100 else a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _sbox():
    box = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _gmul(x, y) == 1)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xff
        box[x] = s ^ 0x63
    return box


SBOX = _sbox()


class Aes:
    """AES encryption only (GCM, GMAC and key wrap need nothing else; unwrap uses the inverse below)."""

    def __init__(self, key):
        assert len(key) in (16, 24, 32)
        nk = len(key) // 4
        self.rounds = nk + 6
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (self.rounds + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [SBOX[b] for b in t[1:] + t[:1]]
                t[0] ^= rcon
                rcon = _xtime(rcon)
            elif nk > 6 and i % nk == 4:
                t = [SBOX[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - nk], t)])
        self.round_keys = [sum(w[4 * r:4 * r + 4], []) for r in range(self.rounds + 1)]
        self.inv_sbox = [0] * 256
        for i, s in enumerate(SBOX):
            self.inv_sbox[s] = i

    def encrypt(self, block):
        s = [b ^ k for b, k in zip(block, self.round_keys[0])]
        for r in range(1, self.rounds + 1):
            s = [SBOX[b] for b in s]
            s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]   # ShiftRows (column-major state)
            if r != self.rounds:
                out = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    out += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                            a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                            a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                            _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
                s = out
            s = [b ^ k for b, k in zip(s, self.round_keys[r])]
        return bytes(s)

    def decrypt(self, block):
        s = [b ^ k for b, k in zip(block, self.round_keys[self.rounds])]
        for r in range(self.rounds - 1, -1, -1):
            s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]   # InvShiftRows
            s = [self.inv_sbox[b] for b in s]
            s = [b ^ k for b, k in zip(s, self.round_keys[r])]
            if r != 0:
                out = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    out += [_gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
                            _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
                            _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
                            _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)]
                s = out
        return bytes(s)


# ---- GCM / GMAC (NIST SP 800-38D) ----------------------------------------------------------------

_R = 0xe1 << 120


def _gf_mult(x, y):
    """Algorithm 1 of SP 800-38D, bit by bit."""
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gf_mult(y ^ int.from_bytes(data[i:i + 16], "big"), h)
    return y


def _pad16(b):
    return b + bytes(-len(b) % 16)


def gcm(key, iv, plaintext=b"", aad=b"", decrypt_tag=None, ciphertext=None):
    """Encrypt (returns ciphertext, tag), or with ciphertext/decrypt_tag decrypt (returns plaintext or None)."""
    aes = Aes(key)
    h = int.from_bytes(aes.encrypt(bytes(16)), "big")
    assert len(iv) == 12
    j0 = iv + b"\x00\x00\x00\x01"

    def ctr(data):
        out = bytearray()
        counter = int.from_bytes(j0[12:], "big")
        for i in range(0, len(data), 16):
            counter = (counter + 1) & 0xffffffff
            stream = aes.encrypt(iv + counter.to_bytes(4, "big"))
            out += bytes(a ^ b for a, b in zip(data[i:i + 16], stream))
        return bytes(out)

    def tag_of(c):
        s = _ghash(h, _pad16(aad) + _pad16(c) + struct.pack(">QQ", 8 * len(aad), 8 * len(c)))
        return bytes(a ^ b for a, b in zip(aes.encrypt(j0), s.to_bytes(16, "big")))

    if ciphertext is not None:
        if not hmac.compare_digest(tag_of(ciphertext), decrypt_tag):
            return None
        return ctr(ciphertext)
    c = ctr(plaintext)
    return c, tag_of(c)


# ---- AES key wrap (RFC 3394) ---------------------------------------------------------------------

_KW_IV = b"\xa6" * 8


def key_wrap(kek, plain):
    assert len(plain) % 8 == 0 and len(plain) >= 16
    aes = Aes(kek)
    a, r = _KW_IV, [plain[i:i + 8] for i in range(0, len(plain), 8)]
    n = len(r)
    for j in range(6):
        for i in range(n):
            b = aes.encrypt(a + r[i])
            a = (int.from_bytes(b[:8], "big") ^ (n * j + i + 1)).to_bytes(8, "big")
            r[i] = b[8:]
    return a + b"".join(r)


def key_unwrap(kek, wrapped):
    aes = Aes(kek)
    n = len(wrapped) // 8 - 1
    a, r = wrapped[:8], [wrapped[8 + 8 * i:16 + 8 * i] for i in range(n)]
    for j in range(5, -1, -1):
        for i in range(n - 1, -1, -1):
            t = (int.from_bytes(a, "big") ^ (n * j + i + 1)).to_bytes(8, "big")
            b = aes.decrypt(t + r[i])
            a, r[i] = b[:8], b[8:]
    return b"".join(r) if a == _KW_IV else None


# ---- 802.11 KDF and the Suite-B keys (802.11-2020 12.7.1.6.2, 12.7.1.3, Table 12-8) -----------------

def kdf_sha384(key, label, context, bits):
    out = b""
    i = 1
    while len(out) * 8 < bits:
        out += hmac.new(key, struct.pack("<H", i) + label + context + struct.pack("<H", bits),
                        hashlib.sha384).digest()
        i += 1
    return out[:bits // 8]


def ptk(pmk, aa, spa, anonce, snonce):
    """KCK 24, KEK 32, TK 32 (704 bits) for AKM 00-0F-AC:12 with GCMP-256."""
    context = min(aa, spa) + max(aa, spa) + min(anonce, snonce) + max(anonce, snonce)
    p = kdf_sha384(pmk, b"Pairwise key expansion", context, 704)
    return p[:24], p[24:56], p[56:88]


def pmkid(pmk, aa, spa):
    return hmac.new(pmk, b"PMK Name" + aa + spa, hashlib.sha384).digest()[:16]


def eapol_mic(kck, frame):
    """HMAC-SHA-384 truncated to 192 bits over the frame with a zero MIC field (offset 81)."""
    zeroed = frame[:81] + bytes(24) + frame[105:]
    return hmac.new(kck, zeroed, hashlib.sha384).digest()[:24]


# ---- Elements ------------------------------------------------------------------------------------

OUI = b"\x00\x0f\xac"
GCMP256, BIP_GMAC256, CCMP, BIP_CMAC = 9, 12, 4, 6
AKM_SUITEB_192, AKM_8021X, AKM_SHA256_8021X = 12, 1, 5
MFPR, MFPC = 0x0040, 0x0080


def rsn_element(group=GCMP256, pairwise=(GCMP256,), akms=(AKM_SUITEB_192,), caps=MFPR | MFPC,
                group_mgmt=BIP_GMAC256, pmkids=()):
    body = struct.pack("<H", 1) + OUI + bytes([group])
    body += struct.pack("<H", len(pairwise)) + b"".join(OUI + bytes([c]) for c in pairwise)
    body += struct.pack("<H", len(akms)) + b"".join(OUI + bytes([a]) for a in akms)
    body += struct.pack("<H", caps)
    if group_mgmt is not None or pmkids:
        body += struct.pack("<H", len(pmkids)) + b"".join(pmkids)
    if group_mgmt is not None:
        body += OUI + bytes([group_mgmt])
    return bytes([48, len(body)]) + body


def gtk_kde(kid, gtk, tx=True):
    data = bytes([kid | (0x04 if tx else 0), 0]) + gtk
    return bytes([0xdd, 4 + len(data)]) + OUI + b"\x01" + data


def igtk_kde(kid, ipn, igtk):
    data = struct.pack("<H", kid) + ipn.to_bytes(6, "little") + igtk
    return bytes([0xdd, 4 + len(data)]) + OUI + b"\x09" + data


def wrap_key_data(kek, data):
    """Pad as 12.7.2 j says (0xdd then zeros, to a multiple of 8 and at least 16) and key-wrap it."""
    if len(data) < 16 or len(data) % 8:
        data += b"\xdd"
        data += bytes(-len(data) % 8)
        if len(data) < 16:
            data += bytes(16 - len(data))
    return key_wrap(kek, data)


# ---- EAPOL-Key frames (12.7.2, 24-byte MIC) ------------------------------------------------------

INFO_PAIRWISE, INFO_INSTALL, INFO_ACK, INFO_MIC = 1 << 3, 1 << 6, 1 << 7, 1 << 8
INFO_SECURE, INFO_ERROR, INFO_REQUEST, INFO_ENCRYPTED = 1 << 9, 1 << 10, 1 << 11, 1 << 12


def eapol_key(info, replay, nonce=bytes(32), key_data=b"", key_length=32, rsc=bytes(8), kck=None):
    body = bytes([2]) + struct.pack(">HH", info, key_length) + struct.pack(">Q", replay) + nonce
    body += bytes(16) + rsc + bytes(8) + bytes(24) + struct.pack(">H", len(key_data)) + key_data
    frame = bytes([2, 3]) + struct.pack(">H", len(body)) + body
    if kck is not None:
        frame = frame[:81] + eapol_mic(kck, frame) + frame[105:]
    return frame


def parse_eapol_key(frame):
    assert frame[1] == 3 and frame[4] == 2, frame[:8].hex()
    length = 4 + struct.unpack(">H", frame[2:4])[0]
    assert length == len(frame), (length, len(frame))
    info = struct.unpack(">H", frame[5:7])[0]
    kd_len = struct.unpack(">H", frame[105:107])[0]
    assert 107 + kd_len == length
    return {"info": info, "key_length": struct.unpack(">H", frame[7:9])[0],
            "replay": struct.unpack(">Q", frame[9:17])[0], "nonce": frame[17:49], "iv": frame[49:65],
            "rsc": frame[65:73], "mic": frame[81:105], "key_data": frame[107:length]}


# ---- GCMP-256 and BIP-GMAC-256 MPDUs (12.5.5, 12.5.4) ---------------------------------------------

def _hdrlen(fc0, fc1):
    ftype = fc0 & 0x0c
    if ftype == 0x00:   # management
        return 24
    length = 30 if (fc1 & 3) == 3 else 24
    if ftype == 0x08 and fc0 & 0x80:   # QoS data
        length += 2
    return length


def _gcmp_aad_nonce(hdr, pn):
    fc0, fc1 = hdr[0], hdr[1]
    qos = (fc0 & 0x0c) == 0x08 and bool(fc0 & 0x80)
    m0 = fc0 & 0x8f if (fc0 & 0x0c) == 0x08 else fc0       # data: subtype bits 4-6 masked
    m1 = (fc1 & ~(0x08 | 0x10 | 0x20)) | 0x40               # Retry, PwrMgt, MoreData off; Protected on
    if qos:
        m1 &= ~0x80                                          # Order bit masked for QoS frames
    aad = bytes([m0, m1]) + hdr[4:22] + bytes([hdr[22] & 0x0f, 0])   # sequence number masked
    off = 24
    if (fc1 & 3) == 3:
        aad += hdr[24:30]
        off = 30
    if qos:
        aad += bytes([hdr[off] & 0x0f, 0])
    nonce = hdr[10:16] + pn.to_bytes(6, "big")
    return aad, nonce


def gcmp_encrypt(tk, frame, pn, kid=0):
    hl = _hdrlen(frame[0], frame[1])
    hdr = bytearray(frame[:hl])
    hdr[1] |= 0x40
    p = pn.to_bytes(6, "little")
    gcmp_hdr = bytes([p[0], p[1], 0, 0x20 | (kid << 6), p[2], p[3], p[4], p[5]])
    aad, nonce = _gcmp_aad_nonce(bytes(hdr), pn)
    c, tag = gcm(tk, nonce, frame[hl:], aad)
    return bytes(hdr) + gcmp_hdr + c + tag


def gcmp_decrypt(tk, mpdu):
    """Returns (plaintext frame with Protected cleared, pn) or None."""
    hl = _hdrlen(mpdu[0], mpdu[1])
    assert mpdu[1] & 0x40
    g = mpdu[hl:hl + 8]
    assert g[3] & 0x20
    pn = int.from_bytes(bytes([g[0], g[1], g[4], g[5], g[6], g[7]]), "little")
    aad, nonce = _gcmp_aad_nonce(mpdu[:hl], pn)
    plain = gcm(tk, nonce, aad=aad, ciphertext=mpdu[hl + 8:-16], decrypt_tag=mpdu[-16:])
    if plain is None:
        return None
    hdr = bytearray(mpdu[:hl])
    hdr[1] &= ~0x40
    return bytes(hdr) + plain, pn


def bip_gmac(igtk, frame, kid, ipn):
    """Append a BIP-GMAC-256 MMIE to a group-addressed management frame."""
    mmie_head = bytes([76, 24]) + struct.pack("<H", kid) + ipn.to_bytes(6, "little")
    fc1 = frame[1] & ~(0x08 | 0x10 | 0x20)
    aad = bytes([frame[0], fc1]) + frame[4:22]
    nonce = frame[10:16] + ipn.to_bytes(6, "big")
    _, mic = gcm(igtk, nonce, b"", aad + frame[24:] + mmie_head + bytes(16))
    return frame + mmie_head + mic


# ---- Self check against published vectors ---------------------------------------------------------

def self_check():
    h = bytes.fromhex
    # FIPS-197 C.3 (AES-256).
    aes = Aes(bytes(range(32)))
    assert aes.encrypt(h("00112233445566778899aabbccddeeff")) == h("8ea2b7ca516745bfeafc49904b496089")
    assert aes.decrypt(h("8ea2b7ca516745bfeafc49904b496089")) == h("00112233445566778899aabbccddeeff")
    # SP 800-38D / McGrew-Viega test cases 13, 14 (AES-256) and 16 (with AAD).
    assert gcm(bytes(32), bytes(12))[1] == h("530f8afbc74536b9a963b4f1c4cb738b")
    assert gcm(bytes(32), bytes(12), bytes(16)) == (h("cea7403d4d606b6e074ec5d3baf39d18"),
                                                    h("d0d1c8a799996bf0265b98b5d48ab919"))
    k16 = h("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    p16 = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    c16, t16 = gcm(k16, h("cafebabefacedbaddecaf888"), p16, h("feedfacedeadbeeffeedfacedeadbeefabaddad2"))
    assert c16 == h("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"), c16.hex()
    assert t16 == h("76fc6ece0f4e1768cddf8853bb2d551b"), t16.hex()
    # RFC 3394 4.6: 256-bit key data with a 256-bit KEK.
    wrapped = key_wrap(bytes(range(32)), h("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f"))
    assert wrapped == h("28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21")
    assert key_unwrap(bytes(range(32)), wrapped) == h("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")
    assert key_unwrap(bytes(range(32)), wrapped[:-1] + b"\x00") is None
    # IEEE P802.11ac/D7.0 M.11.1 (GCMP-256) and M.9.1 (BIP-GMAC-256), as hostapd's wlantest carries them.
    tk = h("c97c1f67ce371185514a8a19f2bdd52f000102030405060708090a0b0c0d0e0f")
    frame = h("88480b000fd2e128a57c5030f18444085030f184440880330300"
              "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627")
    want = h("88480b000fd2e128a57c5030f18444085030f184440880330300082b00205f5f8900"
             "658343c8b14447d9211defd46ad89c710c6fc33333236e3997b9176a5a8be779b21266555e70ad79114316859095473d5b1bd596b3dea3bf")
    assert gcmp_encrypt(tk, frame, 0x00895F5F2B08) == want
    assert gcmp_decrypt(tk, want) == (frame[:1] + bytes([0x08]) + frame[2:], 0x00895F5F2B08)
    deauth = h("c0000000ffffffffffff02000000000002000000000009000200")
    assert bip_gmac(h("4ea9543e09cf2b1eca66ffc58bdecbcf000102030405060708090a0b0c0d0e0f"), deauth, 4, 4) == \
        deauth + h("4c180400040000000000" "23be59dcc7022ee383627ebb1017ddfc")
    # RFC 4231 test case 2 (HMAC-SHA-384), the base of the KDF and the MIC.
    assert hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha384).hexdigest() == (
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649")


class AccessPoint:
    """The authenticator side of one association: 4-way handshake, group key handshake, GCMP data and
    protected management frames. Every key and counter it uses is its own."""

    def __init__(self, bssid, pmk, rsne=None, anonce=None):
        self.bssid = bssid
        self.pmk = pmk
        self.rsne = rsne or rsn_element()
        self.anonce = anonce or hashlib.sha256(b"anonce" + pmk).digest()
        self.replay = 0
        self.gtk = hashlib.sha256(b"gtk1" + pmk).digest()
        self.gtk_kid = 1
        self.igtk = hashlib.sha256(b"igtk1" + pmk).digest()
        self.igtk_kid = 4
        self.ipn = 0x10
        self.gtk_pn = 0x2a
        self.kck = self.kek = self.tk = None
        self.sta = None
        self.tx_pn = 0          # AP -> STA pairwise PN
        self.rx_pn = 0          # STA -> AP pairwise PN last seen

    def msg1(self, replay=None):
        self.replay = self.replay + 1 if replay is None else replay
        return eapol_key(INFO_PAIRWISE | INFO_ACK, self.replay, self.anonce)

    def check_msg2(self, frame, sta, expected_rsne):
        """Returns why Message 2 is refused, or None; derives the PTK when it is good."""
        f = parse_eapol_key(frame)
        if f["info"] != INFO_PAIRWISE | INFO_MIC:
            return "info %#x" % f["info"]
        if f["replay"] != self.replay:
            return "replay %d" % f["replay"]
        kck, kek, tk = ptk(self.pmk, self.bssid, sta, self.anonce, f["nonce"])
        if not hmac.compare_digest(eapol_mic(kck, frame), f["mic"]):
            return "MIC"
        if f["key_data"] != expected_rsne:
            return "RSN element %s" % f["key_data"].hex()
        self.kck, self.kek, self.tk, self.sta, self.snonce = kck, kek, tk, sta, f["nonce"]
        return None

    def msg3(self, rsne=None, extra=b"", tamper_mic=False, replay=None, gtk_kid=None):
        self.replay = self.replay + 1 if replay is None else replay
        kd = (rsne or self.rsne) + extra + gtk_kde(gtk_kid or self.gtk_kid, self.gtk) + \
            igtk_kde(self.igtk_kid, self.ipn, self.igtk)
        info = INFO_PAIRWISE | INFO_INSTALL | INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED
        frame = eapol_key(info, self.replay, self.anonce, wrap_key_data(self.kek, kd),
                          rsc=self.gtk_pn.to_bytes(8, "little"), kck=self.kck)
        if tamper_mic:
            frame = frame[:81] + bytes([frame[81] ^ 1]) + frame[82:]
        return frame

    def check_msg4(self, frame):
        f = parse_eapol_key(frame)
        if f["info"] != INFO_PAIRWISE | INFO_MIC | INFO_SECURE:
            return "info %#x" % f["info"]
        if f["replay"] != self.replay or f["key_data"]:
            return "replay/key data"
        if not hmac.compare_digest(eapol_mic(self.kck, frame), f["mic"]):
            return "MIC"
        return None

    def group_msg1(self, gtk, gtk_kid, igtk, igtk_kid, ipn, tamper_mic=False):
        self.replay += 1
        self.gtk, self.gtk_kid, self.igtk, self.igtk_kid, self.ipn = gtk, gtk_kid, igtk, igtk_kid, ipn
        kd = gtk_kde(gtk_kid, gtk) + igtk_kde(igtk_kid, ipn, igtk)
        frame = eapol_key(INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED, self.replay, bytes(32),
                          wrap_key_data(self.kek, kd), key_length=0, kck=self.kck)
        if tamper_mic:
            frame = frame[:90] + bytes([frame[90] ^ 0x80]) + frame[91:]
        return frame

    def check_group_msg2(self, frame):
        f = parse_eapol_key(frame)
        if f["info"] != INFO_MIC | INFO_SECURE or f["replay"] != self.replay:
            return "info %#x replay %d" % (f["info"], f["replay"])
        if not hmac.compare_digest(eapol_mic(self.kck, frame), f["mic"]):
            return "MIC"
        return None

    # data and management frames
    def data_to_sta(self, payload, tid=None, retry=False):
        self.tx_pn += 1
        if tid is None:
            hdr = bytes([0x08, 0x02 | (0x08 if retry else 0), 0, 0]) + self.sta + self.bssid + self.bssid + b"\x10\x00"
        else:
            hdr = bytes([0x88, 0x02 | (0x08 if retry else 0), 0, 0]) + self.sta + self.bssid + self.bssid + \
                b"\x20\x00" + bytes([tid, 0])
        return gcmp_encrypt(self.tk, hdr + payload, self.tx_pn)

    def group_data(self, payload, pn):
        hdr = bytes([0x08, 0x02, 0, 0]) + b"\xff" * 6 + self.bssid + self.bssid + b"\x30\x00"
        return gcmp_encrypt(self.gtk, hdr + payload, pn, kid=self.gtk_kid)

    def from_sta(self, mpdu):
        out = gcmp_decrypt(self.tk, mpdu)
        if out is None:
            return None
        frame, pn = out
        if pn <= self.rx_pn:
            return None
        self.rx_pn = pn
        return frame

    def deauth_broadcast(self, reason, ipn=None, forge=False, retry=False):
        self.ipn = self.ipn + 1 if ipn is None else ipn
        frame = bytes([0xc0, 0x08 if retry else 0x00, 0, 0]) + b"\xff" * 6 + self.bssid + self.bssid + b"\x40\x00" + \
            struct.pack("<H", reason)
        key = bytes(32) if forge else self.igtk
        return bip_gmac(key, frame, self.igtk_kid, self.ipn)

    def deauth_unicast(self, reason, protect=True):
        frame = bytes([0xc0, 0x00, 0, 0]) + self.sta + self.bssid + self.bssid + b"\x50\x00" + \
            struct.pack("<H", reason)
        if not protect:
            return frame
        self.tx_pn += 1
        return gcmp_encrypt(self.tk, frame, self.tx_pn)
