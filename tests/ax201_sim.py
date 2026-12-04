#!/usr/bin/env python3
"""Simulate an Intel AX201 on the AWDL paths that differ between the 22000 family and the AX210 family.

No AX201, firmware or macOS is involved: this runs on the host, under ASan/UBSan.

1. Firmware. The three AX201 images the driver ships (Qu-b0, Qu-c0 and QuZ-a0 with the hr-b0 radio, API 68) are read
   TLV by TLV. Every capability and command version the AWDL code relies on is checked against them, next to the
   AX210 image the AWDL code was brought up on.
2. Receive. AX201-format MPDU notifications (RX descriptor v1, 48 bytes) and the same frames in AX210 format (v3) go
   through the driver's own descriptor code and listener classifier, cut from ItlIwx.cpp: which bytes are read, and
   whether a frame is the AWDL listener's or the station's.
3. Transmit. The driver's own TX command fill, cut from ItlIwx.cpp, builds the gen2 command an AX201 gets and the
   gen3 command an AX210 gets. The AWDL rate words for the AX201's TX_CMD version are decoded with iwlwifi's rate
   format, and the AX201's transmit chains come from its firmware.
"""
from pathlib import Path
import re
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
firmware = root / "itlwm/firmware"
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
registers = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()

AX201 = ("iwlwifi-Qu-b0-hr-b0-68.ucode", "iwlwifi-Qu-c0-hr-b0-68.ucode", "iwlwifi-QuZ-a0-hr-b0-68.ucode")
AX210 = "iwlwifi-ty-a0-gf-a0-68.ucode"


def define(name):
    return int(re.search(r"#define %s\s+(\d+)" % name, registers).group(1))


TLV_API_CHANGES_SET = define("IWX_UCODE_TLV_API_CHANGES_SET")
TLV_ENABLED_CAPABILITIES = define("IWX_UCODE_TLV_ENABLED_CAPABILITIES")
TLV_PHY_SKU = define("IWX_UCODE_TLV_PHY_SKU")
TLV_CMD_VERSIONS = define("IWX_UCODE_TLV_CMD_VERSIONS")
CAPA_SESSION_PROT_CMD = define("IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD")
TX_CHAIN_POS = define("IWX_FW_PHY_CFG_TX_CHAIN_POS")


def read_firmware(name):
    """The driver's view of one ucode image: capabilities, command versions, PHY configuration."""
    data = (firmware / name).read_bytes()
    zero, magic = struct.unpack_from("<II", data, 0)
    assert zero == 0 and magic == 0x0A4C5749, name + ": not a TLV image"
    offset = 8 + 64 + 4 + 4 + 8
    capabilities, commands, phy_config = set(), {}, None
    while offset + 8 <= len(data):
        kind, length = struct.unpack_from("<II", data, offset)
        offset += 8
        body = data[offset:offset + length]
        if kind == TLV_ENABLED_CAPABILITIES and length == 8:
            index, bits = struct.unpack("<II", body)
            capabilities |= {index * 32 + bit for bit in range(32) if bits >> bit & 1}
        elif kind == TLV_CMD_VERSIONS:
            for at in range(0, length - length % 4, 4):
                command, group, version, notification = struct.unpack_from("<BBBB", body, at)
                commands[(group, command)] = version
        elif kind == TLV_PHY_SKU and length >= 4:
            phy_config = struct.unpack_from("<I", body)[0]
        offset += (length + 3) & ~3
    return capabilities, commands, phy_config


# (group, command) as the driver looks them up for AWDL: listen dwell, the P2P MAC/PHY/binding, the broadcast
# station, and raw transmit.
LONG, MAC_CONF = 0x1, 0x3
COMMANDS = {
    "PHY_CONTEXT_CMD": (LONG, 0x08), "ADD_STA": (LONG, 0x18), "TX_CMD": (LONG, 0x1c),
    "MAC_CONTEXT_CMD": (LONG, 0x28), "BINDING_CONTEXT_CMD": (LONG, 0x2b),
    "SESSION_PROTECTION_CMD": (MAC_CONF, 0x05),
}
# The listen dwell needs SESSION_PROTECTION_CMD; the driver checks this capability before using it.
assert "isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD)" in source
for name in AX201:
    assert '.fwname = "%s"' % name in source, name + " is not an image the driver loads"
assert 'const char iwl_ax201_name[] = "Intel(R) Wi-Fi 6 AX201 160MHz";' in source

reference_capabilities, reference_commands, _ = read_firmware(AX210)
tx_cmd_versions = set()
tx_chains = set()
for name in AX201:
    capabilities, commands, phy_config = read_firmware(name)
    assert CAPA_SESSION_PROT_CMD in capabilities, name + ": no session protection, so no AWDL listen dwell"
    for command, key in COMMANDS.items():
        assert key in commands, "%s: no version for %s" % (name, command)
        if command != "TX_CMD":
            # Same command layout as the AX210 the AWDL code was brought up on.
            assert commands[key] == reference_commands[key], "%s: %s v%d, AX210 has v%d" % (
                name, command, commands[key], reference_commands[key])
    # TX_CMD above 8 selects the rate format the AWDL rate words use (iwx_tx_fill_cmd: cmdver > 8).
    assert 8 < commands[COMMANDS["TX_CMD"]] < 99
    tx_cmd_versions.add(commands[COMMANDS["TX_CMD"]])
    assert phy_config is not None
    tx_chains.add((phy_config >> TX_CHAIN_POS) & 0xf)
    print("%s: session protection, TX_CMD v%d, MAC/PHY/binding/station/session-protection versions as on AX210, "
          "TX chains 0x%x" % (name, commands[COMMANDS["TX_CMD"]], (phy_config >> TX_CHAIN_POS) & 0xf))
assert len(tx_cmd_versions) == 1 and len(tx_chains) == 1
ax201_tx_cmd, = tx_cmd_versions
ax201_tx_chains, = tx_chains


def text_block(start, at=None):
    """From `start` (or offset `at`) to the brace closing the first block opened after it."""
    at = source.index(start) if at is None else at
    opening = source.index("{", at)
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[at:end]


def lines_between(first, last):
    """The source lines from the one holding `first` to the one holding `last`, both included."""
    a = source.rindex("\n", 0, source.index(first)) + 1
    b = source.index("\n", source.index(last, a)) + 1
    return source[a:b]


mac_context = text_block("static inline uint8_t iwxRxDescMacContext(")
classifier = text_block("static bool awdlCoexListenerFrame(")
listener_mac_id = re.search(r"constexpr uint32_t kAwdlCoexMacId = (\d+);", source).group(1)
rx_mq = text_block("iwx_rx_mpdu_mq(struct iwx_softc *sc, mbuf_t m, void *pktdata,")
descriptor_size = ("    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210)\n"
                   "        desc_size = sizeof(struct iwx_rx_mpdu_desc);\n"
                   "    else\n"
                   "        desc_size = IWX_RX_DESC_SIZE_V1;\n")
assert descriptor_size in rx_mq
descriptor_fields = lines_between("    const bool rxDescAx = ", "const bool rxDescMaskValid = ")
assert descriptor_fields in rx_mq
frame_mask = lines_between("    awdlRxMacMaskValid = true;", "    awdlRxMacMask = iwxRxDescMacContext(")
assert frame_mask in rx_mq
tx_fill_start = source.index("    if (sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210) {\n        tx_gen3 = ")
tx_fill = text_block(None, tx_fill_start)
assert source.startswith(" else {", tx_fill_start + len(tx_fill))
tx_fill += text_block(None, tx_fill_start + len(tx_fill))
assert "tx_gen2 = (struct iwx_tx_cmd_gen2 *)cmd->data;" in tx_fill
ht_rate = lines_between("        if (awdlCmdVer > 8 && awdlCmdVer != IWX_FW_CMD_VER_UNKNOWN)",
                        "            awdlFlags |= IWX_RATE_MCS_HT_MSK_V1 | uint32_t(awdlMcs);")
wide_rate = ("IWX_RATE_MCS_VHT_MSK | IWX_RATE_MCS_CHAN_WIDTH_80 |\n"
             "                                    IWX_RATE_MCS_NSS_MSK | IWX_RATE_MCS_ANT_AB_MSK | 4U")
assert wide_rate in source

program = r'''
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
typedef uint16_t __le16; typedef uint32_t __le32; typedef uint64_t __le64; typedef uint16_t __be16;
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t s8; typedef int16_t s16; typedef int32_t s32;
typedef unsigned int u_int;
#define offsetofend(T, m) (offsetof(T, m) + sizeof(((T *)0)->m))
#define BIT(n) (1UL << (n))
#define ETHER_ADDR_LEN 6
#define IEEE80211_ADDR_LEN 6
#define IEEE80211_NWID_LEN 32
// The host is little-endian, like the firmware's wire format.
#define le16toh(x) (x)
#define le32toh(x) (x)
#define le64toh(x) (x)
#define htole16(x) (x)
#define htole32(x) (x)
#define le32_to_cpup(p) (*(p))
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
struct ieee80211_frame { uint8_t i_fc[2], i_dur[2], i_addr1[6], i_addr2[6], i_addr3[6], i_seq[2]; } __packed;
#include "if_iwxreg.h"
#define IWX_DEVICE_FAMILY_22000 1
#define IWX_DEVICE_FAMILY_AX210 2

// What awdlCoexListenerFrame reads: the station's PHY context channel and the listener's state.
struct ieee80211_channel { unsigned number; };
struct iwx_phy_ctxt { ieee80211_channel *channel; };
struct iwx_node { iwx_phy_ctxt *in_phyctxt; };
struct ieee80211com { void *ic_bss; ieee80211_channel ic_channels[256]; };
static unsigned ieee80211_chan2ieee(ieee80211com *, const ieee80211_channel *c) { return c->number; }
struct iwx_softc { int sc_device_family; ieee80211com sc_ic; };
static bool awdlCoexProbe, awdlCoexPromiscLive, awdlCoexPromiscUncertain;
static unsigned awdlCoexChannel;
constexpr uint32_t kAwdlCoexMacId = ''' + listener_mac_id + r''';
static bool awdlRxMacMaskValid;
static uint8_t awdlRxMacMask;
''' + mac_context + "\n" + classifier + r'''

struct RxView { size_t desc_size; uint8_t chan; uint32_t rate; uint8_t mask; bool maskValid; };

// iwx_rx_mpdu_mq's own lines: the descriptor size, the fields read from it, and the mask iwx_rx_frame gets.
static RxView view(iwx_softc *sc, void *pktdata)
{
    struct iwx_rx_mpdu_desc *desc = (struct iwx_rx_mpdu_desc *)pktdata;
    size_t desc_size;
''' + descriptor_size + descriptor_fields + r'''
    RxView v = {desc_size, rxDescChan, rxDescRate, rxDescMask, rxDescMaskValid};
''' + frame_mask + r'''
    assert(awdlRxMacMaskValid == v.maskValid && awdlRxMacMask == v.mask);
    return v;
}

// What the 22000 family got before this change (ForbiddenItlwm 8c3b07b): no mask, so nothing it could prove.
static RxView before(iwx_softc *sc, void *pktdata)
{
    RxView v = view(sc, pktdata);
    if (sc->sc_device_family < IWX_DEVICE_FAMILY_AX210) {
        v.mask = 0;
        v.maskValid = false;
    }
    return v;
}

// An MPDU notification as the firmware writes it: descriptor, then the 802.11 frame. The other version's channel
// and mask bytes hold values that would give a different answer if the driver read the wrong layout.
static size_t notification(uint8_t *buffer, size_t capacity, bool v3, uint8_t channel, uint8_t mask)
{
    memset(buffer, 0, capacity);
    iwx_rx_mpdu_desc *desc = (iwx_rx_mpdu_desc *)buffer;
    desc->mpdu_len = 24;
    desc->status = IWX_RX_MPDU_RES_STATUS_CRC_OK | IWX_RX_MPDU_RES_STATUS_OVERRUN_OK;
    if (v3) {
        desc->v3.channel = channel;
        desc->v3.mac_context = mask;
        desc->v3.rate_n_flags = IWX_RATE_MCS_LEGACY_OFDM_MSK;
    } else {
        desc->v3.channel = 165;
        desc->v3.mac_context = 0xfe;
        desc->v1.channel = channel;
        desc->v1.mac_context = mask;
        desc->v1.rate_n_flags = IWX_RATE_MCS_LEGACY_OFDM_MSK;
    }
    const size_t size = v3 ? sizeof(iwx_rx_mpdu_desc) : IWX_RX_DESC_SIZE_V1;
    ieee80211_frame *frame = (ieee80211_frame *)(buffer + size);
    frame->i_fc[0] = 0xd0;   // action
    const uint8_t awdlBSSID[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    memcpy(frame->i_addr3, awdlBSSID, 6);
    return size + sizeof(*frame);
}

struct Scene { unsigned stationChannel, listenerChannel; };

static bool listenerFrame(iwx_softc *sc, const Scene &scene, const RxView &v)
{
    ieee80211_channel station = {scene.stationChannel};
    iwx_phy_ctxt phy = {&station};
    iwx_node node = {&phy};
    sc->sc_ic.ic_bss = &node;
    awdlCoexProbe = true;
    awdlCoexPromiscLive = true;
    awdlCoexChannel = scene.listenerChannel;
    const bool chanValid = v.chan > 0 && v.chan < nitems(sc->sc_ic.ic_channels);
    return awdlCoexListenerFrame(&sc->sc_ic, chanValid, v.chan, v.maskValid, v.mask);
}

static uint8_t command[512];

// iwx_tx's own command fill.
static uint16_t fill(iwx_softc *sc, ieee80211_frame *wh, u_int hdrlen, uint32_t totlen, uint16_t offload_assist,
                     uint32_t flags, uint32_t rate_n_flags)
{
    struct { uint8_t data[sizeof(command)]; } *cmd = (decltype(cmd))command;
    struct iwx_tx_cmd_gen2 *tx_gen2;
    struct iwx_tx_cmd_gen3 *tx_gen3;
    uint16_t cmd_size = 0;
''' + tx_fill + r'''
    return cmd_size;
}

static uint32_t awdlHtRate(uint8_t awdlCmdVer, int awdlMcs)
{
    uint32_t awdlFlags = 0;
''' + ht_rate + r'''
    return awdlFlags;
}

static uint16_t le16(const uint8_t *p) { return uint16_t(p[0] | p[1] << 8); }
static uint32_t le32(const uint8_t *p) { return uint32_t(p[0] | p[1] << 8 | p[2] << 16 | uint32_t(p[3]) << 24); }

int main()
{
    // The layout iwlwifi documents for these firmware APIs (iwl_rx_mpdu_desc, TX_CMD_API_S_VER_7 and _VER_8).
    static_assert(offsetof(iwx_rx_mpdu_desc, v1) == 20, "v1 follows DW2-DW6");
    static_assert(offsetof(iwx_rx_mpdu_desc, v1.channel) == 34, "v1 channel");
    static_assert(offsetof(iwx_rx_mpdu_desc, v1.mac_context) == 35, "v1 MAC context mask");
    static_assert(IWX_RX_DESC_SIZE_V1 == 48, "AX201 descriptor size");
    static_assert(sizeof(iwx_tx_cmd_gen2) == 20 && sizeof(iwx_tx_cmd_gen3) == 28, "TX command sizes");

    uint8_t buffer[256];
    iwx_softc ax201 = {IWX_DEVICE_FAMILY_22000, {}};
    iwx_softc ax210 = {IWX_DEVICE_FAMILY_AX210, {}};
    const uint8_t station = 1U << 0, listener = 1U << kAwdlCoexMacId;

    // The AX201 reads its own descriptor: v1's bytes, and the frame right after 48 bytes.
    notification(buffer, sizeof(buffer), false, 149, listener);
    RxView v = view(&ax201, buffer);
    assert(v.desc_size == 48 && v.chan == 149 && v.mask == listener && v.maskValid);
    assert(v.rate == IWX_RATE_MCS_LEGACY_OFDM_MSK);
    assert(((ieee80211_frame *)(buffer + v.desc_size))->i_addr3[5] == 0x73);
    notification(buffer, sizeof(buffer), true, 149, listener);
    v = view(&ax210, buffer);
    assert(v.desc_size == sizeof(iwx_rx_mpdu_desc) && v.chan == 149 && v.mask == listener && v.maskValid);

    struct Case { const char *what; Scene scene; uint8_t chan, mask; bool listener, listenerBefore; };
    const Case cases[] = {
        {"listener on 149, station on 36, listener's frame", {36, 149}, 149, listener, true, true},
        {"listener and station both on 36, listener's frame", {36, 36}, 36, listener, true, false},
        {"listener and station both on 36, station's frame", {36, 36}, 36, station, false, false},
        {"frame for both contexts (group)", {36, 36}, 36, station | listener, false, false},
        {"no mask, listener's channel only", {36, 149}, 149, 0, true, true},
        {"no mask, shared channel", {36, 36}, 36, 0, false, false},
        {"station's frame on the station's channel", {36, 149}, 36, station, false, false},
    };
    unsigned fixed = 0;
    for (const Case &c : cases) {
        notification(buffer, sizeof(buffer), false, c.chan, c.mask);
        const bool now201 = listenerFrame(&ax201, c.scene, view(&ax201, buffer));
        const bool was201 = listenerFrame(&ax201, c.scene, before(&ax201, buffer));
        notification(buffer, sizeof(buffer), true, c.chan, c.mask);
        const bool now210 = listenerFrame(&ax210, c.scene, view(&ax210, buffer));
        assert(now201 == c.listener && now210 == c.listener && was201 == c.listenerBefore);
        fixed += now201 != was201;
        printf("  RX %-52s AX201 %-8s (before: %-8s) AX210 %s\n", c.what, now201 ? "listener" : "station",
               was201 ? "listener" : "station", now210 ? "listener" : "station");
    }
    assert(fixed == 1);

    // Transmit: the AX201 gets the gen2 command, the AX210 gen3, each with the 802.11 header right after it.
    ieee80211_frame header = {};
    header.i_fc[0] = 0xd0;
    memset(header.i_addr1, 0xff, 6);
    const uint32_t rate = IWX_RATE_MCS_LEGACY_OFDM_MSK | IWX_RATE_MCS_ANT_A_MSK;
    uint16_t size = fill(&ax201, &header, sizeof(header), 400, 0x1234, 0x89abcdefU, rate);
    assert(size == 20 && le16(command) == 400 && le16(command + 2) == 0x1234 && le32(command + 4) == 0x89abcdefU);
    assert(le32(command + 16) == rate && !memcmp(command + 20, &header, sizeof(header)));
    size = fill(&ax210, &header, sizeof(header), 400, 0x1234, 0xcdefU, rate);
    assert(size == 28 && le16(command) == 400 && le16(command + 2) == 0xcdef && le32(command + 4) == 0x1234);
    assert(le32(command + 16) == rate && !memcmp(command + 28, &header, sizeof(header)));

    // Rate words for the AX201's TX_CMD version, decoded as iwlwifi's rate_n_flags v2: modulation in bits 8-10,
    // HT MCS within a stream in bits 0-2, second stream in bit 4, width in bits 11-13, antennas in bits 14-15.
    const uint8_t version = AX201_TX_CMD;
    for (int mcs = 0; mcs < 16; ++mcs) {
        const uint32_t word = awdlHtRate(version, mcs);
        assert((word >> 8 & 7) == 2 && (word & 7) == uint32_t(mcs % 8) && (word >> 4 & 1) == uint32_t(mcs / 8));
    }
    const uint32_t wide = ''' + wide_rate + r''';
    assert((wide >> 8 & 7) == 3 && (wide >> 11 & 7) == 2 && (wide >> 4 & 1) && (wide >> 14 & 3) == 3 && (wide & 15) == 4);
    // Two-stream HT and the 80 MHz VHT sends need both transmit chains; the AX201's firmware reports them.
    assert((AX201_TX_CHAINS & 3) == 3);
    puts("AX201 simulation: descriptor v1 read at the right offsets, listener frames told apart on a shared channel "
         "(1 case fixed), gen2 TX command laid out as TX_CMD_API_S_VER_7, HT/VHT rate words valid for TX_CMD v9: passed");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="ax201-sim-") as directory:
    src = Path(directory) / "ax201_sim.cpp"
    exe = Path(directory) / "ax201_sim"
    src.write_text(program)
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-Wno-everything", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", "-DAX201_TX_CMD=%d" % ax201_tx_cmd,
                    "-DAX201_TX_CHAINS=%d" % ax201_tx_chains, "-I" + str(root / "itlwm/hal_iwx"), str(src),
                    "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
