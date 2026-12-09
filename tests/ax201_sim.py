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
4. The listener's command sequence on every 22000-family image the driver ships (AX201, AX200 and the Qu 9560s,
   all of which get v1 descriptors and gen2 commands): each capability and command version the sequence branches
   on (own-channel mode and the low-latency command need dynamic quota; the binding's size and LMAC; the PHY
   context's layout; the internal aux station), read with the driver's first-match lookup, has to take the AX210's
   branch, and the station numbers the listener and its peers use (AWDLPeerSlot.hpp) have to fit each image's
   station count. The command layouts sent are checked against iwlwifi's sizes for those versions, and the
   firmware's ordering rules (a MAC before the binding naming it, the binding gone before the MAC) against the
   order of the sends in the source.
5. A bounded, deterministic fuzz of RX descriptors of both versions through the same driver code: each descriptor
   is exactly its version's size on the heap, so ASan stops any read past it, and every answer is checked against
   iwlwifi's field offsets and the classifier's contract.

What this can't show: that the firmware accepts the commands (only hardware answers that), and the HAL's own
functions run here only where they're cut out whole; the command order is read from the source, not executed.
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
TLV_FW_NUM_STATIONS = int(re.search(r"#define IWX_UCODE_TLV_CONST_BASE\s+(0x[0-9a-f]+)", registers).group(1), 16)
assert re.search(r"#define IWX_UCODE_TLV_FW_NUM_STATIONS\s+\(IWX_UCODE_TLV_CONST_BASE \+ 0\)", registers)
CAPA_SESSION_PROT_CMD = define("IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD")
CAPA_BINDING_CDB_SUPPORT = define("IWX_UCODE_TLV_CAPA_BINDING_CDB_SUPPORT")
CAPA_CDB_SUPPORT = define("IWX_UCODE_TLV_CAPA_CDB_SUPPORT")
CAPA_DYNAMIC_QUOTA = define("IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA")
TX_CHAIN_POS = define("IWX_FW_PHY_CFG_TX_CHAIN_POS")
CMD_VER_UNKNOWN = define("IWX_FW_CMD_VER_UNKNOWN")
MAX_FW_CMD_VERSIONS = int(re.search(r"#define IWX_MAX_FW_CMD_VERSIONS\s+(\d+)",
                                    (root / "itlwm/hal_iwx/if_iwxvar.h").read_text()).group(1))
STATION_COUNT_MAX = int(re.search(r"#define IWX_STATION_COUNT_MAX\s+(\d+)", source).group(1))


def read_firmware(name):
    """The driver's view of one ucode image: capabilities, command versions, PHY configuration, station count."""
    data = (firmware / name).read_bytes()
    zero, magic = struct.unpack_from("<II", data, 0)
    assert zero == 0 and magic == 0x0A4C5749, name + ": not a TLV image"
    offset = 8 + 64 + 4 + 4 + 8
    capabilities, commands, phy_config, stations, version_lists = set(), {}, None, None, 0
    while offset + 8 <= len(data):
        kind, length = struct.unpack_from("<II", data, offset)
        offset += 8
        body = data[offset:offset + length]
        if kind == TLV_ENABLED_CAPABILITIES and length == 8:
            index, bits = struct.unpack("<II", body)
            capabilities |= {index * 32 + bit for bit in range(32) if bits >> bit & 1}
        elif kind == TLV_CMD_VERSIONS:
            # iwx_read_firmware refuses a second list or one longer than its table; iwx_lookup_cmd_ver takes the
            # first entry for a command (these images list one other command twice, group 0xe's 0x17).
            version_lists += 1
            assert length // 4 <= MAX_FW_CMD_VERSIONS, name + ": command versions don't fit the driver's table"
            for at in range(0, length - length % 4, 4):
                command, group, version, notification = struct.unpack_from("<BBBB", body, at)
                commands.setdefault((group, command), version)
        elif kind == TLV_PHY_SKU and length >= 4:
            phy_config = struct.unpack_from("<I", body)[0]
        elif kind == TLV_FW_NUM_STATIONS and length == 4:
            stations = struct.unpack_from("<I", body)[0]
            assert stations <= STATION_COUNT_MAX, name + ": the driver refuses this station count"
        offset += (length + 3) & ~3
    assert version_lists == 1, name + ": the driver needs exactly one command version list"
    return capabilities, commands, phy_config, stations


def image_families():
    """Each firmware image the driver's device configurations name, with their device families."""
    families, read = {}, 0
    for block in re.finditer(r"const struct iwl_cfg \w+ = \{(.*?)\n\};", source, re.S):
        image = re.search(r'\.fwname = "([^"]+)"', block.group(1))
        family = re.search(r"\.device_family = (IWX_DEVICE_FAMILY_\w+)", block.group(1))
        if image:
            read += 1
            families.setdefault(image.group(1), set()).add(family.group(1) if family else None)
    assert read == source.count('.fwname = "'), "a device configuration this test can't read"
    return families


families = image_families()
# Every 22000-family image the kext carries: the AX201's three, the AX200's and the Qu 9560s'.
FAMILY_22000 = sorted(name for name, family in families.items()
                      if family == {"IWX_DEVICE_FAMILY_22000"} and (firmware / name).exists())
assert set(AX201) <= set(FAMILY_22000) and "iwlwifi-cc-a0-68.ucode" in FAMILY_22000
assert families[AX210] == {"IWX_DEVICE_FAMILY_AX210"}


# (group, command) as the driver looks them up for AWDL: listen dwell, the P2P MAC/PHY/binding, the broadcast
# station, and raw transmit.
LONG, MAC_CONF = 0x1, 0x3
COMMANDS = {
    "PHY_CONTEXT_CMD": (LONG, 0x08), "ADD_STA": (LONG, 0x18), "TX_CMD": (LONG, 0x1c),
    "MAC_CONTEXT_CMD": (LONG, 0x28), "BINDING_CONTEXT_CMD": (LONG, 0x2b),
    "SESSION_PROTECTION_CMD": (MAC_CONF, 0x05),
}
# The listener's low-latency command (MAC_CONF group); unlisted in these images.
LOW_LATENCY = (MAC_CONF, int(re.search(r"constexpr uint8_t kIwxLowLatencyCmd = (0x[0-9a-f]+);", source).group(1), 16))
# The listen dwell needs SESSION_PROTECTION_CMD; the driver checks this capability before using it.
assert "isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD)" in source
for name in AX201:
    assert '.fwname = "%s"' % name in source, name + " is not an image the driver loads"
assert 'const char iwl_ax201_name[] = "Intel(R) Wi-Fi 6 AX201 160MHz";' in source

# Capabilities the listener's commands branch on: whether it gets its own channel (and the low-latency command),
# the binding's layout and LMAC, the listen dwell.
BRANCHES = {"dynamic quota": CAPA_DYNAMIC_QUOTA, "binding with LMAC": CAPA_BINDING_CDB_SUPPORT,
            "CDB": CAPA_CDB_SUPPORT, "session protection": CAPA_SESSION_PROT_CMD}


def low_latency_version(capabilities, commands):
    """awdlCoexListener's rule (checked against the source below): unlisted counts as v1 with dynamic quota."""
    version = commands.get(LOW_LATENCY, CMD_VER_UNKNOWN)
    if version == CMD_VER_UNKNOWN and CAPA_DYNAMIC_QUOTA in capabilities:
        version = 1
    return version


reference_capabilities, reference_commands, _, _ = read_firmware(AX210)
tx_cmd_versions = set()
tx_chains = set()
station_counts = []
for name in FAMILY_22000:
    capabilities, commands, phy_config, stations = read_firmware(name)
    for what, capability in BRANCHES.items():
        assert (capability in capabilities) == (capability in reference_capabilities), (
            "%s: %s differs from the AX210, so the listener's commands take another branch" % (name, what))
    assert CAPA_SESSION_PROT_CMD in capabilities, name + ": no session protection, so no AWDL listen dwell"
    assert CAPA_DYNAMIC_QUOTA in capabilities, name + ": no dynamic quota, so no own channel for the listener"
    # iwlwifi sends a binding without lmac_id (24 bytes) to firmware without this; the driver always sends 28.
    assert CAPA_BINDING_CDB_SUPPORT in capabilities, name + ": wants the binding without its LMAC"
    for command, key in COMMANDS.items():
        assert key in commands, "%s: no version for %s" % (name, command)
        if command != "TX_CMD":
            # Same command layout as the AX210 the AWDL code was brought up on.
            assert commands[key] == reference_commands[key], "%s: %s v%d, AX210 has v%d" % (
                name, command, commands[key], reference_commands[key])
    # PHY_CONTEXT_CMD v3: iwx_phy_ctxt_cmd_v3's 32-byte command, whatever the ultra-high-band capability says.
    assert commands[COMMANDS["PHY_CONTEXT_CMD"]] == 3
    # ADD_STA 12 and up: the firmware keeps its own aux station, so station 1 is never the host's.
    assert commands[COMMANDS["ADD_STA"]] >= 12
    assert low_latency_version(capabilities, commands) == 1 == low_latency_version(reference_capabilities,
                                                                                    reference_commands)
    # TX_CMD above 8 selects the rate format the AWDL rate words use (iwx_tx_fill_cmd: cmdver > 8).
    assert 8 < commands[COMMANDS["TX_CMD"]] < 99
    tx_cmd_versions.add(commands[COMMANDS["TX_CMD"]])
    assert phy_config is not None
    tx_chains.add((phy_config >> TX_CHAIN_POS) & 0xf)
    station_counts.append(stations or 0)   # none listed: awdlFirmwareStations stays 0, which means 16
    print("%s: TX_CMD v%d, PHY_CONTEXT v3, ADD_STA v%d, low latency v1, dynamic quota, binding with LMAC (5 GHz on LMAC %d), "
          "session protection, other versions as on AX210, TX chains 0x%x, %s stations" % (
              name, commands[COMMANDS["TX_CMD"]], commands[COMMANDS["ADD_STA"]],
              1 if CAPA_CDB_SUPPORT in capabilities else 0, (phy_config >> TX_CHAIN_POS) & 0xf, stations), flush=True)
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
# The whole descriptor is there before any field of it is read.
assert rx_mq.index("    if (maxlen < desc_size) {") < rx_mq.index("desc->status")
rx_channel_valid = "awdlCoexListenerFrame(ic, rxDescChan > 0 && rxDescChan < nitems(ic->ic_channels), rxDescChan, "
assert rx_mq.count(rx_channel_valid) == 2   # what listenerFrame and the fuzz below pass as chanValid


def in_order(text, what, *steps):
    """The steps appear in this order in the text, each after the one before."""
    at = 0
    for step in steps:
        found = text.find(step, at)
        assert found >= 0, "%s: %r missing or out of order" % (what, step)
        at = found + len(step)


# The rules the listener's command sequence branches on, as the firmware checks above assume them.
listener = text_block("int ItlIwx::\nawdlCoexListener(struct iwx_softc *sc, bool add)")
assert listener.endswith("    awdlCoexPublish();\n    return err;\n}")
assert ('if (!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA)) {\n'
        '            awdlCoexMultiState = "no-dynamic-quota";') in listener
assert ("const bool llCapable = isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA);\n"
        "            if (llVer == IWX_FW_CMD_VER_UNKNOWN && llCapable)\n                llVer = 1;") in listener
assert "} else if (llVer != 1) {" in listener and "struct iwx_mac_low_latency_cmd ll = {};" in listener
assert ("!isset(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT) ?\n"
        "                           IWX_LMAC_24G_INDEX : IWX_LMAC_5G_INDEX);") in listener
assert "    if (iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD) == 3)\n        return iwx_phy_ctxt_cmd_v3(" in source
phy_v3 = text_block("int ItlIwx::\niwx_phy_ctxt_cmd_v3(")
assert "    struct iwx_phy_context_cmd cmd;" in phy_v3
assert "return iwx_send_cmd_pdu(sc, IWX_PHY_CONTEXT_CMD, 0, sizeof(cmd), &cmd);" in phy_v3
assert "    if (cmdver != IWX_FW_CMD_VER_UNKNOWN && cmdver >= 12)\n        return 0;" in text_block(
    "int ItlIwx::\niwx_add_aux_sta(")
# The firmware's ordering rules: a context exists before a binding names it, and leaves the binding (and loses its
# station) before it goes.
bind_send = "iwx_send_cmd_pdu_status(sc, IWX_BINDING_CONTEXT_CMD, sizeof(bind), &bind, &status);"
in_order(listener, "listener added",
         "const int phyErr = iwx_phy_ctxt_cmd(sc, own, 1, 1, IWX_FW_CTXT_ACTION_MODIFY, 0);",
         "err = awdlCoexMacSend(sc, IWX_FW_CTXT_ACTION_ADD);",
         "bind.macs[multi ? 0 : 1] = htole32(IWX_FW_CMD_ID_AND_COLOR(kAwdlCoexMacId, 0));", bind_send,
         "iwx_cmd_id(kIwxLowLatencyCmd, IWX_MAC_CONF_GROUP, 0)")
in_order(listener, "listener removed",
         "const int peerErr = awdlCoexBaRemoveAllPeers(sc);", "const int txErr = awdlCoexTxTeardown(sc);",
         "err = " + bind_send, "const int macErr = awdlCoexMacSend(sc, IWX_FW_CTXT_ACTION_REMOVE);",
         "awdlSchedCh6Remove(sc);", "awdlSchedHandleMac(sc, IWX_FW_CTXT_ACTION_REMOVE)")
in_order(text_block("bool ItlIwx::\nawdlSchedHandleEnsure("), "handle added",
         "int err = awdlSchedHandleMac(sc, IWX_FW_CTXT_ACTION_ADD);",
         "bind.macs[1] = htole32(IWX_FW_CMD_ID_AND_COLOR(kAwdlSchedHandleMacId, 0));", "err = " + bind_send)
in_order(text_block("bool ItlIwx::\nawdlSchedCh6Ensure("), "channel 6 added",
         "int err = iwx_phy_ctxt_cmd(sc, phy, 1, 1, IWX_FW_CTXT_ACTION_MODIFY, 0);",
         "mac.action = htole32(IWX_FW_CTXT_ACTION_ADD);", "err = iwx_send_cmd_pdu(sc, IWX_MAC_CONTEXT_CMD",
         "bind.action = htole32(IWX_FW_CTXT_ACTION_ADD);", "err = " + bind_send)
in_order(text_block("void ItlIwx::\nawdlSchedCh6Remove("), "channel 6 removed",
         "awdlCh6TxTeardown(sc);", "bind.action = htole32(IWX_FW_CTXT_ACTION_REMOVE);", "int err = " + bind_send,
         "mac.action = htole32(IWX_FW_CTXT_ACTION_REMOVE);", "iwx_send_cmd_pdu(sc, IWX_MAC_CONTEXT_CMD")
assert "    cmd.sta_id = IWX_MONITOR_STA_ID;" in text_block("int ItlIwx::\nawdlCoexTxSetup(")
low_latency_struct = text_block("struct iwx_mac_low_latency_cmd {")
assert source.startswith(" __packed;", source.index(low_latency_struct) + len(low_latency_struct))


def constant(name):
    return re.search(r"constexpr (?:int|uint8_t|uint32_t) %s = (\d+);" % name, source).group(1)


identifiers = "".join("constexpr unsigned %s = %s;\n" % (name, constant(name)) for name in (
    "kAwdlSchedHandleMacId", "kAwdlSchedCh6MacId", "kAwdlCoexPhyId", "kAwdlSchedCh6PhyId", "kAwdlBaStationId",
    "kAwdlCh6TxStaId"))
softc_header = (root / "itlwm/hal_iwx/if_iwxvar.h").read_text()
identifiers += "".join("constexpr unsigned %s = %s;\n" % (name, re.search(r"#define %s (\d+)" % name, softc_header).group(1))
                       for name in ("IWX_STATION_ID", "IWX_AUX_STA_ID", "IWX_MONITOR_STA_ID"))

program = r'''
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "AWDLPeerSlot.hpp"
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
static bool awdlCoexStandaloneLive, awdlCoexAdded;   // -itlawdlnostation: no standalone listener here
static unsigned awdlCoexChannel;
constexpr uint32_t kAwdlCoexMacId = ''' + listener_mac_id + r''';
static bool awdlRxMacMaskValid;
static uint8_t awdlRxMacMask;
// The listener's other contexts and stations (ItlIwx.cpp, if_iwxvar.h).
''' + identifiers + low_latency_struct + r''' __packed;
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

// The classifier's contract, stated apart from its code (the comment above awdlCoexListenerFrame): only while the
// listener receives promiscuously, a frame is the listener's if the MAC mask names the listener and not the
// station, or if it came in on the listener's channel while the station is on another.
static bool contract(bool promiscuous, unsigned stationChannel, unsigned listenerChannel, uint8_t chan, uint8_t mask)
{
    if (!promiscuous)
        return false;
    if ((mask & 1U << kAwdlCoexMacId) && !(mask & 1U))
        return true;
    return chan && stationChannel && chan == listenerChannel && stationChannel != listenerChannel;
}

static uint64_t fuzzState = 0x243f6a8885a308d3ULL;
static uint32_t fuzzNext()
{
    fuzzState ^= fuzzState << 13;
    fuzzState ^= fuzzState >> 7;
    fuzzState ^= fuzzState << 17;
    return uint32_t(fuzzState >> 32);
}

// Descriptors of both versions, random but biased to the channels and masks that matter, through the driver's
// field reads and classifier, in random listener states. Each descriptor is exactly its size on the heap.
static void fuzzReceive(iwx_softc *ax201, iwx_softc *ax210)
{
    static const uint8_t channels[] = {0, 1, 6, 11, 36, 44, 149, 165, 255};
    static const uint8_t masks[] = {0, 1, 2, 3, 4, 6, 0xfd, 0xfe, 0xff};
    const uint8_t listenerBit = 1U << kAwdlCoexMacId;
    unsigned outcomes[2][4] = {};   // per version: not promiscuous, station's, listener's by mask, by channel
    const unsigned rounds = 200000;
    for (unsigned round = 0; round < rounds; ++round) {
        const bool v3 = fuzzNext() & 1;
        iwx_softc *sc = v3 ? ax210 : ax201;
        const size_t size = v3 ? sizeof(iwx_rx_mpdu_desc) : IWX_RX_DESC_SIZE_V1;
        // iwlwifi's offsets: RX_MPDU_RES_START_API_S_VER_1 (22000 family) and _VER_3 (AX210 family).
        const size_t chanAt = v3 ? 42 : 34, maskAt = v3 ? 43 : 35, rateAt = v3 ? 36 : 28;
        uint8_t *desc = (uint8_t *)malloc(size);
        for (size_t at = 0; at < size; ++at)
            desc[at] = uint8_t(fuzzNext());
        if (fuzzNext() & 1)
            desc[chanAt] = channels[fuzzNext() % nitems(channels)];
        if (fuzzNext() & 1)
            desc[maskAt] = masks[fuzzNext() % nitems(masks)];
        const RxView v = view(sc, desc);
        assert(v.desc_size == size && v.chan == desc[chanAt] && v.mask == desc[maskAt] && v.maskValid);
        assert(v.rate == le32(desc + rateAt));
        const RxView old = before(sc, desc);
        assert(old.chan == v.chan && old.maskValid == v3 && (!v3 || old.mask == v.mask));

        // The scene: the station's channel (0: no channel, or no station at all), the listener's (often the same).
        const bool node = fuzzNext() % 8;
        const unsigned stationChannel = fuzzNext() % 4 ? channels[fuzzNext() % nitems(channels)] : 0;
        const unsigned listenerChannel = fuzzNext() % 4 ? channels[fuzzNext() % nitems(channels)] : stationChannel;
        const bool probe = fuzzNext() % 8, live = fuzzNext() & 1, uncertain = !(fuzzNext() % 4);
        ieee80211_channel stationChan = {stationChannel};
        iwx_phy_ctxt phy = {stationChannel ? &stationChan : nullptr};
        iwx_node stationNode = {&phy};
        sc->sc_ic.ic_bss = node ? &stationNode : nullptr;
        awdlCoexProbe = probe;
        awdlCoexPromiscLive = live;
        awdlCoexPromiscUncertain = uncertain;
        awdlCoexChannel = listenerChannel;
        const bool chanValid = v.chan > 0 && v.chan < nitems(sc->sc_ic.ic_channels);
        const bool got = awdlCoexListenerFrame(&sc->sc_ic, chanValid, v.chan, v.maskValid, v.mask);
        sc->sc_ic.ic_bss = nullptr;
        const bool promiscuous = probe && (live || uncertain);
        const unsigned seen = node ? stationChannel : 0;
        assert(got == contract(promiscuous, seen, listenerChannel, v.chan, v.mask));
        // On a channel the station shares with the listener, or on the station's own, the station keeps every
        // frame the mask doesn't give to the listener alone.
        const bool maskListener = (v.mask & listenerBit) && !(v.mask & 1U);
        if (!maskListener && seen && (seen == listenerChannel || v.chan == seen))
            assert(!got);
        ++outcomes[v3][!promiscuous ? 0 : !got ? 1 : maskListener ? 2 : 3];
        free(desc);
    }
    for (int version = 0; version < 2; ++version)
        for (int outcome = 0; outcome < 4; ++outcome)
            assert(outcomes[version][outcome] > 100);
    printf("  RX fuzz: %u descriptors (v1 %zu bytes, v3 %zu), field offsets and the classifier's contract held; "
           "v1: %u station's, %u listener's by mask, %u by channel, %u not promiscuous\n", rounds,
           size_t(IWX_RX_DESC_SIZE_V1), sizeof(iwx_rx_mpdu_desc), outcomes[0][1], outcomes[0][2], outcomes[0][3],
           outcomes[0][0]);
}

int main()
{
    // The layout iwlwifi documents for these firmware APIs (iwl_rx_mpdu_desc, TX_CMD_API_S_VER_7 and _VER_8).
    static_assert(offsetof(iwx_rx_mpdu_desc, v1) == 20, "v1 follows DW2-DW6");
    static_assert(offsetof(iwx_rx_mpdu_desc, v1.channel) == 34, "v1 channel");
    static_assert(offsetof(iwx_rx_mpdu_desc, v1.mac_context) == 35, "v1 MAC context mask");
    static_assert(IWX_RX_DESC_SIZE_V1 == 48, "AX201 descriptor size");
    static_assert(sizeof(iwx_tx_cmd_gen2) == 20 && sizeof(iwx_tx_cmd_gen3) == 28, "TX command sizes");
    static_assert(offsetof(iwx_rx_mpdu_desc, v3.rate_n_flags) == 36 && offsetof(iwx_rx_mpdu_desc, v3.channel) == 42 &&
                  offsetof(iwx_rx_mpdu_desc, v3.mac_context) == 43, "v3 fields");
    // The listener's commands at the versions every 22000-family image lists (checked from the firmware):
    // BINDING_CMD_API_S_VER_2 (VER_1 is the 24 bytes before lmac_id), PHY_CONTEXT_CMD_API_VER_3,
    // SESSION_PROTECTION_CMD_API_S_VER_1, and the low-latency command's v1.
    static_assert(sizeof(iwx_binding_cmd) == 28 && offsetof(iwx_binding_cmd, lmac_id) == 24, "binding v2");
    static_assert(sizeof(iwx_phy_context_cmd) == 32 && offsetof(iwx_phy_context_cmd, lmac_id) == 16, "PHY v3");
    static_assert(sizeof(iwx_session_prot_cmd) == 24, "session protection v1");
    static_assert(sizeof(iwx_mac_low_latency_cmd) == 8, "low latency v1");
    // Contexts: the station's MAC 0 and PHY 0, then the listener's, the handle's and channel 6's, each its own
    // and inside what every one of these firmwares has (4 MACs and 3 PHY contexts for the driver), at most
    // two MACs (listener and handle) in one binding.
    static_assert(kAwdlCoexMacId && kAwdlSchedHandleMacId && kAwdlSchedCh6MacId, "MAC 0 is the station's");
    static_assert(kAwdlCoexMacId != kAwdlSchedHandleMacId && kAwdlCoexMacId != kAwdlSchedCh6MacId &&
                  kAwdlSchedHandleMacId != kAwdlSchedCh6MacId, "distinct MACs");
    static_assert(kAwdlCoexMacId < IWX_NUM_MAC_INDEX_DRIVER && kAwdlSchedHandleMacId < IWX_NUM_MAC_INDEX_DRIVER &&
                  kAwdlSchedCh6MacId < IWX_NUM_MAC_INDEX_DRIVER, "MAC numbers");
    static_assert(kAwdlCoexPhyId && kAwdlSchedCh6PhyId && kAwdlCoexPhyId != kAwdlSchedCh6PhyId &&
                  kAwdlCoexPhyId < IWX_NUM_PHY_CTX && kAwdlSchedCh6PhyId < IWX_NUM_PHY_CTX, "PHY numbers");
    static_assert(IWX_MAX_MACS_IN_BINDING >= 2, "listener and handle share a binding");
    // Stations: the listener's (the monitor's number), channel 6's, and each peer slot's, below each image's
    // station count, through the driver's own slot rules.
    static_assert(ItlAWDL::kFirstPeerStation == kAwdlBaStationId && ItlAWDL::kChannel6Station == kAwdlCh6TxStaId,
                  "slot numbering");
    static const unsigned firmwareStations[] = FW_STATIONS;
    for (unsigned stations : firmwareStations) {
        const unsigned limit = stations ? stations : 16, slots = ItlAWDL::usablePeerSlots(true, stations);
        assert(IWX_MONITOR_STA_ID < limit && kAwdlCh6TxStaId < limit && kAwdlBaStationId < limit);
        assert(slots >= 1 && ItlAWDL::stationForSlot(slots - 1) < limit);
        for (unsigned slot = 0; slot < slots; ++slot) {
            const uint8_t station = ItlAWDL::stationForSlot(slot);
            assert(station != IWX_STATION_ID && station != IWX_AUX_STA_ID && station != IWX_MONITOR_STA_ID &&
                   station != kAwdlCh6TxStaId);
        }
    }
    printf("  Listener commands: binding v2, PHY v3, session protection v1, low latency v1 layouts; MACs %u/%u/%u, "
           "PHYs %u/%u; %u peer stations on %u firmware stations\n", kAwdlCoexMacId, kAwdlSchedHandleMacId,
           kAwdlSchedCh6MacId, kAwdlCoexPhyId, kAwdlSchedCh6PhyId, ItlAWDL::usablePeerSlots(true, firmwareStations[0]),
           firmwareStations[0]);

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
    fuzzReceive(&ax201, &ax210);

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
                    "-DAX201_TX_CHAINS=%d" % ax201_tx_chains,
                    "-DFW_STATIONS={%s}" % ",".join(str(n) for n in station_counts),
                    "-I" + str(root / "itlwm/hal_iwx"), "-I" + str(root / "include"), str(src),
                    "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
