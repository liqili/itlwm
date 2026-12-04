# AirDrop (AWDL) on Intel Wi-Fi

AirportItlwm can give macOS an AWDL radio, the peer-to-peer Wi-Fi link that AirDrop, Handoff's data path and
Universal Clipboard run on. macOS's own Wi-Fi stack does everything above the radio. Normal Wi-Fi stays connected
while AirDrop runs.

The AWDL code is ported from [ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm) 0.7.0-beta.2, a fork of
this driver. Its own documents are kept in [docs/ForbiddenItlwm](ForbiddenItlwm/README.md), and the guides it wrote are
in this folder ([INSTALL](INSTALL.md), [BOOT-FLAGS](BOOT-FLAGS.md), [TROUBLESHOOTING](TROUBLESHOOTING.md),
[HOW-IT-WORKS](HOW-IT-WORKS.md)). **In this repository the kext keeps its usual name:** where those guides say
`ForbiddenItlwm.kext`, use `AirportItlwm.kext` (bundle `com.zxystd.AirportItlwm`, executable
`Contents/MacOS/AirportItlwm`). Kernel log lines start with `AirportItlwm:`.

> [!WARNING]
> Experimental kernel code. Test from a USB stick with a copy of your EFI. Before a macOS update, boot once without
> `-btleadv` and its other `-btleadv…` flags.

## Which macOS gets AirDrop

Every macOS has its own kext. Build the one for your version (see [Building](#building)).

| macOS | `tools/build.py --target` | Xcode target | AirDrop |
| --- | --- | --- | --- |
| Tahoe 26.x | `tahoe` | none | Yes, on the builds in the allow-list below |
| Sequoia 15.2 and newer | `sequoia` | none | Yes, on the builds in the allow-list |
| Sonoma 14.4 and newer | `sonoma` | AirportItlwm-Sonoma14.4 | Test build (one user report on an AX200) |
| Sonoma 14.0 to 14.3 | `sonoma14.0` | AirportItlwm-Sonoma14.0 | No: normal Wi-Fi |
| Ventura 13.x, 13.7.8 (22H730) included | `ventura` | AirportItlwm-Ventura | No: normal Wi-Fi ([why](#ventura-137x)) |
| Monterey and older | `monterey`, `bigsur`, `catalina`, `mojave`, `highsierra` | as before | No: normal Wi-Fi |
| Any (HeliPort) | `itlwm` | itlwm | No |

**The allow-list.** AirDrop starts only on a macOS build whose Wi-Fi stack was checked
([include/AWDLBuildGuard.hpp](../include/AWDLBuildGuard.hpp)): Tahoe 25G229, 25G241, 25G330, 25G332, 25G342 and
25G422; Sequoia 24G419, 24G517, 24G824, 24G830, 24H23, 24H32, 24H230, 24H232 and 24H241; Sonoma 23J220, 23J319,
23J520, 23J620 and 23J631. On any other build the kext runs as normal Wi-Fi and says why in `ItlwmAWDLBuildCheck`
(I/O Registry). `-itlawdlanybuild` overrides the list, at your own risk.

**Cards.** The AWDL code is in the `iwx` part of the driver: AX210, AX211 and AX411 (AX210 family), and AX200, AX201,
AX101 and the 9560/9461/9462 on 10th-gen and newer boards (22000 family). The 7000, 8000 and older 9000-series cards
run on `iwm` and get normal Wi-Fi only. `bash tools/compat/check_compat.sh` tells you which part your card uses.

## What you need

1. The kext for your macOS, in `EFI/OC/Kexts` in place of the old `AirportItlwm.kext`.
2. `BTLEAdvFixup.kext` (in [BTLEAdvFixup](../BTLEAdvFixup/README.md), needs Lilu) and `-btleadv` in `boot-args`.
   Without Bluetooth LE advertising the iPhone never finds the Mac. Disable `IntelBTPatcher.kext`
   ([INSTALL](INSTALL.md#opencore)).
3. A Wi-Fi network joined. AirDrop's listener runs beside the station, so with no network joined transfers stay on
   "Waiting".
4. No OCLP "Modern Wireless" root patch.

The Wi-Fi side needs no flags: the tested AirDrop set is on by default. `-itlawdloff` turns AirDrop off and leaves
normal Wi-Fi. [BOOT-FLAGS](BOOT-FLAGS.md) lists the rest.

## AX201 and the rest of the 22000 family

ForbiddenItlwm was developed on an AX211; users report the AX201 working. This port fixes one AX201-specific gap
and checks the AX201's firmware and command formats against what the AWDL code sends.

**Fixed: telling the AirDrop listener's frames from the station's.** The AWDL listener is a second firmware MAC
context (id 1) beside the station (id 0). Each received frame's descriptor carries a mask of the contexts it was
received for. The AX210 family's descriptor is version 3 and the code read the mask from it. The 22000 family's
version 1 descriptor carries the same mask (iwlwifi's `iwl_rx_mpdu_desc_v1.mac_context`, offset 35), but the code
treated it as absent. On an AX201 the listener's frames were then sorted by channel alone. That fails when the
listener and the station share a channel, which is the common case with an iPhone on the router's 5 GHz channel.
The HAL now reads the mask from both versions (`iwxRxDescMacContext` in
[ItlIwx.cpp](../itlwm/hal_iwx/ItlIwx.cpp)). A zero mask still means "unknown", so firmware that leaves it empty
behaves as before.

**Checked, no change needed:**

- The AX201's firmware (`iwlwifi-Qu-b0-hr-b0-68`, `Qu-c0-hr-b0-68`, `QuZ-a0-hr-b0-68`) has session protection
  (capability 54), which the listener's time sharing needs.
- Its MAC context, PHY context, binding, station and session-protection command versions are the AX210's.
- `TX_CMD` is version 9 (AX210: 10). Both use the new rate format, and the AX201 gets the gen2 command (20 bytes).
  The HT and VHT rate words the AWDL send path builds are valid for it.
- TX chains are `0x3`: two streams.

**Simulated.** [tests/ax201_sim.py](../tests/ax201_sim.py) parses the real AX201 firmware files. It takes the
descriptor, listener-classification and TX-command code from `ItlIwx.cpp` and compiles it with the real
`if_iwxreg.h` under ASan and UBSan. It then runs receive and send cases as an AX201, as the AX201 before the fix,
and as an AX210:

```
  RX listener and station both on 36, listener's frame    AX201 listener (before: station ) AX210 listener
```

That row is the fix. All other cases match the AX210. The test fails if the fix is reverted.

**Not tested on AX201 hardware by this port.** Please report results with `bash tools/compat/check_compat.sh`.

## Ventura 13.7.x

The `ventura` kext builds and its imports resolve against Ventura 13.7.8's (22H730) kernel collection. Its
vtables match `IO80211FamilyLegacy`'s, so it runs as normal Wi-Fi there. **AirDrop isn't there yet.** The AWDL
code above plugs into the newer IO80211 family that Sonoma 14.4 and later ship. Ventura's AWDL stack is a different
design:

- `awdl0` is an `IO80211P2PInterface` subclass created by the Wi-Fi driver, in `IO80211FamilyLegacy`. On 13.7.8
  `IO80211VirtualInterface` derives straight from `IOService` (no Skywalk). Its instances are 544 bytes.
- Upstream's V1 headers list three virtuals (`postPeerPresence`, `postPeerAbsence`, `postPeerPresenceIPv6`) that
  13.7.8 no longer has, so every later slot was off by three. That is why `setVIRTUAL_IF_CREATE` was turned off on
  13.0 and later.
- The driver receives AWDL's sync and schedule as requests through `apple80211VirtualRequest`
  (`setAWDL_SYNC_PARAMS`, `setAWDL_SYNC_FRAME_TEMPLATE`, `setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE`,
  `setPEER_CACHE_CONTROL` and others).
- Received action frames go to the legacy peer manager through `bpfTapInput(m, 12, header, 72)` on `awdl0`; data
  comes in through `inputPacket` as Ethernet frames, and goes out through the interface's `outputPacket`.
- Ventura's IO80211 family has no `IO80211AWDLProtocol`, so the Sonoma+ interface class can't be reused as is.

The plan, in order:

1. V1 headers matched to 13.7.8's `IO80211VirtualInterface` and `IO80211P2PInterface`, slot by slot.
2. An AWDL interface class on `IO80211P2PInterface` that implements the `setAWDL_*` calls on top of the HAL's
   existing listener, schedule and frame builders.
3. `setVIRTUAL_IF_CREATE` for the AWDL role on 13.x.
4. Received AWDL action frames delivered to the peer manager, and the data path (`inputPacket`/`outputPacket`).
5. 22H730 added to the allow-list.
6. BTLEAdvFixup patterns for Ventura's `bluetoothd`.
7. Bring-up on a real Ventura machine with an Intel card.

Steps 1 to 6 can be checked offline on a 13.7.8 Mac. Step 7 needs the hardware.

## Building

You need the Xcode Command Line Tools and [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK) in the
repository root (`git clone https://github.com/acidanthera/MacKernelSDK`).

```bash
python3 tools/build.py --target tahoe --out build/tahoe
```

`--target` takes the names in the table above. The first build generates `include/FwBinary.cpp` from
`itlwm/firmware`. The Xcode project builds the same sources for its targets (`tests/xcode_sources.py` checks that).
It has no Sequoia or Tahoe target, so use `tools/build.py` for those.

## Tests

```bash
FORBIDDEN_SKIP_LOCALKEYS=1 python3 tools/test_awdl.py
```

This runs the AWDL, BTLEAdvFixup and Wi-Fi host tests under ASan and UBSan, the AX201 simulation and the Xcode/build.py
source comparison. It needs no Wi-Fi hardware. The `bluetoothd` pattern checks run against this Mac's own
`bluetoothd` on Tahoe only. Point `FORBIDDEN_SEQUOIA_BLUETOOTHD`, `FORBIDDEN_SONOMA_BLUETOOTHD` or
`FORBIDDEN_2673_BLUETOOTHD` at a copy to check those.

## What was ported, and from where

[ax210-airdrop-awdl-hackintosh](https://github.com/kevineduardo/ax210-airdrop-awdl-hackintosh) and ForbiddenItlwm are
both AirportItlwm forks with AWDL. ForbiddenItlwm was taken as the base:

- It sits directly on this repository's history (itlwm 2.4.0), so it merges with full history.
- It covers more macOS builds and cards, including user AX201 reports.
- It has host tests for most of its AWDL code.

From it:

- The native AWDL interface for Sonoma 14.4+, Sequoia 15.2+ and Tahoe.
- The `iwx` HAL's second MAC context (the listener), its scheduler and the AWDL frame code.
- The macOS build allow-list.
- BTLEAdvFixup, the host tests, `tools/compat` and the guides.

On top of the merge:

- The kext keeps this repository's name, bundle ID, version and Xcode targets. The Sequoia and Tahoe targets build
  with `tools/build.py`.
- New AWDL and crypto sources are added to every Xcode target.
- Sonoma 14.0, Ventura, Monterey, Big Sur, Catalina, Mojave and High Sierra build again; ForbiddenItlwm built only
  Sonoma 14.4+, Sequoia and Tahoe. On the targets without AWDL, AWDL-only code is compiled out or stubbed, so no
  kext imports a symbol it doesn't define.
- The AX201 receive fix and the simulation above.
- The firmware table generator skips hidden files and folders. Before, an editor's folder in `itlwm/firmware`
  produced a second `fwList`.
- A test fixture's queue array was one entry short of the driver's, which UBSan reported.

Credits are in [docs/ForbiddenItlwm/README.md](ForbiddenItlwm/README.md#credits). AWDL work there builds on
laobamac's AirportItlwm for Tahoe and Sequoia, on FranciumOS-org/AirPort_RTW89, and on the Open Wireless Link
research. BTLEAdvFixup is GPL-3.0-only ([its licence](../BTLEAdvFixup/LICENSE)). AirDrop is a trademark of
Apple Inc. This project isn't affiliated with Apple or Intel.
