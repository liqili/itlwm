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
| Ventura 13.7.8 (22H730) | `ventura` | AirportItlwm-Ventura | Yes, tested on an AX201 sending to an iMac ([Ventura](#ventura-1378)) |
| Ventura, other 13.x builds | `ventura` | AirportItlwm-Ventura | No: normal Wi-Fi |
| Monterey and older | `monterey`, `bigsur`, `catalina`, `mojave`, `highsierra` | as before | No: normal Wi-Fi |
| Any (HeliPort) | `itlwm` | itlwm | No |

**The allow-list.** AirDrop starts only on a macOS build whose Wi-Fi stack was checked
([include/AWDLBuildGuard.hpp](../include/AWDLBuildGuard.hpp)): Tahoe 25G229, 25G241, 25G330, 25G332, 25G342 and
25G422; Sequoia 24G419, 24G517, 24G824, 24G830, 24H23, 24H32, 24H230, 24H232 and 24H241; Sonoma 23J220, 23J319,
23J520, 23J620 and 23J631; Ventura 22H730. On any other build the kext runs as normal Wi-Fi and says why in `ItlwmAWDLBuildCheck`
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
   "Waiting". `-itlawdlnostation` (experimental, not yet run on hardware, see [BOOT-FLAGS](BOOT-FLAGS.md#experimental))
   runs the listener on its own while no network is joined.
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

## Ventura 13.7.8

**Tested on hardware: AirDrop works.** On 13.7.8 (22H730) the `ventura` kext creates `awdl0` and runs the same
AirDrop listener, scheduler and frame code as Sonoma and later. On an X1 Carbon Gen 8 (AX201) with BTLEAdvFixup
0.9.11, AirDrop to an iMac on 13.7.8 works. It was also checked offline against 13.7.8's kernel collection: the
kext's imports resolve, and the new interface class matches all 320 of `IO80211P2PInterface`'s virtual slots. On
other machines, report what the `ItlwmAWDL…` properties in the I/O Registry and
`/usr/bin/log show --last boot --predicate 'eventMessage CONTAINS "AirportItlwm"'` say.

If AirDrop doesn't work after a cold boot, turn Wi-Fi off and on in the menu bar. That fixed it once on the
X1 Carbon, with no kext or config change.

Ventura's AWDL stack is an older design than the one the Sonoma+ code plugs into, so it gets its own interface class,
`ItlAWDLLegacyInterface` ([AirportAWDLLegacy.cpp](../AirportItlwm/AirportAWDLLegacy.cpp)):

- **`awdl0`.** On 13.7.8 `awdl0` is an `IO80211P2PInterface` (role 6) in `IO80211FamilyLegacy`, with no Skywalk and
  no `IO80211AWDLProtocol`. macOS asks for it with `setVIRTUAL_IF_CREATE`. The controller answers as Broadcom's
  driver does: `attachVirtualInterface` calls `createVirtualInterface`, which returns the new class. Its `init`
  creates Apple's `IO80211AWDLPeerManager`, which runs AWDL above the radio as on a real Mac.
- **Requests.** macOS's AWDL settings arrive as `apple80211VirtualRequest` calls. They follow the Sonoma class's
  rules: the sync parameters and frame template, the channel sequence (which the scheduler follows), the master
  and secondary master channels, the election values, the master indication and unicast MI, and the presence mode.
  `getPEER_CACHE_MAXIMUM_SIZE` returns unsupported, so IO80211's default cache (8 peers) applies.
- **Peer cache (`-itlpeercache`, opt-in).** 13.7.8's peer manager asks the driver to cache each AWDL peer it
  hears (`setPEER_CACHE_CONTROL`). By default the request is refused, as before. IO80211 then logs "Cache Peer …
  ioctl failed!" and tries again on every packet from that peer (42 tries within a millisecond in one X1 Carbon
  log), and it sends no unicast MIs to a peer it hasn't cached ("Not sending UMI because peer … is not cached"). With `-itlpeercache` the driver accepts the request, as
  Sonoma's does, and posts the chip's indication (event 51) from its next timer tick. 13.7.8 accepts that event
  while AWDL is up. `ITLAWDLPeerCache` counts the adds, updates and deletes, the refused requests, and the
  indications posted and lost. The answer to `getPEER_CACHE_MAXIMUM_SIZE` stays unsupported: an answer of 4 would
  make 13.7.8 drop every packet to a peer it hasn't cached.
- **HT and VHT capabilities.** `awdl0` answers them with Sonoma's values (two HT streams and VHT MCS 0–9 on two
  streams; one stream on a one-stream card). 13.7.8's peer manager builds TLV 7 of every AWDL frame from the HT
  answer. The controller's older answer had no MCS set, so TLV 7 ended without the MCS map. Peers' `wifip2pd` logged
  "Failed to parse event[48]" for each of our frames, never posted us as a peer, and their kernel dropped our data.
- **Frames.** Received AWDL action frames go to the peer manager through `bpfTapInput(m, 12, metadata, 72)`, as
  Broadcom's driver delivers them. Sync frames are built from the template macOS stored, with the same code as
  Sonoma's.
- **Data.** Received AWDL data goes up through `inputPacket` as Ethernet frames. `awdl0`'s `outputPacket` queues
  macOS's frames for the HAL. The queue's `popTransmit` and `popTransmitFor` are Sonoma's code
  ([tests/awdl_legacy.py](../tests/awdl_legacy.py) checks they stay the same).
- **Country.** macOS picks AirDrop's 5 GHz channel from the country the driver reports. The `ventura` kext reports
  `itlwm_cc` if it's set. Otherwise it reports the Country element of the router it's joined to, as Apple's Macs do,
  and the firmware's country when it isn't joined. Joined to a router that advertises DE, an iPhone and an iMac use
  channel 44 (Germany has no 149), and so does this Mac. A Mac that reported NZ or US there planned 149 while its
  peers stayed on 44. So on Ventura, `itlwm_cc` puts the Mac out of step with Apple devices joined to a router that
  advertises another country; setting the router's region fixes that for all of them.
- **Flags.** The tested set is on by default, as on Sonoma: `-itlawdliface` creates `awdl0`. `-itlawdloff` goes
  back to plain Wi-Fi. `-itlawstart` adds the availability-window start and end events. `-itlpeercache` accepts
  the peer cache (above); on Sonoma and later it's part of the scheduler's default set, on Ventura it's only the boot
  argument.
- **Build check.** Only 22H730 is on the allow-list. At load the kext also checks spread-out slots of
  `IO80211P2PInterface`'s table, and `ItlwmAWDLBuildCheck` reads "blocked: IO80211P2PInterface table differs" if
  they moved.

Not known yet, and the first things to look at on hardware:

- Other cards and peers: only an AX201 sending to an iMac has been tried. `ItlwmAWDLLegacyCounters` counts what
  was handed to the peer manager and what failed.
- The availability-window events use Sonoma's payload sizes; Ventura's weren't checked.
- `-itlpeercache` on the X1 Carbon (13.7.8): `ITLAWDLPeerCache` showed 8 adds, 0 refused, 16 indications posted
  and 0 lost, and the "ioctl failed" lines were gone. An iPhone still took about 10 s to find the Mac, so the
  refusals weren't what made discovery slow. What does isn't known yet.
- Why AirDrop once failed after a cold boot. `awdl0` was up and BTLEAdvFixup's hooks were in place, but
  `ITLAWDLAwStartPosts` showed no availability-window starts posted (sync role 0). Turning Wi-Fi off and on fixed it.
- Instant Hotspot: `-btleadvlocalkeys` and `-btleadvirklist` have no Ventura patterns. BTLEAdvFixup's other Ventura
  patterns (advertising, scanning, the random address, extended connections and the duplicate filter) match 13.7.8's
  `bluetoothd` (`tests/btleadv_patterns.py --target ventura`) and ran on the X1 Carbon.
- Ventura builds before 13.7.8 weren't checked and run as plain Wi-Fi.

## Building

You need the Xcode Command Line Tools and [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK) in the
repository root (`git clone https://github.com/acidanthera/MacKernelSDK`).

```bash
python3 tools/build.py --target tahoe --out build/tahoe
```

`--target` takes the names in the table above. The first build generates `include/FwBinary.cpp` from
`itlwm/firmware`. The Xcode project builds the same sources for its targets (`tests/xcode_sources.py` checks that).
It has no Sequoia or Tahoe target, so use `tools/build.py` for those.

Each push to the `awdl-airdrop` branch is built in GitHub Actions
([airdrop-branch.yml](../.github/workflows/airdrop-branch.yml)), and the workflow can also be run by hand on any
branch. Each run has one artifact per macOS (Ventura, Sonoma, Sequoia, Tahoe) holding `AirportItlwm.kext` and
`BTLEAdvFixup.kext`, kept 30 days. Nothing is published: the releases are `main.yml`'s, on `master`.

## Tests

```bash
FORBIDDEN_SKIP_LOCALKEYS=1 python3 tools/test_awdl.py
```

This runs the AWDL, BTLEAdvFixup and Wi-Fi host tests under ASan and UBSan, the AX201 simulation and the Xcode/build.py
source comparison. It needs no Wi-Fi hardware. The `bluetoothd` pattern checks run against this Mac's own
`bluetoothd` on Tahoe and on Ventura 13.7.8. Point `FORBIDDEN_SEQUOIA_BLUETOOTHD`, `FORBIDDEN_SONOMA_BLUETOOTHD`,
`FORBIDDEN_VENTURA_BLUETOOTHD` or `FORBIDDEN_2673_BLUETOOTHD` at a copy to check those. `tests/awdl_legacy.py`
checks that every AirDrop function and variable the HAL imports is defined for the Ventura kext.
`tests/awdl_legacy_sim.py` runs Ventura's whole `AirportAWDLLegacy.cpp` against a host model of 13.7.8's IO80211
(a model, so it can't show the peer manager takes the frames). `tests/ax201_sim.py` checks the listener's commands
against every 22000-family firmware, and `tests/awdl_rx_fuzz.cpp` fuzzes every parser that reads a peer's bytes.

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
- AirDrop on Ventura 13.7.8 ([above](#ventura-1378)), new in this port: neither fork has it.
- The firmware table generator skips hidden files and folders. Before, an editor's folder in `itlwm/firmware`
  produced a second `fwList`.
- A test fixture's queue array was one entry short of the driver's, which UBSan reported.

Credits are in [docs/ForbiddenItlwm/README.md](ForbiddenItlwm/README.md#credits). AWDL work there builds on
laobamac's AirportItlwm for Tahoe and Sequoia, on FranciumOS-org/AirPort_RTW89, and on the Open Wireless Link
research. BTLEAdvFixup is GPL-3.0-only ([its licence](../BTLEAdvFixup/LICENSE)). AirDrop is a trademark of
Apple Inc. This project isn't affiliated with Apple or Intel.
