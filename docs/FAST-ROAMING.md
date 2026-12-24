# Fast roaming: 802.11r, 802.11k and 802.11v

Tested on a ThinkPad X1 Carbon Gen 8 (AX201) on Tahoe with FT-PSK access points (9 roams across 3 access
points, no drops); FT-802.1X is host-tested only. Tahoe, Sequoia and Sonoma **On by default** for FT-PSK, 802.11k and 802.11v, the parts tested on hardware; FT-802.1X needs `-itlft8021x`.
Turn parts off with the flags in [Boot flags](#boot-flags).

## Why AirportItlwm can do this

itlwm on its own presents an Ethernet card, so macOS only sees a cable that is plugged in or not, and
everything Wi-Fi happens inside the driver. AirportItlwm presents a real Apple Wi-Fi interface instead,
but the whole 802.11 state machine still runs in the driver: the OpenBSD net80211 stack scans, picks the
access point, authenticates, associates and runs the 4-way handshake, and macOS's WiFi framework only
asks for a network and is told the result. Roaming between access points of the same network is already
the driver's job: net80211 starts a background scan when the signal drops and moves to a better access
point by itself. Fast roaming plugs into that roam. macOS doesn't need to know about it.

## What each part does

**802.11r, Fast BSS Transition (`-itlft`).** On a network whose access points advertise a Mobility Domain
element and an FT AKM next to the plain one, the first association becomes an *initial mobility domain
association*: the driver picks FT-PSK (AKM 4) or FT-802.1X (AKM 3), sends the Mobility Domain element,
learns the key holder IDs (R0KH-ID, R1KH-ID) from the association response, and the 4-way handshake
derives its keys through the FT key hierarchy (PMK-R0 from the PSK or the second half of the 802.1X MSK,
PMK-R1, PTK). When net80211 then roams to another access point in the same mobility domain, it uses FT
authentication (algorithm 2) and a Reassociation Request carrying PMKR1Name and a MIC; the reassociation
response hands over the group keys (GTK, and IGTK with management frame protection) encrypted. The keys
are installed when the station enters RUN and the link is up again with no 4-way handshake: a few
frames instead of a full EAP exchange or handshake.

If the target refuses FT authentication, the driver falls back to open authentication and an initial
association there. If an access point's association or reassociation response doesn't check out (no
FTE, wrong MIC), FT is turned off for that access point until macOS asks for another join. The same goes for
a target that refuses the reassociation: the roam ends at once, the link goes down and macOS rejoins.
(v2.4.0 kept the link up with no data passing for up to 5 s.)

**When it roams.** macOS names the access point's BSSID in every join, and net80211 only starts its own
roam scan when no BSSID was named, so in the first release (v2.4.0) a Mac roamed only when the access point
sent an 802.11v request; on a walk where none came, it held on to the old access point down to -83 dBm and
lost the link. Now, while the link is an FT session, a weak signal (under about -73 dBm on 5 GHz, -66 dBm on
2.4 GHz, net80211's threshold) starts the roam scan as well. After it the driver moves, by FT, to the
strongest access point of the same mobility domain if it is at least 8 dB stronger than the current one and
at least -75 dBm; otherwise it stays. It never goes back to an access point just because macOS named its
BSSID (if the signal is good again when the scan ends, it stays too). Scans that find nothing better come at
most about 10 s apart. `weakScans` and `weakRoams` in `ItlwmFastRoam` count them; `-itlnoweakroam` turns this
off (roams then only on 802.11v requests). First X1C8 walk (Tahoe): 3 weak-signal FT roams, with no 802.11v
requests from the access points.

FT-802.1X is experimental and needs `-itlft8021x`. It also needs the 64-byte MSK: the driver uses it once it
has seen macOS hand one over; until then an 802.1X association stays plain 802.1X/SHA256-802.1X.

**802.11k, radio measurement (`-itlrrm`).** Only with access points that advertise it, the association
request carries the RM Enabled Capabilities element (link measurement, neighbor report, beacon
passive/active/table measurement) and the RM capability bit. The driver:

- answers beacon requests from its scan results (in all three modes; passive and active requests are
  also answered from the scan results, without a new scan), with the reporting detail the access point
  asked for;
- answers link measurement requests (signal, RCPI, link margin);
- asks for a neighbor report once the link is up (when the access point offers it) and keeps the list;
- answers other measurement types with "incapable".

**802.11v, BSS Transition Management (`-itlwnm`).** Only on an 802.11r association, with access points that
advertise 802.11v, the association request carries the Extended Capabilities element with the BSS Transition
bit. When the access point sends a BSS Transition Management Request, the driver starts a roam scan, picks a
target, answers "accept" with it or "no suitable candidate" (status 7) and, on accept, moves there by FT. On
status 7 it stays where it is. A target must:

- be one the station can move to by FT: same network and mobility domain, WPA2 with CCMP, an FT AKM of the
  same kind as the current one, compatible management frame protection, and no refused roam since the join;
- be heard at -82 dBm or better, and not have preference 0 (or be missing from an abridged list);
- unless the request says the access point is about to end the association: be at least as strong as the
  current access point, or, if the request names it, at least -70 dBm.

Of those, the access point's preference decides, then the signal. Without 802.11r a move would have to leave the
current access point first, and on Tahoe and Sequoia macOS then leaves the network. So the driver doesn't offer
802.11v there, and answers a request that comes anyway with status 7. (v2.4.0 accepted such requests, and also
picked access points it could not join or that were much weaker; `-itlnownm` avoids that there.)

## Boot flags

The same rule as AirDrop's flags ([BOOT-FLAGS](BOOT-FLAGS.md)): without any flag, 802.11r (FT-PSK), 802.11k and
802.11v are on.

| Flag | Effect |
| --- | --- |
| `-itlnoft` | 802.11r off, and with it the roams 802.11v and weak signal start |
| `-itlnorrm` | 802.11k off |
| `-itlnownm` | 802.11v off |
| `-itlnoweakroam` | No roam scan on weak signal: roam only when the access point asks (802.11v) |
| `-itlfastroamoff` | All of it off; wins over every other flag here |
| `-itlft8021x` | Experimental: FT-802.1X on enterprise networks, once macOS has handed over a 64-byte MSK |
| `-itlfastroamnodefaults` | The old rule: everything off unless set. Then `-itlfastroam` turns on all three parts, `-itlft`, `-itlrrm` and `-itlwnm` one each, and `-itlft8021x` means FT-802.1X from the first enterprise join |
| `-itlfastroam`, `-itlft`, `-itlrrm`, `-itlwnm` | Still read; with the defaults they change nothing |

`ItlwmFastRoam` in the I/O Registry shows what's on and what happened:

```bash
ioreg -l -w0 | grep -o '"ItlwmFastRoam" = "[^"]*"'
```

The fields are: which parts are on (`weakroam=1`: roams on weak signal too) and which rule chose them (`rule=defaults`, `nodefaults` or `off`); the FT session (`on`/`off`, AKM, mobility domain ID, whether
PMK-R0 exists, roam phase); initial FT associations and failures; FT roams started and done; FT
authentication and reassociation failures; access points FT was turned off for; beacon and link
measurement reports sent; neighbor report requests and answers and the neighbors known; BSS transition
requests, accepted and rejected, and the last status sent; roam scans weak signal started (`weakScans`) and
the roams they chose (`weakRoams`). It is refreshed with every scan.

## How it hooks into net80211

`include/FastRoam.hpp` holds the protocol: element parsing and building, the FT key hierarchy, FT MIC,
group key unwrapping, the FT session state machine, and the 802.11k/v request parsers, report builders
and target choice. It has no kernel dependencies, so `tests/fastroam.cpp` runs it on the host.
`itl80211/openbsd/net80211/ieee80211_fastroam.c` connects it to net80211; `ieee80211_fastroam.h` lists the
hooks. Each hook sits on a line that already existed (the RSN parameter choice, the association
request, authentication, the association response, RUN, the 4-way handshake messages 1–3, the end of a
scan, action frames, beacons of the associated access point), so the Ventura build, which uses Apple's
supplicant, compiles exactly as before: there every hook is the expression the line had.

## Tests

- `tests/fastroam.cpp` (in `tools/test_awdl.py`): the RFC 4493 AES-CMAC vectors; FT key hierarchy;
  RSNE/MDE/FTE building and parsing; a simulated access point for an initial mobility domain
  association followed by an FT roam, for FT-PSK and FT-802.1X, with and without management frame
  protection, with tampered frames refused; 802.11k beacon/link/neighbor handling; 802.11v target choice
  and responses; 200,000 rounds of random frames into every parser.
- `tests/fastroam_reference.py`: an independent Python implementation of hostapd's FT key derivation
  (`wpa_derive_pmk_r0`, `wpa_derive_pmk_r1`, `wpa_pmk_r1_to_ptk`) compared against the C++ one.
- `tests/enterprise_v2_differential.py`: every join request the previous build accepted is handled
  identically; the only change is that FT-PSK join requests, which were refused, now join as WPA2-PSK
  (net80211 then picks FT-PSK when the access point offers it and 802.11r is on).
- `tests/fastroam_roam_sim.py`: the driver's `ieee80211_fastroam.c` through modelled FT roams on the default
  flags, and every boot-flag rule above; refused reassociations; and 802.11v requests the station must not
  follow (no 802.11r, an access point it can't join by FT, a much weaker one).

## Testing with OpenWrt

Two OpenWrt access points (or one with two radios as separate BSSs) with the same SSID:

```
# /etc/config/wireless, on every access point's wifi-iface of the network
option ieee80211r '1'
option mobility_domain 'a1b2'          # same on all access points
option ft_over_ds '0'                  # this driver does FT over the air
option ft_psk_generate_local '1'       # PSK networks: no R0KH/R1KH lists needed
option reassociation_deadline '1000'
option ieee80211k '1'
option rrm_neighbor_report '1'
option rrm_beacon_report '1'
option bss_transition '1'
option wnm_sleep_mode '0'
```

In LuCI: Network → Wireless → Edit → Interface Configuration → WLAN roaming: tick 802.11r Fast
Transition, set the Mobility Domain, FT protocol "FT over the Air", and "Generate PMK locally" for PSK;
802.11k/802.11v options are under Advanced Settings (needs the full `wpad` package, not `wpad-basic`).
For FT-802.1X, list every access point in `r0kh`/`r1kh` instead of generating locally.

Then, with the default flags (add `-itlft8021x` for an FT-802.1X network):

1. Join the network. `ItlwmFastRoam` should show `session=on` and `initial=1`; `logread` on the access
   point shows the association with `FT` AKM.
2. Walk away from the first access point, or lower its transmit power, until the driver roams (`weakRoams`). `roamsDone`
   counts up, the kernel log has `FT roam to … done`, and hostapd logs `FT authentication`.
3. 802.11v: `ubus call hostapd.wlan0 bss_transition_request '{"addr":"<the Mac's MAC>",
   "disassociation_imminent":false,"neighbors":["<neighbor report hex of the other AP>"],
   "abridged":true}'`; `btmRequests`/`btmAccepted` count up and the Mac moves.
4. 802.11k: `ubus call hostapd.wlan0 rrm_beacon_req '{"addr":"<the Mac's MAC>","op_class":0,
   "channel":255,"duration":100,"mode":2,"bssid":"ff:ff:ff:ff:ff:ff"}'`; `beaconReports` counts up.

## Not done

- FT-SAE (WPA3-Personal with 802.11r): SAE in this driver is experimental (`-itlwmwpa3`). On a WPA3
  network the driver doesn't use FT.
- FT-only networks (only AKM 3 or 4 advertised): net80211 needs a plain AKM it supports to pick the
  network; mixed networks (PSK + FT-PSK, the usual OpenWrt setup) work.
- FT over the DS (through the current access point), resource requests, SHA-384 FT (AKM 13).
- Only CCMP. Networks still offering TKIP as group cipher stay on plain WPA2.
- 802.11k measurements other than beacon and link; 802.11v other than BSS transition.
- A known issue before this work: when a background scan refreshes the joined access point from its
  beacon, net80211 overwrites the negotiated AKM with every AKM in the beacon. FT puts its AKM back; a
  SHA256-PSK association still loses it (not changed here).
