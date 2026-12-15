# WPA2-Enterprise (802.1X / EAP): plan

Status: plan only, nothing here is implemented. Written 2026-12-08 against `tahoe-router-country` (27cea2f).

Every claim below says what it rests on:
- **code**: read in this tree;
- **host-tested**: a test in `tools/test_awdl.py` exercises it;
- **hardware**: seen on a real machine;
- **unverified**: inferred, needs a test.

## 1. Where things stand

- **A "!" (no internet) on a password network wasn't enterprise or the driver.** On 2026-12-08 the X1 Carbon
  (AX201, Tahoe 26.7.3, this fork's Tahoe kext) joined a WPA2/WPA3-Personal network and showed "!". The join and
  the WPA2 handshake worked; the Mac's IPv4 was set to "Using DHCP with manual address" with an address that only
  fits another network. The log of that day has no 802.1X attempt in it: no `eapolclient` lines.
- **No enterprise network has been tried** with this fork yet. Section 7 says what to collect when one is.
- This fork already has most of the plumbing for macOS's own supplicant, on all three driver paths (code):

| Target | Driver path | Who runs EAP | Who runs the 4-way handshake | How the key reaches the driver |
| --- | --- | --- | --- | --- |
| Ventura 13.x (and older V1 targets) | `AirportItlwm.cpp`, `AirportSTAIOCTL.cpp`, built with `-DUSE_APPLE_SUPPLICANT` | macOS `eapolclient` | **macOS** (IO80211FamilyLegacy's RSN supplicant, `useAppleRSNSupplicant()` returns true) | PTK/GTK through `setCIPHER_KEY` (`setPTK`/`setGTK`) |
| Sonoma 14.4+ | `AirportItlwmSkywalkInterface.cpp`, `IO80211FAMILY_V2`, no WCL | `eapolclient` | **driver** (net80211 `ieee80211_recv_4way_msg1`…) | PMK/MSK through `setCIPHER_KEY` → `ieee80211_pmksa_add` |
| Sequoia 15 / Tahoe 26 | `WCL/WCL.cpp` (`AIRPORT_WCL`) | `eapolclient` | **driver** (net80211) | PMK/PMKSA/MSK through WCL command 8 → `installWCLKey` → `ieee80211_pmksa_add`; a cached PMK can also come inside the join request (`startWCLJoin`) |

All three paths depend on these pieces, which already exist (code):

- **EAPOL receive:** `ieee80211_enqueue_data` (`itl80211/openbsd/net80211/ieee80211_input.c`).
  - V1 passes every EAPOL frame up (`USE_APPLE_SUPPLICANT`).
  - V2 and WCL pass a copy of each EAPOL frame up on 802.1X networks, and still feed EAPOL-Key frames to
    `ieee80211_eapol_key_input`.
- **EAPOL transmit:** `ieee80211_encap` (`ieee80211_output.c:625/641`) lets EtherType 0x888E through before the port
  is valid. Everything else is held back.
- **Link up at association, so `eapolclient` can send:** the RUN transition in `ieee80211_proto.c` (around line 1990),
  now one shared `ieee80211_run_raises_link` (G7). WCL decides from `ic_wcl_enterprise`; V2 reads the negotiated
  AKM with `ieee80211_is_8021x_akm`; both defer the link on personal networks until the driver's own handshake has
  keys, and raise it at once on 802.1X and open (host-tested: `tests/wcl_enterprise_link.py`, both flavors; from
  ForbiddenItlwm #69). V1 always raises the link.
- **BSS info for the framework (WCL):** `wclBssInfo` is captured while scanning (`WCL.cpp` around line 597) because,
  per the comment there, without it "neither the BSSID nor the SSID reach the 802.1X supplicant".
- **EAPOL-Key length checks:** `include/EAPOLKeyLength.hpp`, host-tested (`tests/eapol_key_length.cpp`).
- **PTK derivation for SHA-256 AKMs:** `include/PTKDerivation.hpp`, host-tested (`tests/ptk_derive.cpp`).

History:
- Upstream 6e80a7a (2020) said "WPA2 Enterprise works" for the V1 path.
- Upstream 8e898d0 (2023, zxystd) added the Sonoma path.
- 45ec80f (2026-11, ForbiddenItlwm #69, runmain's patch) fixed the WCL link-up. ForbiddenItlwm's CHANGELOG says
  runmain tested it on an AX210 with WPA2-Enterprise, and that it wasn't tested on the project's own machine.

**This fork has never been hardware-tested on an enterprise network**. The school failure on 2026-12-08 was on a password network (section 1).

## 2. Recommendation

**Keep macOS's own supplicant (`eapolclient`) on every macOS version. The driver's job is to pass EAPOL frames, raise
the link at association, accept the PMK macOS hands over, and run the 4-way handshake (Sonoma, Sequoia, Tahoe), or to
install the PTK/GTK macOS derives (Ventura).** Fix the gaps listed in section 4, starting with whatever the first
enterprise test's logs show.

Why:
- **EAP methods come free.** The driver never sees the EAP method: it moves EAPOL frames and gets a 32-byte PMK.
  PEAP-MSCHAPv2, EAP-TTLS (PAP, MSCHAPv2 and the other inner methods `eapolclient` supports), EAP-TLS and EAP-FAST all
  work if one of them does. EAP-TLS and TTLS-PAP usually need a configuration profile on the macOS side; that's macOS
  configuration, not driver work (unverified for this fork).
- **It's the normal macOS experience.** The Wi-Fi menu, the keychain, certificate trust prompts, `.mobileconfig`
  profiles, MDM, and auto-join of saved enterprise networks.
- **Most of the code exists.** The remaining work is gap-fixing and diagnostics (hundreds of lines), not a new
  subsystem.
- **No crypto, TLS or credentials in the kernel.**

Rejected:

- **An in-kernel supplicant** (EAP state machine, TLS, MSCHAPv2 and certificate checks in the kext):
  - thousands of lines of security-critical code in ring 0;
  - credentials would need a private path into the kernel;
  - no keychain, profile or UI integration;
  - nothing upstream to port that fits IOKit.
  The PR #1075 author and upstream issue #101 rule this out for the same reasons.
- **PR #1075's model** (a userspace supplicant in HeliPort, over new itlwm user-client calls): it's built for the
  `itlwm` kext, an Ethernet-style driver driven by HeliPort. It doesn't apply to AirportItlwm, which is what this fork
  ships and what the X1C8 runs, because AirportItlwm already has macOS's supplicant. Section 3 lists what to borrow.

### Per approach

| | A: macOS supplicant (recommended) | B: in-kernel supplicant | C: PR #1075 (HeliPort + itlwm) |
| --- | --- | --- | --- |
| Ventura 13.x | Already wired (V1, Apple RSN supplicant); needs a hardware test | Possible, but would replace a working Apple path | itlwm kext only; no Wi-Fi menu |
| Sonoma 14.4+ | Wired; known AKM bug (section 4, G3) | Possible | itlwm only |
| Sequoia 15 / Tahoe 26 | Wired through WCL; never tried on an enterprise network | Possible | itlwm only (the PR was tested on 15.7.7 with itlwm) |
| EAP methods | Everything `eapolclient` does (PEAP, TTLS, TLS, FAST…) | Whatever gets written; TLS in kernel | PEAP-MSCHAPv2 only (in HeliPort) |
| PMK caching | Ventura: Apple's supplicant (RSN IE override carries the PMKID). WCL: a cached PMK in the join request, then net80211 sends the PMKID. Sonoma: the net80211 cache, never cleared | Would have to be written | net80211 cache; the PR doesn't use cached reconnects |
| Roaming | Driver-initiated roam needs a new EAP run (no OKC/FT); WCL roams through a new join | Same | Same |
| Risk | Low: driver-side bookkeeping only | High | Medium; doesn't help AirportItlwm |
| Size | About 300–600 lines with tests | 5,000+ lines | 430 lines (PR) plus the HeliPort side |

## 3. Upstream PR #1075

- **Title:** "Add 802.1X (WPA2-Enterprise) support for a userspace supplicant"
- **Author and state:** dantdmdarealguy; **open, not merged, no reviews and no review comments** (as of 2026-12-08);
  GitHub reports it mergeable.
- **Commits (2):**
  - 05047e49: a user-client off-by-one fix, also PR #1074;
  - 9b332afb: the feature.
- **Size:** 8 files, +430 −5.
- **Scope:** **itlwm only**; it says "AirportItlwm (`IO80211FAMILY_V2`) is untouched". The client side is HeliPort
  PR OpenIntelWireless/HeliPort#288.

What it does:
- `ieee80211_input.c`, under `#ifndef IO80211FAMILY_V2` (the itlwm build): on 802.1X networks, non-Key EAPOL frames
  (EAP-Packet, Start, Logoff) go to a global function pointer, `ieee80211_eapol_input`, and up the stack. Key frames
  stay in the kernel.
- `itlwm.cpp`: a 16-slot ring buffer per instance, with frames of up to 1600 bytes. HeliPort polls it with
  `IOCTL_80211_RX_EAPOL`.
- New user-client calls:
  - `ASSOCIATE_ENTERPRISE`: RSN, WPA2, AKM 802.1X only;
  - `TX_EAPOL`: straight to `outputPacket`, because the link is down until the handshake;
  - `RX_EAPOL`;
  - ID 13 reserved, because kexts without #1074 panic on it.
- `IOCTL_80211_WPA_KEY`, previously a stub, now takes `{ssid, status, pmk}`. On success it calls
  `ieee80211_pmksa_add` under the negotiated AKM, the same mechanism as OpenBSD's `SIOCS80211KEYAVAIL`. On failure it
  deauths.
  - It's only accepted for `ic_des_essid`.
  - It runs on the command gate.
- `externalMethod` checks each selector's struct size.

How it was tested (the author's report): macOS 15.7.7, AC 9560, one network (`TAMU_WiFi`, PEAP-MSCHAPv2). First join,
auto-join at login and a supplicant-triggered reauth all worked.

Known limitations (the author's report):
- PEAP-MSCHAPv2 only, and WPA2 only: no SHA256-802.1X, no 802.11w.
- About 1.4 s outage on reauth. The author suspects the AP reuses the Message 1 replay counter, which
  `ieee80211_recv_4way_msg1` rejects. Left alone.

The only comment on the PR (StarflowDream, 2026-11-02) is the most useful part for us:
- **Setup:** upstream AirportItlwm 2.4.0 (not this fork), macOS 26.7.2, AX101, PEAP.
- **Symptom:** `eapolclient` starts, no EAP frame is ever exchanged, and WCL logs `getEapDelayedAssocInfo …:Fail to get
  bss info` hundreds of times. `airportd` shows `supplicantState=1` throughout.
- **Why it matters:** that's the failure this fork's `wclBssInfo` capture targets. It's a candidate for the first
  X1C8 enterprise failure if that capture misses the delayed-association case.

**Reuse:**
- The command-gate discipline and the "PMK only for the network being joined" guard. Apply it in
  `installWCLKey`/`setCIPHER_KEY`, compared against `ic_bss`/`joinBSSID`.
- Its reauth observation. Cover a replayed Message 1 in the host tests (section 6, T6), and decide on hardware
  whether to relax anything.
- Commit 05047e49 (the `selector > IOCTL_ID_MAX` off-by-one). This fork still has it at
  `itlwm/ItlNetworkUserClient.cpp:84`. It only affects the `itlwm` kext; it's a separate one-line fix, not part of
  this plan.

**Avoid:**
- The global hook and the polled ring. AirportItlwm already delivers EAPOL to `eapolclient` through the interface.
- Forcing AKM 802.1X only: SHA256-802.1X and WPA3-Enterprise transition networks need handling (G3, G4).
- New user-client selectors.

## 4. Gaps to fix (code that has to change)

These are ordered by how likely each is to break a first enterprise join on Tahoe. G1–G6 are WCL (Tahoe and Sequoia). G3 also
covers Sonoma.

**G1. WCL refuses a 64-byte MSK** (code, strong suspect).
- `AirportWCL::validCipherKey` (`AirportItlwm/WCL/WCL.hpp`, around line 603) requires `length == 32` for cipher 6
  (PMK), 7 (PMKSA) and 9 (MSK).
- An MSK is 64 bytes, and the PMK is its first 32 (IEEE 802.11-2020 12.7.1.3).
- If WCL hands over an MSK as 64 bytes, `installWCLKey` returns `kIOReturnBadArgument`, no PMK is cached,
  `ieee80211_recv_4way_msg1` drops every Message 1 ("no PMK available"), and the AP deauths with reason 15 (4-way
  handshake timeout).
- The Sonoma path already accepts `key_len >= 32` and uses the first 32 bytes.
- **Fix:** accept MSK lengths of 32–64 and take the first 32 bytes. Keep PMK/PMKSA at exactly 32. Log the cipher and
  length (never the key) to the trace (`itlWCLTrace('k', …)`).

**G2. WCL BSS info for the EAP "delayed association"** (unverified, suspect from the PR comment).
- `wclCommand` cases 5 and 7 return `kIOReturnNotReady` unless `wclBssValid`.
- `wclBssValid` is set only from scan results that arrive while `joinPending || assocNotified` and the BSSID matches.
- If WCL asks before or after that window, for example on a cached-result join with no fresh scan, or after
  `handleWCLLink(false)` cleared it, the supplicant never starts.
- **Fix:** also capture the BSS info from the joined node's beacon or probe response at the AUTH/ASSOC transition,
  using the same `metadata` builder as `publishWCLBeacon`. Publish `ItlwmWCLBssInfoState` (valid, source, age) for
  diagnosis.
- **Confirm first** with the logs from a failed enterprise join (`getEapDelayedAssocInfo`).

**G3. PMK cached under the wrong AKM** (code). This one is certain on Sonoma, and possible on WCL with a cached PMK.
- `ieee80211_pmksa_find` (`ieee80211_crypto.c:681`) matches `pmk_akm == ni->ni_rsnakms`.
- `ieee80211_node.c` (around line 1678) picks `IEEE80211_AKM_SHA256_8021X` whenever the AP offers it.
- **Sonoma:** `AirportItlwmSkywalkInterface::setCIPHER_KEY` (around line 484) always adds the PMK under
  `IEEE80211_AKM_8021X`. Its associate path enables both 802.1X AKMs, so on an AP that offers AKM 1+5 the PMK is never
  found. It also logs "not supported" for cipher 6 (`APPLE80211_CIPHER_PMK`).
- **WCL:** `startWCLJoin` caches a join-supplied PMK under 8021X, and under SHA256 only when `upperAuth` has
  `SHA256_8021X`. `installWCLKey` already uses `ni_rsnakms`, which is correct.
- **Fix:** one shared helper, for example `ItlEnterprise::pmkAkms(negotiated)` in a new `include/EnterprisePMK.hpp`,
  that both paths call.
  - Cache under the negotiated AKM.
  - When the negotiated AKM isn't known yet (a join-time PMK), cache under both 802.1X AKMs.
  - Sonoma also accepts cipher 6.

**G4. WCL refuses WPA3-Enterprise, transition and FT-802.1X joins** (code).
- `classifyLegacyAuth` (`WCL.hpp:621`) treats bits 0, 2 and 11 as enterprise. Bits 14
  (`APPLE80211_AUTHTYPE_WPA3_ENTERPRISE`), 15 (`WPA3_FT_ENTERPRISE`) and 7 (`FT_8021X`) make the join `Invalid`, so
  `startWCLJoin` returns `kIOReturnUnsupported` at once.
- Many campus networks run WPA2/WPA3-Enterprise transition or 802.11r. Which bits macOS sends for them is unknown;
  the trace's `'j'` entry and the H0 logs will show it.
- **Fix:** map 14 and 15 to WPA2 + AKM 802.1X (+ SHA256-802.1X), as the V1 path's "hack" at
  `AirportItlwm.cpp:177` does. Treat 7 as plain 802.1X; net80211 has no FT. Requiring PMF for WPA3-Enterprise-only
  (AKM 5 with MFPR) is a later step.

**G5. Message 1 before the PMK** (unverified, timing).
- The AP sends Message 1 milliseconds after EAP-Success. The PMK reaches the driver after `eapolclient` → `airportd` →
  WCL → the command gate.
- Until then, `ieee80211_recv_4way_msg1` returns without answering. The handshake then waits for the AP's
  retransmission (hostapd: 1 s, then 4 tries by default; some controllers try fewer times or sooner).
- **Fix:** when the AKM is 802.1X and no PMK matches, keep the last Message 1 per node: a copy of up to 256 bytes plus
  the arrival time. Replay it through `ieee80211_recv_4way_msg1` when `installWCLKey`/`setCIPHER_KEY` adds a matching
  PMK within 2 s.
  - Guard it with `#ifndef USE_APPLE_SUPPLICANT` so the Ventura binary doesn't change.
  - Pure logic goes in `include/EAPOLMsg1Stash.hpp`.

**G6. A stale cached PMK is used after a full EAP** (code reasoning, unverified on hardware).
- If WCL passed a cached PMK at join but the AP no longer has it, the AP runs full EAP.
- A Message 1 without a PMKID KDE then matches the stale entry, the driver answers with the wrong MIC, and the AP
  retransmits until the new PMK replaces the entry.
- **Fix:** when an EAP-Request/Identity or EAP-Success arrives on the joined BSS (seen in `ieee80211_enqueue_data`'s
  802.1X branch), mark that BSS's cached PMK unusable until a new one is installed.

**G7. WCL is told "joined" before 802.1X finishes** (code; effect unverified).
- On an enterprise network the link goes up at RUN. `AirportItlwm::setLinkStatus` → `setLinkStateGated` →
  `handleWCLLink(true)` sets `portAuthorized` and, at the first beacon, `finishWCLJoin(0…)`, all before EAP.
- After the 4-way handshake `currentStatus` is unchanged, so nothing tells WCL the keys are in. A real Broadcom Mac
  sends some RSN/port event there.
- **Check on hardware** whether `airportd` waits for one (look for `supplicantState`, `RSN_HANDSHAKE_DONE` or "port
  authorized" lines).
- **If it does:** split "link up" from "port authorized" for `ic_wcl_enterprise`. Raise the link at RUN as now, set
  `portAuthorized` from `ni_port_valid`, and post the WCL event the framework expects. Its ID has to be found in
  `IO80211Family`/WCL disassembly; this is an open question.

**G8. Diagnostics** (needed for every step above). Publish `ItlwmEnterprise`, a small ioreg string updated on the
command gate, like `ItlwmScanLast`. It holds:
- the classified auth type;
- the negotiated AKM;
- the EAPOL frames seen up and down (counts, by EAPOL type);
- the last key install (cipher, length, result);
- Message 1 drops for lack of a PMK (`is_rx_eapol_*` stats exist);
- the 4-way handshake result;
- the last deauth reason.

No keys, no identities, no SSID.

**G9. WPA3-Enterprise needs PMF, which only `-itlwmwpa3` turned on** (code, confirmed by a hardware log;
2026-12-13, a WPA3-Enterprise network that won't join on the X1C8 with the v2 kext).
- Hardware log (Tahoe 26.7.3, v2 kext, boot-args without `-itlwmwpa3`): airportd shows the network as
  `auths={ ft_8021x sha256_8021x }, mfp=required, caps=0xCC` (WPA3-Enterprise only, with FT; no plain 802.1X,
  no group management cipher field, so BIP-CMAC-128). macOS sends the join (`setASSOCIATE ret:0`, so G4's
  classification works), `eapolclient` starts, and no EAP frame ever arrives: each attempt ends about 10 s later
  with "Association Failed with status code = 1009", and airportd gives up with -3905 ("failed association
  request"). So the card's missing MFP capability bit doesn't stop macOS; the driver never associates.
- A WPA3-Enterprise-only AP advertises AKM 5 (SHA256-802.1X) with PMF required (RSN capabilities MFPC|MFPR,
  group management cipher BIP-CMAC-128). A WPA2/WPA3-Enterprise transition AP advertises AKM 1+5 with MFPC only.
- G4 lets the join through WCL, but net80211 then refuses every scanned BSS of an MFPR network in
  `ieee80211_match_bss` ("we do not support MFP but AP requires it", `ieee80211_node.c` around line 1141),
  because `IEEE80211_C_MFP` is set only with `-itlwmwpa3` (`ItlIwx.cpp`, attach). The X1C8's boot-args don't have
  it. The join finds no candidate and `wclJoinTimeout` ends it after 30 s with 1004.
- On a transition AP the join goes through, but with SHA256-802.1X and no PMF: allowed by 802.11, refused by APs
  that enforce the WPA3 rule that AKM 5 comes with PMF.
- **Fix (done, host-tested):** `AirportWCL::joinCapabilities` (`WCL.hpp`). `startWCLJoin` turns `IEEE80211_C_MFP` on for
  enterprise joins and off for every other join; `leaveWCLNetwork` turns it off. With `-itlwmwpa3` the capability
  stays on as before. PMF is negotiated as capable, never required (`IEEE80211_F_MFPR` stays off), so WPA2-Enterprise
  APs without PMF still join; with an AP offering it, PMF is used (software BIP and `IWX_STA_KEY_MFP`, the code
  `-itlwmwpa3` already runs). An `'E'` WCL-trace entry records each enterprise join's `upperAuth`, whether PMF is on,
  and the RSN override length, which answers open question 5.
- Personal, SAE, open and WEP joins run with the same capabilities as before, also right after an enterprise join:
  `tests/enterprise_pmf.py` cuts the RSN part of `ieee80211_match_bss` and `ieee80211_choose_rsnparams` and runs
  every join kind (with and without `-itlwmwpa3`) against eight AP kinds, and checks that `startWCLJoin` and
  `leaveWCLNetwork` differ from v2 only by the G9 lines.
- **Not covered:**
  - WPA3-Enterprise 192-bit mode (AKM 12, GCMP-256, BIP-GMAC-256, SHA-384 KDF, 48-byte PMK): G10, its own code path.
  - Sonoma has no WCL join, so G9 doesn't apply there; Ventura (V1) is unchanged.
  - FT-802.1X (AKM 3) is ignored: the join uses SHA256-802.1X, which such networks also offer.
- **Hardware test:** H8 in section 7.

**G10. WPA3-Enterprise 192-bit mode (Suite-B: AKM 12, GCMP-256, BIP-GMAC-256)** (feasibility 2026-12-14, branch
`claude/wpa3-suiteb-e62a22`). A 192-bit network advertises AKM `00-0F-AC:12` (802.1X Suite-B, SHA-384), pairwise
and group cipher GCMP-256 (`00-0F-AC:9`), group management cipher BIP-GMAC-256 (`00-0F-AC:12`) and MFPR. Before
this gap, net80211 refuses it at the first step: `ieee80211_parse_rsn_cipher` (`ieee80211_input.c:1458`) and
`ieee80211_parse_rsn_akm` (1494) don't know suites 9, 11, 12 and 13, `ieee80211_parse_rsn_body` returns
BAD_GROUP_CIPHER for a non-BIP group management cipher (1624), and `ieee80211_match_bss` accepts only
WEP/TKIP/CCMP group ciphers and a BIP management cipher (`ieee80211_node.c` around 1103–1152).

Go/no-go per piece:

1. **GCMP-256 data encryption: GO, in software for v1.**
   - Firmware: iwlwifi offloads it. `fw/api/sta.h` has `STA_KEY_FLG_GCMP = (5 << 0)` and
     `STA_KEY_FLG_KEY_32BYTES = BIT(12)`, the key array is 32 bytes, and `mvm/sta.c` `iwl_mvm_send_sta_key` sets
     KEY_32BYTES for `WLAN_CIPHER_SUITE_GCMP_256` and falls through to GCMP. But `mvm/mac80211.c`
     `iwl_mvm_mac_setup_register` registers GCMP and GCMP-256 only `if (iwl_mvm_has_new_rx_api(mvm))`, i.e. the
     firmware has `IWL_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT` (68; `if_iwxreg.h:1404` here, never tested by this
     driver). The RX status for it is `IWL_RX_MPDU_STATUS_SEC_GCM = 0x5 << 8` (`fw/api/rx.h`), and
     `rxmq.c` `iwl_mvm_rx_crypto` handles it in the same case as CCM. (Linux v6.6.)
   - This driver: `iwx_add_sta_key_common` already has `key[32]` (`if_iwxreg.h` around 7699), but there is no
     GCMP/KEY_32BYTES flag, `iwx_set_key` (`ItlIwx.cpp:22877`) offloads only CCMP and hands every other cipher to
     `ieee80211_set_key`, `iwx_tx` (16165) calls `ieee80211_encrypt` and sets `IWX_TX_FLAGS_ENCRYPT_DIS` for a
     non-CCMP key, and `iwx_rx_hwdecrypt` (6544) claims only CCMP frames, so others reach net80211's software
     decrypt. That is how WEP and TKIP already run on this card.
   - v1 therefore adds GCMP-256 to net80211's software crypto (`ieee80211_suiteb.c`, AES from the kernel's
     `crypto/aes.c`, GCM/GHASH in `include/SuiteB.hpp`) and changes nothing in the HAL. Cost: CPU, roughly a few hundred
     Mbps at most. The RX header padding (`ItlIwx.cpp` around 13680) adds the IV length only for SEC_CCM, which is
     right for a frame the firmware didn't decrypt (padding then follows the header). Hardware offload
     (`IWX_STA_KEY_FLG_GCMP|KEY_32BYTES`, SEC_GCM in RX) is a follow-up once the capability bit is checked on the
     AX201's firmware.
   - Known limit: `iwx`'s protected deauth on leave (`ItlIwx.cpp` around 17105) needs a CCMP pairwise key, so a
     Suite-B leave sends a plain deauth. The AP drops it under PMF and keeps the station until its own timeout.
2. **BIP-GMAC-256: GO, in software** next to `ieee80211_crypto_bip.c` (BIP-CMAC-128). MMIE of 26 bytes (16-byte
   MIC), GMAC over the same AAD as BIP with nonce A2 || IPN. RX goes through `ieee80211_get_rxkey`'s MMIE branch
   (`ieee80211_crypto.c:231`), which today accepts only an 18-byte MMIE; the 26-byte form gets its own branch.
3. **EAPOL 4-way and group handshakes for AKM 12: GO, with a separate handler.**
   - 802.11-2020 12.7: descriptor version 0 ("AKM-defined"); MIC = HMAC-SHA-384 truncated to 24 bytes; PTK by
     KDF-SHA-384 = KCK 24 + KEK 32 + TK 32 (704 bits); Key Data wrapped with AES-256 key wrap; GTK 32 bytes; IGTK KDE
     = key id 2 + IPN 6 + key 32. With a 24-byte MIC the Key Data Length and Key Data sit 8 bytes later than
     `struct ieee80211_eapol_key` (`mic[16]`) assumes.
   - Today everything is 16-byte: `IEEE80211_PMK_LEN` 32 (`ieee80211_crypto.h:84`), `struct ieee80211_ptk` with
     16-byte KCK/KEK, `ieee80211_derive_ptk` (`ieee80211_crypto.c:412`) SHA-1/SHA-256 only,
     `ieee80211_eapol_key_mic` (478) a 16-byte MIC, `ieee80211_eapol_key_decrypt` (599) a 16-byte KEK, and
     `ieee80211_recv_4way_msg3` takes an IGTK KDE only of 4+24 bytes (`ieee80211_pae_input.c` around 681).
   - Rather than widen those shared structures (every join would run changed code and Ventura's kext would
     change), `ieee80211_eapol_key_input` diverts AKM-12 frames, on WCL only, to a new handler
     (`ieee80211_suiteb.c`) with its own 88-byte PTK, its own frame layout, and msg2/msg4/group-msg2 senders. The
     G5 message-1 stash replay routes to it too. Primitives: `sha2.c` (SHA-384 is there), `key_wrap.c` (any key
     length); HMAC-SHA-384, KDF-SHA-384 and the 24-byte-MIC frame layout are in `include/SuiteB.hpp`.
4. **PMK path (eapolclient → driver): needs fixes, all on WCL.** For AKM 12 the PMK is the first 48 bytes of the
   64-byte MSK (802.11-2020 12.7.1.3). Today it is refused or truncated:
   - `AirportWCL::validCipherKey` (`WCL.hpp:604`) accepts a PMK (cipher 6/7) only at exactly 32 bytes;
   - `installWCLKey` (`WCL.cpp:669`) caches it with `ieee80211_pmksa_add` (`WCL.cpp:694`), which copies
     `IEEE80211_PMK_LEN` = 32 bytes, so a 64-byte MSK yields its first 32 bytes, not 48;
   - a join-time PMK must be 0 or 32 bytes or `classifyLegacyAuth` (`WCL.hpp:627`) returns Invalid;
   - `struct apple80211_key` has `key[32]` followed by `pad[30]` (`apple80211_var.h:332`), so a 48-byte key lies in
     key+pad, readable, and a 64-byte one can't be fully present.
   - Fix: for a Suite-B join, accept a 48-byte PMK (or ≥ 48 bytes of MSK, first 48 taken) and keep it in a separate
     Suite-B PMK slot, so `struct ieee80211_pmk` and the `pmksa_*` code are untouched. Which length macOS actually
     passes for AKM 12 is open; the `'k'` WCL trace already records the cipher and length.
5. **WCL join classification: GO for detection, capability bit open.** `apple80211_var.h` auth bits end at 15
   (`WPA3_FT_ENTERPRISE`); there is no 192-bit bit, and CoreWLAN's newest is `kCWSecurityWPA3Enterprise` (12). The
   Ventura dyld cache on this host has no Suite-B, GCMP-256 or 192-bit strings in airportd (checked with
   `strings`), and Tahoe's isn't available here. So macOS most likely sends a 192-bit join as WPA3-Enterprise
   (bit 14 or 15), which G4 already accepts, with the AP's RSN IE in the join request (`decodeJoin`, at 0xd6).
   Today that join ends with 1004 after 30 s: no BSS matches. v1 detects Suite-B from AKM 12 in the join's RSN
   together with an enterprise auth bit and configures net80211 for it. Whether macOS refuses earlier because the
   card advertises no GCMP-256 capability (`getCARD_CAPABILITIES`, `AirportItlwmV2.cpp` around 3761: WCL byte 0
   is AES_CCM|TKIP only; `APPLE80211_CIPHER_AES_GCM256` = 12 exists as a cipher value) is open; the `'E'` trace
   records the join's AKM 12 bit so H9 shows it.

Overall: **go**. Nothing needs the firmware; the first version runs GCMP-256 and BIP-GMAC-256 in software.

**Status (2026-12-14): implemented on branch `claude/wpa3-suiteb-e62a22`, host-tested, not tried on hardware.**
- `include/SuiteB.hpp`: GCM/GMAC, GCMP AAD/nonce/header, BIP-GMAC AAD/nonce, HMAC-SHA-384, KDF-SHA-384 (PTK,
  PMKID), the 24-byte-MIC EAPOL-Key layout (parse, classify, build, MIC), Key Data KDEs and the 192-bit RSN body.
  Templates over AES and SHA-384, so the host test runs the same code against CommonCrypto.
- `itl80211/openbsd/net80211/ieee80211_suiteb.c` (WCL targets only, wrapped in `AIRPORT_WCL`; listed in
  `tools/build.py` `V2_ONLY`, so Ventura doesn't compile it): GCMP-256 encrypt/decrypt and BIP-GMAC-256
  encap/decap on net80211's mbuf chains; the RSN parse/match/choose/RSN-element pieces; the 4-way handshake
  (Messages 1–4) and group handshake for AKM 12 with its own 48-byte PMK and 88-byte PTK; its own Message 1 stash
  (G5) and G6 note handling. Built with the project's warning set.
- Hooks: one macro per touched line in `ieee80211_input.c`, `ieee80211_node.c`, `ieee80211_output.c`,
  `ieee80211_crypto.c` and `ieee80211_pae_input.c` (`ieee80211_suiteb.h`). Without `AIRPORT_WCL` each expands
  to what the line had; on WCL each acts only while `ic_wcl_suiteb` is set. No line was added or removed in any
  file Ventura compiles (the one new line is in `ieee80211_pae_input.c`'s `!USE_APPLE_SUPPLICANT` block).
- WCL (`WCL.hpp`, `WCL.cpp`): `suiteBJoin` = an enterprise join whose RSN element lists AKM 12; it turns Suite-B
  on after `setwpaparms` and every join end turns it off. A cached 48-byte PMK may ride along with the join (not
  cached: v1 always runs EAP); `setCIPHER_KEY` takes a 48-byte PMK/PMKSA or a 48–64-byte MSK (first 48 bytes)
  for a Suite-B association. The `'E'` trace's second value is now PMF | 2 × Suite-B.
- Tests: `tests/suiteb_crypto.cpp` (NIST GCM, IEEE 802.11 GCMP-256/GCMP-128 MPDUs and BIP-GMAC-256/128 vectors,
  RFC 4231 HMAC-SHA-384, PTK/PMKID/Message 2 MIC against Python's hmac, frame and KDE parsing, RSN body);
  `tests/wcl_suiteb.cpp` (AKM-12 detection, malformed elements, PMK lengths, classification);
  `tests/suiteb_differential.py` (every touched shared file equals 286840b (1115ee4 plus fast roaming) once the G10 lines are undone; each hook
  is token-identical without WCL; WCL hooks guarded; the parse helpers give the old answer for all 2048 selectors
  with Suite-B off; 319 032 WCL join requests classify as before except a 48-byte PMK on an AKM-12 network).
  `enterprise_pmf.py`, `enterprise_v2_differential.py` and `enterprise_v2_join_sim.py` run on the pre-G10 source
  (`tests/g10_strip.py`), which the differential test proves equal.
- Ventura's kext is byte-identical to before (3 640 256 bytes, SHA-256 prefix `2834d15f9518f3f7`).
- **Not tried on hardware** (H9): which auth bits and key length macOS sends for a 192-bit join, and whether it
  refuses one first because the card advertises no GCMP-256 capability; whether the AX201 firmware passes up GCMP
  frames it holds no key for, with the expected padding; protected management frames under BIP-GMAC-256; the
  plain deauth on leave; throughput in software.

**Ventura (V1)** needs no planned change. If the hardware test fails there, the likely places are:
- `AirportSTAIOCTL.cpp`: `setCIPHER_KEY`, `getRSN_IE`/`setRSN_IE`, `getAP_IE_LIST`;
- `ieee80211_output.c`: the `ic_rsn_ie_override` in the association request.

Any shared-code change must leave the Ventura kext byte-identical (AGENTS.md). Check it, don't assume it.

2026-12-08 check: built Ventura from the working tree and from `git archive HEAD` and compared. The two kexts are
the same length, and differ in 24 single- and double-byte spots plus the linker's `LC_UUID`. Every one of those 24
is a `__LINE__` constant passed to `XYLog`/`itlLogRing` by *existing* log calls in `ieee80211_recv_assoc_resp`,
`ieee80211_recv_deauth`, `ieee80211_recv_disassoc`, `ieee80211_recv_4way_msg3`, `ieee80211_recv_wpa_group_msg1`,
`ieee80211_recv_rsn_group_msg1` and `ieee80211_add_ht_ie`: the enterprise blocks added above them (compiled out by
`USE_APPLE_SUPPLICANT`) shifted those log calls' line numbers. The instructions, control flow, symbol table, string
table and section layout are identical, so on Ventura this change does nothing differently; the stamp bytes are
the only difference — a mid-file edit to a log-stamped file can never make the hashes match. If a literal hash match
is ever needed, the stamps can be restored with a `#line` under `#ifdef USE_APPLE_SUPPLICANT`; until someone asks
for that, treat the comparison above as the check.

## 5. Implementation steps

**Status 2026-12-13: v2, branch `wpa2-enterprise-v2` (off 27cea2f).** The first attempt (`wpa2-enterprise-wip`,
backed up as `wpa2-enterprise-wip-attempt1`) stopped password-network joins on the X1C8: the join request was
accepted but the driver never associated. Its cause wasn't pinned down, so v2 starts again from the last
working commit and changes nothing a personal join runs:
- no new fields in `struct ieee80211com` (the Message 1 stash is a static in `ieee80211_pae_input.c`);
- no `ItlwmEnterprise` ioreg property and no per-join reset or `setProperty` (G8 is the WCL trace's `'k'`
  entry plus two `XYLog` lines);
- no `mbuf_pullup` on the data path (G6 reads the EAP header with `mbuf_copydata`; the first attempt could
  use a freed mbuf when a pullup failed);
- every new net80211 hook returns at once unless the association negotiated an 802.1X AKM, and the call
  sites sit on existing lines, so no log `__LINE__` stamps move (Ventura gets empty inlines);
- personal auth bits and their AKM mapping are untouched; the G4 mapping is a separate `if (enterprise …)`.
Done in v2: G1 (MSK 32–64), G3 (join PMK under both 802.1X AKMs on WCL; Sonoma caches under the negotiated
AKM and takes cipher 6 on 802.1X only), G4 (bits 7/14/15), G5 (stash + replay on key install), G6 (drop the
BSS's cached PMK on EAP-Request/Identity or EAP-Success; the first attempt tested code 4, which is
EAP-Failure — Success is 3). Host tests: `tests/wcl_enterprise_v2.cpp`, `tests/eapol_msg1_stash.cpp`.
Not in v2: G2, the G7 split, the `ItlwmEnterprise` counters, and the first attempt's T2/T3/T6–T8 scripts.
Also host-checked: `tests/enterprise_v2_differential.py` runs base (27cea2f) and v2 join classification and
WPA parameters over every 16-bit auth value with every key kind (all 88 personal/SAE request kinds identical),
and `tests/enterprise_v2_join_sim.py` runs the cut v2 code through personal and enterprise joins (mutations of
the EAP-Success code and the replay call make it fail). Function by function, the Tahoe kext changes only in the
enterprise functions. Ventura is byte-identical.
Hardware, 2026-12-13: the v2 Tahoe kext (AX201) joined a WPA2/WPA3-Personal network on the X1 Carbon and
reported the router's country. No enterprise network has been tried with v2 yet.

Earlier status (first attempt), 2026-12-08: steps 2–5, 7 (G7 only) and 8 are written and host-tested (the four AX201 targets build,
`tools/test_awdl.py` passes, T1–T8 in section 6 all pass on the host, including T8's end-to-end join
simulation). Nothing has run against an enterprise
network yet: H0 and hardware round 1 (H1–H3) are the next thing, and they decide whether G2 is real.

1. **Logs from a first enterprise join first** (section 7, H0). Match them against G1–G7 before writing code. If they
   point elsewhere, add that as a new gap and put it first. **Open** — no enterprise join logged yet; the code below
   was written from the PR analysis, not from a log.
2. **G8 diagnostics** (WCL and Sonoma), so every later hardware run says where it stopped. Build tahoe, sequoia,
   sonoma and ventura; Ventura must be byte-identical. **Done, host-tested:** `include/EnterpriseDiag.hpp`, counted
   in `tests/enterprise_eapol_path.py`; the four targets build.
3. **G1:** WCL MSK length. `WCL.hpp` `validCipherKey`, plus `installWCLKey` taking the first 32 bytes. Test T1.
   **Done, host-tested** (`tests/wcl_enterprise_keys.cpp`).
4. **G3:** `include/EnterprisePMK.hpp`, used by `installWCLKey`, `startWCLJoin` (around line 825) and the Sonoma
   `setCIPHER_KEY`. Tests T2 and T3. **Done, host-tested** (`tests/enterprise_pmksa.py`,
   `tests/enterprise_set_cipher_key.py`: cached under the negotiated AKM, 8021X-only lookups gone).
5. **G4:** `classifyLegacyAuth` and the `startWCLJoin` AKM mapping. Test T4. **Done, host-tested**
   (`tests/wcl_enterprise_auth.cpp`: bits 0/2/7/11/14/15, transition AKM sets, mixed refused).
6. **Hardware round 1** (section 7, H1–H3) with steps 2–5 only. **Open.**
7. **G2 and G7** only if round 1 or step 1 shows them. Both are WCL-framework guesses until a log confirms them.
   G7 is **done, host-tested** (`ieee80211_run_raises_link` in `ieee80211_proto.c`, both flavors in
   `tests/wcl_enterprise_link.py`); G2 stays **open** until H0's log shows the supplicant missing BSS info.
8. **G5:** the Message 1 stash, and **G6:** stale PMK. `ieee80211_pae_input.c`, `ieee80211_input.c`, and a new
   `include/EAPOLMsg1Stash.hpp`, all under `#ifndef USE_APPLE_SUPPLICANT`. Tests T5–T7. **Done, host-tested**
   (`tests/eapol_msg1_stash.cpp`, `tests/enterprise_msg1_replay.py`, `tests/enterprise_eapol_path.py`).
9. **Hardware round 2:** H4–H7 (reauth, rekey, roaming, PMK cache). **Open.**
10. **Docs:**
    - add an "Enterprise Wi-Fi" section to `docs/TROUBLESHOOTING.md`, with what to collect;
    - add a support row per macOS to `docs/TESTED-HARDWARE.md`, marked hardware or host-only;
    - add a `docs/ForbiddenItlwm/CHANGELOG.md` entry when it ships.

After each step: run `python3 tools/test_awdl.py` (in the background; it's slow), build all four targets, and run the
Ventura byte comparison from AGENTS.md. Commit only when the user asks, on a branch.

## 6. Host tests (this repo's style)

Each test compiles real code against stubs under ASan/UBSan, in one of two ways:
- extract a function body from the source with the `block()` helper, as in `tests/wcl_enterprise_link.py` and
  `tests/node_cache_join.py`;
- or include a header that the kernel code also uses, as in `tests/eapol_key_length.cpp` and `tests/wcl_sae.cpp`.

Register `.cpp` tests in the name list in `tools/test_awdl.py`, and `.py` tests as a `subprocess.run` line next to
`wcl_enterprise_link.py`.

- **T1 `tests/wcl_enterprise_keys.cpp`** (includes `WCL.hpp`):
  - `validCipherKey` accepts PMK/PMKSA at exactly 32 bytes and MSK at 32–64, and refuses everything else;
  - the helper that turns an MSK into a PMK returns the first 32 bytes.
- **T2 `tests/enterprise_pmksa.py`:** cuts `ieee80211_pmksa_add` and `ieee80211_pmksa_find` out of
  `ieee80211_crypto.c`, with `ieee80211_derive_pmkid` stubbed to a deterministic fill. It asserts:
  - a PMK cached by the G3 helper is found for nodes that negotiated 8021X and SHA256-8021X;
  - the old Sonoma behaviour (always 8021X) isn't found for SHA256-8021X. This is the regression that motivated G3.
- **T3 `tests/enterprise_set_cipher_key.py`:** cuts the Sonoma `setCIPHER_KEY` `switch` and `installWCLKey` bodies
  (as `tests/native_scan_notifications.py` cuts guarded blocks) against a stub `ic`/`ni`. It checks:
  - cipher 6, 7 and 9 each end up in the cache under `ni_rsnakms`;
  - a key for another BSSID is refused;
  - nothing is cached outside RUN.
  - personal paths answer success: the legacy PMK case is log-only (even pre-RUN), and a non-802.1X
    PMKSA/MSK is cached under plain 802.1X and accepted — the RUN+AKM gate applies to enterprise only.
    An interim revision returned `kIOReturnNotReady` on those personal installs, which aborts a
    personal join; this case guards against reintroducing it.
- **T4: extend `tests/wcl_sae.cpp`, or add `tests/wcl_enterprise_auth.cpp`:** `classifyLegacyAuth` for bits
  0/2/11 (as today), 14, 15, 7, 14|2, and mixed personal plus enterprise (still `Invalid`). The resulting
  `i_akms`/`i_protos` come from a small pure function pulled out of `startWCLJoin`.
- **T5 `tests/eapol_msg1_stash.cpp`** (includes `EAPOLMsg1Stash.hpp`):
  - keeps only the newest Message 1;
  - refuses one over 256 bytes;
  - replays only inside 2 s, only for the same node, and only once;
  - is cleared on leave.
- **T6 `tests/enterprise_msg1_replay.py`:** cuts `ieee80211_recv_4way_msg1` with stubs for `ieee80211_pmksa_find`,
  `ieee80211_derive_ptk` and `ieee80211_send_4way_msg2`. It shows:
  - with no PMK, nothing is sent and `ni_replaycnt` is unchanged, so a retransmitted Message 1 is still accepted;
  - after the PMK is added, the stashed frame produces exactly one Message 2;
  - a Message 1 with the same replay counter after `ni_replaycnt_ok` is refused. This documents PR #1075's reauth
    observation; whether to relax it is decided on hardware.
- **T7 `tests/enterprise_eapol_path.py`:** cuts `ieee80211_enqueue_data` and compiles it three times, with
  `-DAIRPORT_WCL`, `-DUSE_APPLE_SUPPLICANT` and `-DIO80211FAMILY_V2`. It asserts, per build:
  - which frames reach `ml` (stub `ml_enqueue` counter) and which reach `ieee80211_eapol_key_input`;
  - that non-EAPOL data is dropped before the port is valid;
  - that the G6 stale-PMK flag is set by an EAP-Request/Identity and an EAP-Success, and not by EAPOL-Key frames.
- **Extend `tests/wcl_enterprise_link.py`:** the same truth table for the Sonoma inline check, after it's moved into a
  small function next to `ieee80211_run_raises_link`. **Done:** one `ieee80211_run_raises_link` with the WCL body
  behind `AIRPORT_WCL` and the V2 body behind `IO80211FAMILY_V2`; the test runs both.
- **T8 `tests/enterprise_join_sim.py`:** one simulated join, end to end, as the Tahoe WCL build
  (`-DAIRPORT_WCL`). Every decision is the extracted production code — `classifyLegacyAuth` and
  `planWpaJoin` (G4), `ieee80211_run_raises_link` (G7), `ieee80211_enqueue_data`'s PAE branch with
  `ItlEnterprise::Diag` (G6/G8), `validCipherKey`/`pmkFromKey`/`ieee80211_pmksa_add`/`_find` (G1/G3),
  `ieee80211_recv_4way_msg1` and `ieee80211_answer_stashed_msg1` (G5). The timeline is the join
  hostapd shows: SHA256-802.1X negotiated, link up at RUN, EAP-Request/Identity marks the old cached
  PMK stale, the 64-byte MSK installs under the negotiated AKM (the old hardcoded 8021X is checked in
  the other direction and misses), Message 1 arrives before the PMK and is stashed, the install answers
  it exactly once, and after Message 3 the replay gate refuses a repeat. The personal side runs at the
  end: PSK does not raise the link until the handshake finishes.
  **Done, host-tested:** the printed diag line is the same `ItlwmEnterprise` text ioreg would show, and
  it holds no keys, identities or SSIDs.

## 7. Hardware test plan

Redact the network's SSID, your username and certificate names before sharing logs. Never paste serials.

### H0. A first enterprise join (Tahoe, current kext)

Right after an attempt on a network that asks for a username and a password, run these on the X1C8. On a
zsh login shell, call `/usr/bin/log` by its full path, because zsh has a built-in `log`:

```bash
/usr/bin/log show --last 3h --style compact --predicate 'process == "eapolclient" || process == "airportd" || process == "wifip2pd" || subsystem == "com.apple.wifi" || sender == "AirportItlwm"' > ~/enterprise-fail.log
```

```bash
grep -E 'getEapDelayedAssocInfo|supplicantState|EAP-|eapolclient|802.1X|4way|PMK|deauth|reason|ItlwmWCL' ~/enterprise-fail.log | head -300
```

```bash
ioreg -l -w0 | grep -E '"Itlwm(WCL|Scan)[A-Za-z]*"' | head -40
```

Also note:
- what the school network is: WPA2- or WPA3-Enterprise, 802.11r, EAP method, any profile you installed;
- what you saw: no credential prompt, a prompt that then failed, or connected and then dropped;
- whether a phone or real Mac joins fine.

### Test networks

The school network gives the real-world answer. A controlled AP also isolates variables: a Linux machine or Raspberry
Pi running `hostapd` with its internal EAP server (`ieee8021x=1`, `eap_server=1`, `eap_user_file`, a test CA). Make
one configuration per row:

| ID | hostapd setup | Checks |
| --- | --- | --- |
| H1 | `wpa_key_mgmt=WPA-EAP`, PEAP-MSCHAPv2 | Baseline: join from the Wi-Fi menu, accept the certificate, get an IP, traffic |
| H2 | `WPA-EAP WPA-EAP-SHA256`, `ieee80211w=1` | G3: the PMK under SHA256-802.1X |
| H3 | TTLS-PAP and EAP-TLS (profile with a client certificate) | Method independence |
| H4 | `eap_reauth_period=120`, `wpa_ptk_rekey=120`, `wpa_group_rekey=60` | Reauth, PTK rekey, GTK rekey without an outage; PR #1075's 1.4 s |
| H5 | Leave and rejoin within the PMKSA lifetime | PMK caching: the association carries a PMKID, no EAP on rejoin (hostapd log) |
| H6 | Two APs, same SSID, same RADIUS | Roaming: full EAP on the second AP, time without traffic |
| H7 | `wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256` with WPA3-Enterprise transition (`ieee80211w=1`); FT-EAP if available | G4 |
| H8 | `wpa_key_mgmt=WPA-EAP-SHA256`, `ieee80211w=2` (WPA3-Enterprise only), or the real WPA3-Enterprise network | G9: the join's `'E'` trace entry, association with PMF, protected deauth on leave |
| H9 | WPA3-Enterprise 192-bit, EAP-TLS with P-384 certificates (configuration below) | G10: the `'E'` trace (value 3 = PMF + Suite-B) and `'k'` trace (cipher, PMK length); Messages 1–4 in hostapd's log; DHCP and traffic; a GTK rekey (`wpa_group_rekey=60`); leave and rejoin; iperf3 both ways for the software-crypto cost |

H9's hostapd configuration (hostapd 2.10 or later, built with `CONFIG_SUITEB192=y` and OpenSSL; the card must do
GCMP-256, e.g. an AX200/AX210 or ath10k/ath11k under Linux). Certificates: a test CA, a server and a client
certificate, all ECDSA P-384 with SHA-384; install the client certificate and CA on the Mac with a configuration
profile (EAP-TLS).

```
interface=wlan0
driver=nl80211
ssid=suiteb-test
hw_mode=a
channel=36
ieee80211n=1
ieee80211ac=1
wpa=2
wpa_key_mgmt=WPA-EAP-SUITE-B-192
rsn_pairwise=GCMP-256
group_cipher=GCMP-256
group_mgmt_cipher=BIP-GMAC-256
ieee80211w=2
ieee8021x=1
eapol_version=2
eap_server=1
eap_user_file=/etc/hostapd/suiteb.eap_user
ca_cert=/etc/hostapd/suiteb/ca.pem
server_cert=/etc/hostapd/suiteb/server.pem
private_key=/etc/hostapd/suiteb/server.key
openssl_ciphers=SUITEB192
tls_flags=[SUITEB]
wpa_group_rekey=60
logger_stdout=-1
logger_stdout_level=0
```

`/etc/hostapd/suiteb.eap_user` holds one line: `* TLS`. Read the result from hostapd's log, the WCL trace
(`ItlwmWCLTrace`), and `log show --last 5m --predicate 'process == "kernel" && eventMessage CONTAINS "suiteb"'`.

Per run, record:
- the time from the click to an IP;
- the hostapd log;
- the macOS log (H0 predicate);
- `ItlwmEnterprise` (after G8);
- `ping` loss during reauth or roaming.

### Per macOS

- **Tahoe 26.7.3:** the X1C8 runs it now; all rows.
- **Sequoia:** the WCL path is shared with Tahoe. Test if a Sequoia install is available; otherwise mark it host-only.
- **Sonoma 14.4+:** G3 matters here. Needs a Sonoma install (none at present); otherwise host-only.
- **Ventura 13.7.8:** expected to work through Apple's supplicant with no change (code; upstream 6e80a7a). It needs a
  Ventura boot, since the X1C8 now runs Tahoe. H1, H4 and H5 are enough.

Each AirDrop regression check from `docs/AIRDROP.md` also runs once on an enterprise network: AirDrop with the
listener while associated to 802.1X.

## 8. Open questions

1. **What fails on a first enterprise join?** H0 decides the first gap to fix.
2. In what form does WCL deliver the enterprise key on Tahoe: cipher 6, 7 or 9, and what length (G1)? Log it in step 2.
3. Does `airportd` on Sequoia/Tahoe need a "port authorized" or RSN event from the driver after the 4-way handshake,
   and which WCL event ID is it (G7)? Needs either a log from a real Broadcom Mac doing 802.1X or WCL disassembly.
4. What does WCL's `getEapDelayedAssocInfo` call, and when (G2)? Is it the same command as case 5 (`wclBssInfo`)?
5. Which `upperAuth` bits does macOS send for WPA2/WPA3-Enterprise transition and FT networks (G4)?
6. Does Apple's IO80211FamilyLegacy RSN supplicant on Ventura still accept the enterprise PMK from `eapolclient`
   (upstream said yes in 2020, on older macOS)?
7. Roaming: net80211's own background-scan roam (`ieee80211_node_switch_bss`) changes the BSS without WCL asking. On
   802.1X that needs a new EAP run by `eapolclient`. Does WCL notice and restart the supplicant, or should
   driver-initiated roaming be off on enterprise networks so macOS decides?
8. PMKSA lifetime: `pmk_lifetime` is "not used yet" in `ieee80211_crypto.c`. Sonoma never clears its cache, and WCL
   clears it on every join. Is a lifetime or clear-on-leave needed on Sonoma, and does WCL's
   `setCLEAR_PMKSA_CACHE` cover it?
9. Should PR #1075's replay-counter observation (AP reuses the Message 1 counter on reauth) be relaxed for 802.1X
   AKMs? Only if H4 reproduces it.
10. AX101 (8086:0x244), from the PR comment, isn't in this fork's plists either. That's out of scope here but worth a
    note in `docs/TESTED-HARDWARE.md`.
