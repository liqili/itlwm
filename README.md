# itlwm

**An Intel Wi-Fi Adapter Kernel Extension for macOS, based on the OpenBSD Project.**

## Documentation

We highly recommend exploring our documentation before using this Kernel Extension:

- [Intro](https://OpenIntelWireless.github.io/itlwm)
- [Compatibility](https://openintelwireless.github.io/itlwm/Compat)
- [FAQ](https://openintelwireless.github.io/itlwm/FAQ)

## AirDrop (experimental)

AirportItlwm can run AirDrop (AWDL) beside normal Wi-Fi on macOS Tahoe, Sequoia 15.2+ and Sonoma 14.4+ with Intel
Wi-Fi 6/6E cards (AX210/AX211, AX200/AX201, AX101 and 10th-gen+ 9560/9461/9462). It needs BTLEAdvFixup and
`-btleadv`. Ventura 13.7.8 (22H730) is tested on hardware and AirDrop works: a ThinkPad X1 Carbon Gen 8 (AX201)
sends files to an iMac on 13.7.8. Other Ventura builds and older macOS get normal Wi-Fi only. What works, which
kext to build, AX201 and Ventura notes: [docs/AIRDROP.md](docs/AIRDROP.md).

On Ventura, if AirDrop doesn't work after a cold boot, turn Wi-Fi off and on in the menu bar. That fixed it once on
the X1 Carbon, with no kext or config change.

## Enterprise Wi-Fi (802.1X, WPA2/WPA3-Enterprise)

AirportItlwm joins enterprise networks, the ones that ask for a username and password or a certificate
(eduroam, office and school networks). EAP itself runs in macOS's own `eapolclient`, as on a real Mac, so the
methods are macOS's: PEAP, EAP-TTLS, EAP-TLS and the others. On Sonoma and later the driver then runs the
4-way handshake with the key macOS hands it; on Ventura and older, macOS runs it.

| Network | Tahoe, Sequoia | Sonoma 14.4+ | Ventura and older |
| --- | --- | --- | --- |
| WPA2-Enterprise (802.1X) | Yes | Yes | Yes (Apple's supplicant) |
| WPA3-Enterprise (SHA256-802.1X, PMF required) | Yes | Not yet | Not yet |
| WPA3-Enterprise 192-bit (Suite-B: GCMP-256, SHA-384) | Yes, host-tested only | No | No |

Tested on hardware: a WPA3-Enterprise network (FT-802.1X and SHA256-802.1X, protected management frames
required) on a ThinkPad X1 Carbon Gen 8 (AX201) with Tahoe. The rest of the table hasn't met a real access
point with this build yet; please report what you find.

**No flags are needed.** Protected management frames, which WPA3-Enterprise requires, are used on enterprise
networks with or without `-itlwmwpa3`. To join:

- **Username and password** (PEAP, EAP-TTLS): pick the network in the Wi-Fi menu, type the username and
  password, and accept the server's certificate when macOS shows it, as on any Mac.
- **Certificate** (EAP-TLS) or anything your IT department hands out: install their configuration profile
  (`.mobileconfig`) in System Settings → Privacy & Security → Profiles, then pick the network.

If a join fails, macOS's own log shows the EAP side:

```bash
log show --last 5m --predicate 'process == "eapolclient" OR process == "airportd"' | grep -i -E 'eap|8021x|assoc'
```

An EAP failure there (wrong password, untrusted certificate, the server refusing the method) is between macOS
and the network's RADIUS server, not the driver. How each macOS version's path works and the test plan:
[docs/WPA2-ENTERPRISE-PLAN.md](docs/WPA2-ENTERPRISE-PLAN.md).

## Fast roaming (802.11r FT, 802.11k, 802.11v)

AirportItlwm can move between access points of the same network with 802.11r Fast BSS Transition: the keys
for the next access point are set up during authentication, so a roam takes a few frames instead of a new
4-way handshake or EAP exchange. 802.11k (neighbor and beacon reports) and 802.11v (the access point asks the
Mac to move) help it pick where to go. Tahoe, Sequoia and Sonoma builds only.

Tested on a ThinkPad X1 Carbon Gen 8 (AX201) on Tahoe with FT-PSK access points: 9 roams across 3 access
points, no drops, about 160 ms each. FT-802.1X (enterprise networks) is host-tested only.

**It is on by default**, the same way AirDrop's tested flags are: nothing to add to `boot-args`. Each part only
acts when the access points advertise it; on any other network nothing changes.

To check that it is working, join the network and run:

```bash
ioreg -l -w0 | grep -o '"ItlwmFastRoam" = "[^"]*"'
```

`ft=1 rrm=1 wnm=1` means all three parts are on. `session=on initial=1` means the join used FT. `roamsDone`
counts the FT roams that finished, and `trail=` shows the steps of the last roam. `weakRoams` counts the roams
the Mac started itself on a weak signal; the rest came from the access point asking (802.11v, `btmAccepted`).

To change it, add flags to `boot-args` (OpenCore `config.plist`: `NVRAM` → `Add` →
`7C436110-AB2A-4BBB-A880-FE41995C9F82` → `boot-args`) and reboot:

| Flag | Effect |
| --- | --- |
| `-itlfastroamoff` | Turn fast roaming off completely |
| `-itlnoft`, `-itlnorrm`, `-itlnownm` | Turn off 802.11r, 802.11k or 802.11v only (802.11v moves need 802.11r) |
| `-itlnoweakroam` | Don't start a roam on weak signal; move only when the access point asks (802.11v) |
| `-itlft8021x` | Experimental: also use 802.11r on enterprise (802.1X) networks |
| `-itlfastroamnodefaults` | The old rule: off unless `-itlfastroam` (or `-itlft`, `-itlrrm`, `-itlwnm`) is set |

The access points need 802.11r with the same mobility domain on every one, FT over the air (not over the DS),
and for PSK networks "generate PMK locally" (OpenWrt: `ieee80211r '1'`, `mobility_domain`, `ft_over_ds '0'`,
`ft_psk_generate_local '1'`). How each part works, the full OpenWrt setup and the `ItlwmFastRoam` fields:
[docs/FAST-ROAMING.md](docs/FAST-ROAMING.md).

## Download

[![Download v2.4.0](https://img.shields.io/github/v/release/liqili/itlwm?label=Download)](https://github.com/liqili/itlwm/releases/tag/v2.4.0)

Download the zip for your macOS version from the [v2.4.0 release](https://github.com/liqili/itlwm/releases/tag/v2.4.0)
(all releases: [liqili/itlwm/releases](https://github.com/liqili/itlwm/releases)). Each zip holds the kext for
one macOS version; the Tahoe, Sequoia, Sonoma 14.4 and Ventura zips also hold BTLEAdvFixup.kext for AirDrop.
The `v2.4.0-alpha` prerelease is rebuilt from every change to master and is for testing.

## Questions and Issues

Check out our [FAQ Page](https://openintelwireless.github.io/itlwm/FAQ) for more info.

If you have other questions or feedback, feel free to [![Join the chat at https://gitter.im/OpenIntelWireless/itlwm](https://badges.gitter.im/OpenIntelWireless/itlwm.svg)](https://gitter.im/OpenIntelWireless/itlwm?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge&utm_content=badge).

We only accept bug reports in GitHub Issues, before opening an issue, you're recommended to reconfirm it with us on [Gitter](https://gitter.im/OpenIntelWireless/itlwm); once it's confirmed, please use the provided issue template.

## Credits

- [Acidanthera](https://github.com/acidanthera) for [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK)
- [Apple](https://www.apple.com) for [macOS](https://www.apple.com/macos)
- [AppleIntelWiFi](https://github.com/AppleIntelWiFi) for [Black80211-Catalina](https://github.com/AppleIntelWiFi/Black80211-Catalina)
- [ErrorErrorError](https://github.com/ErrorErrorError) for UserClient bug fixes
- [Intel](https://www.intel.com) for [Wireless Adapter Firmwares](https://www.intel.com/content/www/us/en/support/articles/000005511/network-and-io/wireless.html) and [iwlwifi](https://wireless.wiki.kernel.org/en/users/drivers/iwlwifi)
- [Linux](https://www.kernel.org) for [iwlwifi](https://wireless.wiki.kernel.org/en/users/drivers/iwlwifi)
- [mercurysquad](https://github.com/mercurysquad) for [Voodoo80211](https://github.com/mercurysquad/Voodoo80211)
- [OpenBSD](https://openbsd.org) for [net80211, iwn, iwm, and iwx](https://github.com/openbsd/src)
- [pigworlds](https://github.com/OpenIntelWireless/itlwm/commits?author=pigworlds) for DVM devices support, MIRA bug fixes, and Tx aggregation for MVM Gen 1 devices
- [retropineaple/ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm) for the AWDL (AirDrop) support and BTLEAdvFixup, and laobamac for AirportItlwm on Tahoe and Sequoia that it builds on; see [docs/AIRDROP.md](docs/AIRDROP.md#what-was-ported-and-from-where)
- [rpeshkov](https://github.com/rpeshkov) for [black80211](https://github.com/rpeshkov/black80211)
- [usr-sse2](https://github.com/usr-sse2) for implementing the usage of Apple RSN Supplicant and bug fixes
- [zxystd](https://github.com/zxystd) for developing [itlwm](https://github.com/OpenIntelWireless/itlwm)

## Acknowledgements

- [@penghubingzhou](https://github.com/startpenghubingzhou)
- [@Bat.bat](https://github.com/williambj1)
- [@iStarForever](https://github.com/XStar-Dev)
- [@stevezhengshiqi](https://github.com/stevezhengshiqi)
- [@DogAndPot](https://github.com/DogAndPot) for providing resources and help for system configuration
- [@Daliansky](https://github.com/Daliansky) for providing Wi-Fi cards
