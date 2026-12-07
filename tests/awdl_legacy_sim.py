#!/usr/bin/env python3
"""Ventura's awdl0 (AirportItlwm/AirportAWDLLegacy.cpp) run on the host, the whole production file, under ASan/UBSan.

The file and its header are compiled unchanged against a model of the kernel and of 13.7.8's IO80211FamilyLegacy
(tests/awdl_legacy_sim/kernel_model.hpp), with the controller's real code next to it: setVIRTUAL_IF_CREATE and
setVIRTUAL_IF_DELETE (AirportSTAIOCTL.cpp), createVirtualInterface (AirportItlwm.cpp), the start of
apple80211VirtualRequest (AirportVirtualIOCTL.cpp), and the build guard's flag rules (AWDLBuildGuard.cpp). The
harness (tests/awdl_legacy_sim/harness.cpp) then drives awdl0's life as macOS and the HAL would: creation, the peer
manager's requests, received action frames and data, awdl0's output and the HAL's pops, the sync frames, the
availability-window timer and teardown. Each scenario runs in its own process, since the driver reads its boot
arguments once.

The peer scenarios follow macOS's TLVs 7 and 17 from awdl0's HT and VHT answers (13.7.8's peer manager builds them
into the template) to our sent frames, and parse those as an Apple peer's wifip2pd does. A second build of the file,
with awdl0's HT and VHT answers taken out so the controller's old ones apply, must reproduce what an iMac did with the
X1C8's frames on 2026-12-06: TLV 7 00 00 62 00 00, and every frame refused.

The peer-cache scenarios (-itlpeercache) send the cache requests as 13.7.8's sendIoctlToCachePeer does and keep its
count of cached peers. They check that each accepted request gets one chip indication (event 51), posted from the
AW-start timer or the watchdog and never inside IO80211's request, including when IO80211 sends a request from inside
the indication's handler.

One expression is changed in the copy: the driver accepts the peer manager's buffers only at kernel addresses
(>= 0xffffff8000000000), which no host pointer is, so the bound is moved to the model's "kernel" arena.

What this proves: the driver's own logic, memory and mbuf ownership, and that it keeps IO80211's contract as
AirportAWDLLegacy.cpp describes it. It doesn't prove IO80211 behaves as modelled, nor that Apple's peer manager
accepts the frames, nor anything about the radio: that needs hardware.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
here = root / 'tests' / 'awdl_legacy_sim'


def between(text, start, end, include_end=False):
    a = text.index(start)
    b = text.index(end, a + len(start))
    return text[a:b + (len(end) if include_end else 0)]


legacy = (root / 'AirportItlwm/AirportAWDLLegacy.cpp').read_text()
bound = 'return reinterpret_cast<uintptr_t>(p) >= 0xffffff8000000000ULL;'
assert legacy.count(bound) == 1, 'AirportAWDLLegacy.cpp: the kernel-pointer check changed; update the test'
legacy = legacy.replace(bound, 'return itlModelKernelAddress(reinterpret_cast<uintptr_t>(p));')

sta = (root / 'AirportItlwm/AirportSTAIOCTL.cpp').read_text()
create_delete = between(sta, 'IOReturn AirportItlwm::\nsetVIRTUAL_IF_CREATE(', 'IOReturn AirportItlwm::\ngetLINK_CHANGED_EVENT_DATA(')
driver = (root / 'AirportItlwm/AirportItlwm.cpp').read_text()
create_virtual = between(driver, 'IO80211VirtualInterface *AirportItlwm::\ncreateVirtualInterface(', '\nint AirportItlwm::\nbpfOutputPacket(')
virtual_ioctl = (root / 'AirportItlwm/AirportVirtualIOCTL.cpp').read_text()
request = between(virtual_ioctl, 'SInt32 AirportItlwm::\napple80211VirtualRequest(', '    switch (request_number) {')
# The controller's own HT and VHT capability answers, and the two cases of its switch that reach them: what awdl0
# answered before it answered them itself, and what the old build below still gets.
capability_cases = between(virtual_ioctl, '        case APPLE80211_IOC_HT_CAPABILITY:\n',
                           '        case APPLE80211_IOC_AWDL_ELECTION_METRIC:')
assert 'AWDL_HT_CAPABILITY' in capability_cases and 'AWDL_VHT_CAPABILITY' in capability_cases
capability_start = virtual_ioctl.index('IOReturn AirportItlwm::\ngetAWDL_HT_CAPABILITY(')
capability_answers = virtual_ioctl[capability_start:virtual_ioctl.index(
    '\n}\n', virtual_ioctl.index('getAWDL_VHT_CAPABILITY(OSObject')) + 3]
ioctl_get = between((root / 'AirportItlwm/AirportItlwm.hpp').read_text(), '#define IOCTL_GET(', '#define IOCTL_SET(')
net80211 = (root / 'itl80211/openbsd/net80211/ieee80211.h').read_text()
constants = ''.join('#define %s %s\n' % (name, re.search(pattern % name, net80211).group(1)) for name, pattern in (
    ('IEEE80211_ELEMID_HTCAPS', r'\b%s\s*=\s*(\d+)'), ('IEEE80211_HTCAP_SGI20', r'#define\s+%s\s+(0x[0-9a-fA-F]+)'),
    ('IEEE80211_HTCAP_CBW20_40', r'#define\s+%s\s+(0x[0-9a-fA-F]+)'),
    ('IEEE80211_HTCAP_SGI40', r'#define\s+%s\s+(0x[0-9a-fA-F]+)')))
# The harness's Rig stands in for start(), which isn't compiled here: like it, start() must clear the AW timer's
# stopped state before it creates the watchdog, or a tick could see the old state.
start_body = between(driver, 'bool AirportItlwm::start(IOService *provider)', '\nvoid AirportItlwm::watchdogAction(')
assert 0 <= start_body.find('itlAWDLLegacyStart(this);') < start_body.find('fWatchdogWorkLoop = IOWorkLoop::workLoop();'), \
    'AirportItlwm::start must call itlAWDLLegacyStart before it creates the watchdog'
guard = (root / 'AirportItlwm/AWDLBuildGuard.cpp').read_text()
flags = between(guard, 'bool itlAWDLDefaults()', '#if !defined(ITL_AWDL_GLUE)')

controller = '''// Generated by tests/awdl_legacy_sim.py from the production sources named in each section.
#include "AirportItlwm.hpp"
#include "AirportAWDLLegacy.hpp"
IO80211WorkLoop *_fWorkloop;
// ---- AWDLBuildGuard.cpp
%s
// ---- AirportSTAIOCTL.cpp
%s
// ---- AirportItlwm.cpp
%s
// ---- itl80211/openbsd/net80211/ieee80211.h
%s
// ---- AirportItlwm.hpp
%s// ---- AirportVirtualIOCTL.cpp (up to the controller's own switch, then only its HT and VHT capability cases)
%s
    switch (request_number) {
%s
        default:
            return kItlModelControllerAnswered;
    }
    return ret;
}
// ---- AirportVirtualIOCTL.cpp
%s
''' % (flags, create_delete, create_virtual, constants, ioctl_get, request, capability_cases, capability_answers)

# The same file before awdl0 answered HT and VHT itself, for the peer scenario's reproduction.
ht_answer = '        case APPLE80211_IOC_HT_CAPABILITY:\n'
assert legacy.count(ht_answer) == 1, 'AirportAWDLLegacy.cpp: awdl0 no longer answers HT capabilities; update the test'
legacy_old = legacy[:legacy.index(ht_answer)] + legacy[legacy.index('        default:\n', legacy.index(ht_answer)):]
assert 'APPLE80211_IOC_VHT_CAPABILITY' not in legacy_old

scenarios = ['defaults', 'umi', 'noaccept', 'nodata', 'noiface', 'unverified', 'failures', 'awstart', 'peer', 'peer1',
             'peercache', 'peercachewd', 'fuzz']
with tempfile.TemporaryDirectory(prefix='awdl-legacy-sim-') as directory:
    d = Path(directory)
    (d / 'AirportAWDLLegacy.cpp').write_text(legacy)
    (d / 'AirportAWDLLegacy.hpp').write_text((root / 'AirportItlwm/AirportAWDLLegacy.hpp').read_text())
    (d / 'AirportItlwm.hpp').write_text((here / 'AirportItlwm.hpp').read_text())
    (d / 'controller.cpp').write_text(controller)
    flags_cc = ['xcrun', 'clang++', '-std=c++14', '-g', '-O1', '-fsanitize=address,undefined',
                '-fno-sanitize-recover=undefined', '-D__IO80211_TARGET=130000', '-DITL_FORBIDDEN_BUILD="host-sim"',
                '-Wno-deprecated-declarations', '-I' + str(d), '-I' + str(here / 'shim'), '-I' + str(here),
                '-I' + str(root / 'include'), '-I' + str(root / 'AirportItlwm')]
    exe = d / 'sim'
    subprocess.run(flags_cc + [str(d / 'AirportAWDLLegacy.cpp'), str(d / 'controller.cpp'),
                               str(here / 'harness.cpp'), '-o', str(exe)], check=True)
    env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:abort_on_error=1', UBSAN_OPTIONS='halt_on_error=1')
    for scenario in sys.argv[1:] or scenarios:
        subprocess.run([str(exe), scenario], check=True, env=env)
    # The bug the peer scenario guards against, reproduced: with the controller's answers, macOS's TLV 7 has no MCS
    # map and the peer's wifip2pd refuses every frame, as an iMac did on 2026-12-06.
    if not sys.argv[1:] or 'peer' in sys.argv[1:]:
        old = d / 'old'
        old.mkdir()
        (old / 'AirportAWDLLegacy.cpp').write_text(legacy_old)
        exe_old = d / 'sim-old'
        subprocess.run(flags_cc + ['-DITL_MODEL_OLD_HT_ANSWER', str(old / 'AirportAWDLLegacy.cpp'),
                                   str(d / 'controller.cpp'), str(here / 'harness.cpp'), '-o', str(exe_old)], check=True)
        print('awdl_legacy_sim, before awdl0 answered HT and VHT (expected to fail at the peer):', flush=True)
        subprocess.run([str(exe_old), 'peer'], check=True, env=env)
print('awdl_legacy_sim: %d scenarios passed (host model of IO80211FamilyLegacy; not proof that the peer manager '
      'accepts the frames)' % len(sys.argv[1:] or scenarios))
