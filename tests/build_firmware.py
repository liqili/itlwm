#!/usr/bin/env python3
"""tools/build.py --firmware: which files a pattern picks, and that the firmware table it builds holds them intact.

Checks that the driver still does what the option relies on: it finds firmware by file name in fwList, stops cleanly
when the name is missing, takes an AX210/AX211's PNVM name from its ucode name, and gives the Comet Lake AX201
(8086:02F0, the X1 Carbon Gen 8's) the file build.py's help names. Needs no MacKernelSDK."""
import hashlib
import importlib.util
import re
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('itl_build', root / 'tools/build.py')
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
fw_dir = root / 'itlwm/firmware'

X1C8 = 'iwlwifi-QuZ-a0-hr-b0-68.ucode'
assert build.select_firmware([X1C8]) == [X1C8]
assert build.select_firmware(['iwlwifi-Qu*-hr-b0-*']) == [
    'iwlwifi-Qu-b0-hr-b0-68.ucode', 'iwlwifi-Qu-c0-hr-b0-68.ucode', X1C8]
# Comma-separated and repeated patterns add up; a file picked twice is listed once.
assert build.select_firmware([X1C8 + ', iwm-9260-46', X1C8]) == [X1C8, 'iwm-9260-46']
# An AX210 ucode brings its PNVM; a PNVM asked for alone stays alone.
assert build.select_firmware(['iwlwifi-so-a0-gf-a0-68.ucode']) == [
    'iwlwifi-so-a0-gf-a0-68.ucode', 'iwlwifi-so-a0-gf-a0.pnvm']
assert build.select_firmware(['iwlwifi-ty-a0-gf-a0.pnvm']) == ['iwlwifi-ty-a0-gf-a0.pnvm']
# Matching is exact and case-sensitive, hidden files are never picked, and an empty choice is refused rather than
# quietly building the full kext.
for typo, why in [('iwlwifi-quz-a0-hr-b0-68.ucode', 'matches nothing'), ('QuZ-a0-hr-b0', 'matches nothing'),
                  ('.*', 'matches nothing'), ('', 'no file name'), (' , ', 'no file name')]:
    try:
        picked = build.select_firmware([typo])
    except SystemExit as e:
        assert why in str(e), (typo, e)
    else:
        raise AssertionError('%r picked %r' % (typo, picked))
assert '.claude' not in build.select_firmware(['*'])
assert build.select_firmware(['*']) == sorted(p.name for p in fw_dir.iterdir()
                                             if p.is_file() and not p.name.startswith('.'))

# The generated table: one entry per picked file, each decompressing to the file's own bytes.
with tempfile.TemporaryDirectory(prefix='itl-fw-') as d:
    pick = build.select_firmware(['iwlwifi-so-a0-gf-a0-68.ucode', X1C8])
    cpp = build.firmware_source(pick, Path(d)).read_text()
    assert build.firmware_source(pick, Path(d)).read_text() == cpp, 'a second build with the same choice differs'
    assert re.search(r'const int fwNumber = (\d+);', cpp).group(1) == str(len(pick))
    assert re.findall(r'\{IWL_FW\("([^"]+)"', cpp) == pick
    for n in pick:
        var = n.replace('.', '_').replace('-', '_')
        body = re.search(r'const unsigned char %s\[\] = \{(.*?)\};' % var, cpp, re.S).group(1)
        data = bytes(int(x, 16) for x in re.findall(r'0x([0-9A-F]{2})', body))
        assert zlib.decompress(data) == (fw_dir / n).read_bytes(), n
    # Another choice gets its own folder, so it can't pick up the first one's links.
    other = build.firmware_source([X1C8], Path(d))
    assert other.parent != Path(d) / ('fw-' + hashlib.sha1('\n'.join(pick).encode()).hexdigest()[:10])
    assert re.findall(r'\{IWL_FW\("([^"]+)"', other.read_text()) == [X1C8]
    # The table compiles against the driver's FwData.h declarations (host compiler, kernel headers stubbed).
    shim = Path(d) / 'shim'
    (shim / 'libkern/c++').mkdir(parents=True)
    (shim / 'libkern/c++/OSData.h').write_text('struct OSData { static OSData *withBytes(const void *, unsigned) { return nullptr; } };\n')
    (shim / 'libkern/zlib.h').write_text('')
    (shim / 'zutil.h').write_text('')
    fwdata = (root / 'include/FwData.h').read_text().split('static inline bool uncompressFirmware')[0] + '#endif\n'
    (shim / 'FwData.h').write_text(fwdata)
    subprocess.run(['xcrun', 'clang++', '-std=c++14', '-fsyntax-only', '-I' + str(shim), str(other)], check=True)

# What the driver must keep doing for a --firmware kext to behave as build.py says.
fwdata = (root / 'include/FwData.h').read_text()
assert 'strcmp(fwList[i].name, name) == 0' in fwdata and 'return NULL;' in fwdata, 'FwData.h: lookup by name changed'
iwx = (root / 'itlwm/hal_iwx/ItlIwx.cpp').read_text()
for path, call in [('itlwm/hal_iwx/ItlIwx.cpp', 'getFWDescByName(sc->sc_fwname);'),
                   ('itlwm/hal_iwm/fw.cpp', 'getFWDescByName(sc->sc_fwname);'),
                   ('itlwm/hal_iwn/ItlIwn.cpp', 'getFWDescByName(sc->fwname);')]:
    text = (root / path).read_text()
    load = text[text.index('fwData = ' + call):][:200]
    assert 'if (fwData == NULL) {' in load and 'resource load fail' in load, \
        '%s: a missing firmware no longer fails cleanly with "resource load fail"' % path
pnvm = iwx[iwx.index('find = strrchr(sc->sc_fwname, \'-\');'):][:400]
assert '"%s.pnvm"' in pnvm, 'ItlIwx.cpp: the PNVM name rule changed; update select_firmware'
quz = iwx[iwx.index('const struct iwl_cfg iwl_ax201_cfg_quz_hr = {'):][:200]
assert '.fwname = "%s"' % X1C8 in quz, 'ItlIwx.cpp: the Comet Lake AX201 uses another file; update build.py\'s help'
assert re.search(r'IWL_DEV_INFO\(0x02F0, 0x0070, iwl_ax201_cfg_quz_hr,', iwx), 'ItlIwx.cpp: 8086:02F0/0070 moved'
assert X1C8 in build.__doc__
print('build_firmware: --firmware selection and table checks passed')
