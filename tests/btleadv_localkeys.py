#!/usr/bin/env python3
"""Check BTLEAdvFixup's localKeys pattern (-btleadvlocalkeys) against real Tahoe, Sequoia and Sonoma bluetoothd builds.

Default: this Mac's /usr/sbin/bluetoothd. --binary may be given more than once (fat or thin x86_64 files).
For each binary it checks that the pattern matches exactly once, inside one page, that only the
the synced-flag movzx becomes "xorl %ecx, %ecx" and padding, that the site is in the function that logs
"_BTKCCopyLEData using cached dictionary", and that the call it feeds goes to the function that logs
"Failed to query keychain for device". It doesn't show that the local keychain copy holds current keys.
"""
import argparse, re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--binary', type=Path, action='append')
args = parser.parse_args()
binaries = args.binary or [Path('/usr/sbin/bluetoothd')]

source = (root / 'BTLEAdvFixup/BTLEAdvPatches.hpp').read_text()
sections = source.split('#if !defined(BTLEADV_SEQUOIA) && !defined(BTLEADV_SONOMA)', 1)[1]
tahoe, older = sections.split('\n#elif defined(BTLEADV_SEQUOIA)\n', 1)
sequoia, sonoma = older.split('\n#else\n', 1)

def table(text, name):
    body = re.search(r'%s\[\] = \{(.*?)\};' % name, text, re.S).group(1)
    return bytes(int(x, 16) for x in re.findall(r'0x[0-9a-f]{2}', body))

SETS = {}
for name, text in [('tahoe', tahoe), ('sequoia', sequoia), ('sonoma', sonoma)]:
    find, replace = table(text, 'localKeysFind'), table(text, 'localKeysReplace')
    assert len(find) == len(replace)
    at = find.index(bytes.fromhex('0fb6'))
    # Tahoe includes a REX prefix; the older versions use a three-byte movzx.
    if name == 'tahoe':
        at -= 1
    size = 4 if name == 'tahoe' else 3
    assert replace[at:at+size] == bytes.fromhex('31c9') + b'\x90' * (size-2)
    assert find[:at] == replace[:at] and find[at+size:] == replace[at+size:]
    SETS[name] = (find, replace)
assert source.count('Patch{localKeysFind, localKeysReplace, sizeof(localKeysFind), false, false, true}') == 3


def x86_64(raw):
    if raw[:4] == bytes.fromhex('cafebabe'):
        for i in range(int.from_bytes(raw[4:8], 'big')):
            entry = raw[8 + 20 * i:28 + 20 * i]
            if int.from_bytes(entry[:4], 'big') == 0x1000007:
                off = int.from_bytes(entry[8:12], 'big')
                return raw[off:off + int.from_bytes(entry[12:16], 'big')]
        raise SystemExit('no x86_64 slice')
    assert raw[:4] == bytes.fromhex('cffaedfe'), 'not a Mach-O'
    return raw


def lea_targets(binary, start, end):
    """File offsets that rip-relative lea instructions in [start, end) point at (the __TEXT segment starts at file 0)."""
    out = set()
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', binary[start:end]):
        at = start + m.start()
        disp = int.from_bytes(binary[at + 3:at + 7], 'little', signed=True)
        out.add(at + 7 + disp)
    return out


for path in binaries:
    binary = x86_64(path.read_bytes())
    matches = [(name, f, r) for name, (f, r) in SETS.items()
               if binary.count(f) == 1 or binary.count(r) == 1]
    assert len(matches) == 1, (path, [m[0] for m in matches])
    target, find, replace = matches[0]
    # With the kext loaded a read can return the already patched page from the page cache.
    if binary.count(find) == 0 and binary.count(replace) == 1:
        binary = binary.replace(replace, find)
        print('%s: this read returned the patched page, checked against the original bytes' % path)
    if binary.count(find) != 1:
        raise SystemExit('%s: localKeys pattern matches %d times: not a bluetoothd this was checked on'
                         % (path, binary.count(find)))
    site = binary.index(find)
    assert site // 4096 == (site + len(find) - 1) // 4096, 'pattern crosses a page, the page hook may miss it'
    assert binary.count(replace) == 0
    cached = binary.find(b'_BTKCCopyLEData using cached dictionary\0')
    failed = binary.find(b'Failed to query keychain for device %{public}s with result %d\0')
    assert cached > 0 and failed > 0, 'log strings missing'
    assert cached in lea_targets(binary, site - 0x80, site), 'site is not in _BTKCCopyLEData'
    call = site + len(find) - 5
    callee = call + 5 + int.from_bytes(binary[call + 1:call + 5], 'little', signed=True)
    assert failed in lea_targets(binary, callee, callee + 0x800), 'the call does not reach _BTKCGetDataCopy'
    print('BTLEAdvFixup localKeys pattern: passed against %s (site 0x%x, no hardware test)' % (path, site))
