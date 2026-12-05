#!/usr/bin/env python3
"""Check BTLEAdvFixup's irkList patterns (-btleadvirklist) against real Tahoe, Sequoia and Sonoma bluetoothd builds.

Default: this Mac's /usr/sbin/bluetoothd. --binary may be given more than once (fat or thin x86_64 files).
For each binary, one build-family wrapper set must match, each site exactly
once and inside one page; the other set must match nothing. Each site must be "movq slot(%rip), %rax; testq; je" in
the BT_VSC add/remove/clear wrapper, the three slots consecutive (add, remove, clear), and the replacement a "leaq"
of the function that logs "OI_STATUS _BCM_LEMeta{Add,Remove,Clear}Irk(", with that function building sub-op 2/3/4
and sending vendor id 0xe9 (opcode 0xFCE9). Older targets also check the chip-zero-only support-table stores and preserved logger load.
The check does not show that a controller accepts translated commands.
"""
import argparse, re, struct
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--binary', type=Path, action='append')
args = parser.parse_args()
binaries = args.binary or [Path('/usr/sbin/bluetoothd')]

source = (root / 'BTLEAdvFixup/BTLEAdvPatches.hpp').read_text()


def table(name):
    body = re.search(r'%s\[\] = \{(.*?)\};' % name, source, re.S).group(1)
    return bytes(int(x, 16) for x in re.findall(r'0x[0-9a-f]{2}', body))


SETS = {s: [(n, table('irk%sFind%s' % (n, s)), table('irk%sReplace%s' % (n, s))) for n in ('Add', 'Remove', 'Clear')]
        for s in ('2671', '2673', '158', '15789', '1573', '14889', '1487')}
for s, rows in SETS.items():
    for n, f, r in rows:
        assert len(f) == len(r) == 12, (s, n)
        assert f[:3] == b'\x48\x8b\x05' and r[:3] == b'\x48\x8d\x05' and f[7:] == r[7:], (s, n)
        assert 'BTLEADV_IRK(irk%sFind%s, irk%sReplace%s)' % (n, s, n, s) in source
SUBOP = {'Add': 2, 'Remove': 3, 'Clear': 4}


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


def function_logging(binary, text):
    s = binary.find(text)
    assert s > 0, text
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', binary[:0xa00000]):
        at = m.start()
        if at + 7 + struct.unpack_from('<i', binary, at + 3)[0] == s:
            return binary.rfind(b'\x55\x48\x89\xe5', 0, at)
    raise SystemExit('no reference to %r' % text)


for path in binaries:
    binary = x86_64(path.read_bytes())
    matched = []
    for name, rows in SETS.items():
        hits = []
        for n, f, r in rows:
            nf, nr = binary.count(f), binary.count(r)
            if nf == 0 and nr == 1:     # page cache returned the patched page
                binary = binary.replace(r, f)
                nf = 1
            hits.append(nf)
        if all(h == 1 for h in hits):
            matched.append(name)
        else:
            assert all(h == 0 for h in hits), '%s: set %s matches partly %s' % (path, name, hits)
    assert len(matched) == 1, '%s: irkList sets matched: %s (not a bluetoothd this was checked on)' % (path, matched)
    slots = []
    for n, f, r in SETS[matched[0]]:
        site = binary.index(f)
        assert site // 4096 == (site + 11) // 4096, 'pattern crosses a page'
        slots.append(site + 7 + struct.unpack_from('<i', f, 3)[0])
        target = site + 7 + struct.unpack_from('<i', r, 3)[0]
        func = function_logging(binary, b'OI_STATUS _BCM_LEMeta%sIrk(' % n.encode())
        assert target == func, '%s: %s lea goes to 0x%x, the Broadcom function is 0x%x' % (path, n, target, func)
        body = binary[func:func + 0x400]
        assert bytes([0xc6, 0x04, 0x01, SUBOP[n]]) in body or bytes([0xc6, 0x04, 0x08, SUBOP[n]]) in body, \
            '%s: %s sub-op %d not written' % (path, n, SUBOP[n])
        assert b'\xbf\xe9\x00\x00\x00' in body, '%s: %s does not send vendor id 0xe9' % (path, n)
    assert slots[1] == slots[0] + 8 and slots[2] == slots[0] + 16, 'slots not add/remove/clear in a row'
    if matched[0] not in ('2671', '2673'):
        names = {'1487': ['0'], '14889': ['1'], '1573': ['2'], '15789': ['3'], '158': ['4', '5']}
        candidates = [(suffix, table('irkVscPort' + suffix + 'Find'), table('irkVscPort' + suffix + 'Replace'))
                      for suffix in names[matched[0]]]
        original = [row for row in candidates if binary.count(row[1]) == 1]
        if original:
            assert len(original) == 1, (path, 'ambiguous original VSC tail')
            suffix, vf, vr = original[0]
        else:
            # Some build-specific diagnostic blocks reduce to the same replacement.
            # A patched page cannot distinguish those omitted diagnostic call bytes.
            patched = [row for row in candidates if binary.count(row[2]) == 1]
            assert patched and len({row[2] for row in patched}) == 1, (path, 'VSC tail does not match once')
            suffix, vf, vr = patched[0]
            binary = binary.replace(vr, vf)
        assert binary.count(vf) == 1, (path, 'VSC tail does not match once')
        site = binary.index(vf)
        assert site // 4096 == (site + len(vf) - 1) // 4096
        assert len(vf) == len(vr)
        assert 'BTLEADV_IRK(irkVscPort' + suffix + 'Find, irkVscPort' + suffix + 'Replace)' in source
        assert vr[:4] == bytes.fromhex('4585f675') # test r14d; jne past stores
        prefix = 5 + vr[4]
        sequoia = matched[0].startswith('15')
        offset = 0x17c if sequoia else 0x172
        stores = (bytes.fromhex('6641c787') if sequoia else bytes.fromhex('66c783'))
        stores += struct.pack('<I', offset) + bytes.fromhex('0101')
        stores += bytes.fromhex('41c687') if sequoia else bytes.fromhex('c683')
        stores += struct.pack('<I', offset + 2) + b'\x01'
        assert vr[5:prefix] == stores, (path, 'unexpected table stores')
        assert site + 7 + struct.unpack_from('<i', vf, 3)[0] == \
            site + prefix + 7 + struct.unpack_from('<i', vr, prefix + 3)[0], 'logger relocation'
        keep = 10 if sequoia else 11
        assert vr[prefix:prefix + 3] == vf[:3]
        assert vr[prefix + 7:prefix + keep] == vf[7:keep]
        assert vr[prefix + keep:] == b'\x90' * (len(vr) - prefix - keep)
        print('BTLEAdvFixup IRK wrappers and chip-zero VSC tail (%s): passed against %s (no controller test)' %
              (matched[0], path))
        continue
    vf, vr = table('irkVscFind2671'), table('irkVscReplace2671')
    assert len(vf) == len(vr) == 40
    assert 'BTLEADV_IRK(irkVscFind2671, irkVscReplace2671)' in source
    nvf, nvr = binary.count(vf), binary.count(vr)
    if nvf == 0 and nvr == 1:
        binary = binary.replace(vr, vf)
        nvf = 1
    assert nvf == 1, '%s: irkVscFind2671 matched %d times' % (path, nvf)
    vsite = binary.index(vf)
    assert vsite // 4096 == (vsite + len(vf) - 1) // 4096, 'irkVsc pattern crosses a page'
    assert vr[7:13] == b'\x75\x14\x90\x90\x90\x90' and vr[-4:] == b'\x00\x01\x01\x01'
    print('BTLEAdvFixup irkList patterns (%s set): passed against %s (no controller test)' % (matched[0], path))
