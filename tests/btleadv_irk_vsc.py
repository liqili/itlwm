#!/usr/bin/env python3
"""Execute the exact older VSC patch stores against synthetic objects, not bluetoothd."""
from pathlib import Path
import re, subprocess, tempfile
root = Path(__file__).resolve().parents[1]
source = (root / 'BTLEAdvFixup/BTLEAdvPatches.hpp').read_text()
with tempfile.TemporaryDirectory(prefix='irk-vsc-') as directory:
    tmp = Path(directory)
    for tag, register, offset in [('4', '%r15', 0x17c), ('1', '%rbx', 0x172)]:
        text = re.search(r'irkVscPort%sReplace\[\] = \{(.*?)\};' % tag, source, re.S).group(1)
        replacement = bytes(int(x, 16) for x in re.findall(r'0x[0-9a-f]{2}', text))
        prefix = replacement[:5 + replacement[4]]
        asm = '.text\n.globl _probe\n_probe:\n pushq %r14\n pushq %r15\n pushq %rbx\n'
        asm += ' movl %esi,%r14d\n movq %rdi,' + register + '\n.byte ' + ','.join(map(str, prefix))
        asm += '\n popq %rbx\n popq %r15\n popq %r14\n retq\n'
        (tmp / 'probe.s').write_text(asm)
        (tmp / 'test.cpp').write_text("""#include <cstdint>
#include <cstring>
#include <cassert>
extern "C" void probe(uint8_t *, uint32_t);
int main() {
    uint8_t memory[1024], expected[1024];
    for (unsigned chip = 0; chip < 65536; ++chip) {
        for (unsigned i = 0; i < sizeof(memory); ++i) memory[i] = uint8_t(i * 17 + chip);
        memcpy(expected, memory, sizeof(memory));
        if (!chip) expected[OFFSET] = expected[OFFSET + 1] = expected[OFFSET + 2] = 1;
        probe(memory, chip);
        assert(memcmp(memory, expected, sizeof(memory)) == 0);
    }
}
""".replace('OFFSET', str(offset)))
        subprocess.run(['xcrun', 'clang++', '-arch', 'x86_64', '-fsanitize=address,undefined',
                        str(tmp / 'test.cpp'), str(tmp / 'probe.s'), '-o', str(tmp / 'test')], check=True)
        subprocess.run([str(tmp / 'test')], check=True)
print('VSC store prefixes: only three IRK bytes change for chip 0; all 65536 chip IDs passed per target')
