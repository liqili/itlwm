#!/usr/bin/env python3
"""Ventura's awdl0 (AirportItlwm/AirportAWDLLegacy.cpp) against the Sonoma+ code it was ported from.

1. popTransmit and popTransmitFor are ItlAWDLInterface's (AirportItlwmV2.cpp) with only the class name changed, so the
   HAL's holds, parking and pass lists behave the same on Ventura, and tests/awdl_tx_park.py covers both copies.
2. Every function and variable the HAL (itlwm/hal_iwx/ItlIwx.cpp) declares extern for the AirDrop glue is defined for
   the ventura target: in AirportAWDLLegacy.cpp, or in a file every target compiles. A missing one would be an import
   of the kext that the kernel can't resolve, and the kext wouldn't load.
3. ItlIwx.cpp's own placeholder definitions for the older V1 targets are compiled out on Ventura, so nothing is
   defined twice.
"""
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
legacy = (root / 'AirportItlwm/AirportAWDLLegacy.cpp').read_text()
native = (root / 'AirportItlwm/AirportItlwmV2.cpp').read_text()
hal = (root / 'itlwm/hal_iwx/ItlIwx.cpp').read_text()
guard = (root / 'AirportItlwm/AWDLBuildGuard.cpp').read_text()
# The glue's names: the AirDrop state and calls (itlAWDL...) and the service timing (itlSvc...).
GLUE = r'itl(?:AWDL|Svc)\w*'


def joined(text):
    """Declarations and definitions continued on the next line after a comma, as one line."""
    return re.sub(r',[ \t]*\n\s+', ', ', text)


def function(text, signature):
    """The definition starting at `signature`, to its closing brace."""
    start = text.index(signature)
    depth, i = 0, text.index('{', start)
    while True:
        if text[i] == '{':
            depth += 1
        elif text[i] == '}':
            depth -= 1
            if not depth:
                return text[start:i + 1]
        i += 1


def normalised(code, cls):
    return re.sub(r'\s+', ' ', code.replace(cls + '::', 'CLASS::')).strip()


for name in ('popTransmit(', 'popTransmitFor('):
    ours = normalised(function(legacy, 'bool ItlAWDLLegacyInterface::' + name), 'ItlAWDLLegacyInterface')
    theirs = normalised(function(native, 'bool ItlAWDLInterface::' + name), 'ItlAWDLInterface')
    assert ours == theirs, name + ' differs from AirportItlwmV2.cpp'
print('awdl_legacy: popTransmit and popTransmitFor match ItlAWDLInterface\'s')

# The placeholders ItlIwx.cpp defines for targets without the glue don't count for Ventura.
placeholder = re.search(r'#if !defined\(IO80211FAMILY_V2\) && !defined\(ITL_AWDL_LEGACY\)\n(.*?)\n#endif', hal, re.S)
assert placeholder, 'ItlIwx.cpp: the placeholder block must leave Ventura out'
hal_for_ventura = hal.replace(placeholder.group(0), '')
# And the stubs for targets without the glue at all.
hal_for_ventura = re.sub(r'#if defined\(ITL_AWDL_GLUE\)\n(extern .*?)#else\n.*?#endif', r'\1', hal_for_ventura, flags=re.S)

declared_functions, declared_variables = {}, set()
for line in re.findall(r'^extern [^;]*;', joined(hal), re.M):
    match = re.match(r'extern [\w:<>\s\*]*?\b(%s)\s*\((.*)\)' % GLUE, line, re.S)
    if match:
        # Overloads count once each, however often a declaration is repeated.
        declared_functions.setdefault(match.group(1), set()).add(re.sub(r'\s+', ' ', match.group(2)))
        continue
    if line.startswith('extern "C"'):
        continue
    for name in re.findall(r'\b(%s)\s*(?:\[[^\]]*\])?\s*[,;]' % GLUE, line):
        declared_variables.add(name)

everywhere = joined(hal_for_ventura + '\n' + guard + '\n' + legacy)
legacy = joined(legacy)
hal_for_ventura = joined(hal_for_ventura)
missing = []
for name, signatures in sorted(declared_functions.items()):
    overloads = len(signatures)
    defined = len(re.findall(r'^(?!extern|static|\s)[^;\n]*\b%s\s*\([^;]*?\)\s*(?:const\s*)?\{' % name, everywhere, re.M))
    if defined < overloads:
        missing.append('%s (declared %d, defined %d)' % (name, overloads, defined))
for name in sorted(declared_variables):
    if not re.search(r'^(?!extern|static|\s)[^(\n]*\b%s\b\s*(?:\[[^\]]*\])?\s*(?:=[^,;]*)?[,;]' % name, everywhere, re.M):
        missing.append(name)
assert not missing, 'not defined for the ventura target: ' + ', '.join(missing)
print('awdl_legacy: %d functions and %d variables the HAL declares are defined for Ventura' % (
    len(declared_functions), len(declared_variables)))

# Each piece of state the HAL reads is defined once on Ventura: in AirportAWDLLegacy.cpp, not also in ItlIwx.cpp.
for name in declared_variables:
    in_legacy = bool(re.search(r'^(?!extern|static|\s)[^(\n]*\b%s\b' % name, legacy, re.M))
    in_hal = bool(re.search(r'^(?!extern|static|\s)[^(\n]*\b%s\b\s*(?:\[[^\]]*\])?\s*[,;=]' % name, hal_for_ventura, re.M))
    assert not (in_legacy and in_hal), name + ' is defined twice on Ventura'
print('awdl_legacy: passed')
