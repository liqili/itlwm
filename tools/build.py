#!/usr/bin/env python3
"""Build AirportItlwm.kext (with AirDrop/AWDL) with the Command Line Tools, for one macOS version per build.

--target tahoe    macOS 26.7.x (default)
--target sequoia  macOS 15.8.x
--target sonoma   macOS 14.8.9 (Sonoma 14.4 and later; AirDrop only on 14.8.9)
--target ventura  macOS 13 (IO80211FamilyLegacy, as the Xcode AirportItlwm-Ventura target; AirDrop only on 13.7.8, untested)
--target itlwm    itlwm.kext for HeliPort, any macOS
--target sonoma14.0, monterey, bigsur, catalina, mojave, highsierra: upstream's other AirportItlwm targets (no AirDrop)

Each target is a separate kext; never load one on the other macOS version.
The Xcode project builds the same targets; this script needs only the Command Line Tools and MacKernelSDK.

Without --firmware the kext carries every card's firmware (about 15 MB of its 16). --firmware keeps only some:
--firmware AX201    a card, by the name the driver gives it: AX200, AX201, AX210, AX211, 9560, 8265, AX1650i...
                    (any case; --firmware list shows every card, its files and their size). Every file the driver
                    may load for that card on any platform is kept.
--firmware iwn      a driver family: iwx (AX2xx, 9461/9462/9560 on Ice Lake and later), iwm (3160 to 9560), iwn
                    (the older 802.11n cards, which choose their firmware by hardware register, not by name).
--firmware iwlwifi-QuZ-a0-hr-b0-68.ucode   a firmware file, or a shell-style pattern of them. This one alone is the
                    AX201 on Comet Lake (PCI 8086:02F0, e.g. ThinkPad X1 Carbon Gen 8): the smallest kext for it.
                    "Found PCI dev ... fw:" in the full kext's log names a card's file.
Repeat --firmware or separate with commas to keep more. An AX210/AX211's PNVM comes with its ucode. The kext then
runs only on those cards: on any other it logs "<file> resource load fail" and Wi-Fi stays off. Its Info.plist lists
what it carries under ITLEmbeddedFirmware."""
import argparse,concurrent.futures,fnmatch,hashlib,os,plistlib,re,subprocess,sys,zlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
NAME='AirportItlwm';ID='com.zxystd.AirportItlwm';VER='2.4.0'
# Per macOS target: the IO80211 header set, the build marker, and which version header directory stays off the quote path.
TARGETS={
    'tahoe':dict(io80211='__MAC_26_0',marker='forbidden-0.7.0-beta.2',skip=('macOS15','macOS14')),
    'sequoia':dict(io80211='__MAC_15_2',marker='forbidden-0.7.0-beta.2-sequoia',skip=('macOS15','macOS26','macOS14')),
    # Sonoma 14.4 and later: IO80211FamilyV2 without WCL, as upstream's AirportItlwm-Sonoma14.4 target.
    'sonoma':dict(io80211='__MAC_14_4',marker='forbidden-0.7.0-beta.2-sonoma',skip=('macOS15','macOS26','macOS14'),wcl=False),
    # Ventura: the V1 controller (AirportItlwm.cpp) on IO80211FamilyLegacy, as the Xcode AirportItlwm-Ventura target.
    'ventura':dict(io80211='__MAC_13_0',marker='itlwm-2.4.0-ventura',skip=('macOS15','macOS26','macOS14'),wcl=False,v1=True,
                   plist='AirportItlwm/AirportItlwm-Monterey-Info.plist'),
    # Upstream's other Xcode targets, kept buildable here: Sonoma 14.0-14.3 (IO80211FamilyV2, no AirDrop) and the V1
    # controller on Monterey and older (IO80211Family), each with the deployment target and plist of its Xcode target.
    'sonoma14.0':dict(io80211='__MAC_14_0',marker='itlwm-2.4.0-sonoma14.0',skip=('macOS15','macOS26','macOS14'),wcl=False,
                      plist='AirportItlwm/AirportItlwm-Sonoma-Info.plist'),
    'monterey':dict(io80211='__MAC_12_0',marker='itlwm-2.4.0-monterey',skip=('macOS15','macOS26','macOS14'),wcl=False,v1=True,
                    plist='AirportItlwm/AirportItlwm-Monterey-Info.plist'),
    'bigsur':dict(io80211='__MAC_11_0',marker='itlwm-2.4.0-bigsur',skip=('macOS15','macOS26','macOS14'),wcl=False,v1=True,
                  plist='AirportItlwm/Info.plist'),
    'catalina':dict(io80211='__MAC_10_15',marker='itlwm-2.4.0-catalina',skip=('macOS15','macOS26','macOS14'),wcl=False,v1=True,
                    plist='AirportItlwm/Info.plist'),
    'mojave':dict(io80211='__MAC_10_14',marker='itlwm-2.4.0-mojave',skip=('macOS15','macOS26','macOS14'),wcl=False,v1=True,
                  plist='AirportItlwm/Info.plist',min='10.14'),
    'highsierra':dict(io80211='__MAC_10_13',marker='itlwm-2.4.0-highsierra',skip=('macOS15','macOS26','macOS14'),wcl=False,v1=True,
                      plist='AirportItlwm/Info.plist',min='10.13'),
    # itlwm.kext: the Ethernet-style driver for HeliPort, without IO80211Family (the Xcode itlwm target).
    'itlwm':dict(io80211=None,marker='itlwm-2.4.0',skip=('macOS15','macOS26','macOS14'),wcl=False,kind='itlwm',
                 plist='itlwm/Info.plist',name='itlwm',id='com.zxystd.itlwm',min='10.9'),
}
# The controller and interface sources of each IO80211 generation. Everything else in sources.txt is shared.
V2_ONLY=['AirportItlwm/AirportItlwmV2.cpp','AirportItlwm/AirportItlwmEthernetInterface.cpp','AirportItlwm/AirportItlwmSkywalkInterface.cpp',
         'AirportItlwm/IOPCIEDeviceWrapper.cpp','AirportItlwm/WCL/WCL.cpp',
         # WPA3-Enterprise 192-bit (plan G10): WCL only, empty elsewhere; kept out of V1 so Ventura's kext is unchanged.
         'itl80211/openbsd/net80211/ieee80211_suiteb.c',
         'itl80211/openbsd/net80211/ieee80211_fastroam.c']   # 802.11r/k/v: not with Apple's supplicant (Ventura)
V1_ONLY=['AirportItlwm/AirportItlwm.cpp','AirportItlwm/AirportItlwmInterface.cpp','AirportItlwm/AirportSTAIOCTL.cpp',
         'AirportItlwm/AirportVirtualIOCTL.cpp','AirportItlwm/AirportAWDL.cpp',
         'AirportItlwm/AirportAWDLLegacy.cpp']   # AirDrop on Ventura; empty on the older V1 targets
# The upstream V1 sources keep upstream's warning level; the Ventura AirDrop file is this project's own.
V1_UPSTREAM=[n for n in V1_ONLY if n!='AirportItlwm/AirportAWDLLegacy.cpp']
# net80211 files this project wrote (not inherited from OpenBSD): they get the project's warnings.
OWN_NET80211=['ieee80211_suiteb.c']
ITLWM_ONLY=['itlwm/itlwm.cpp','itlwm/ItlNetworkUserClient.cpp','itlwm/pm.cpp']
# Warnings for AirportItlwm/ sources. The disabled ones only fire in Apple's private headers.
PROJECT_WARNINGS=['-Wall','-Wextra','-Wsign-compare','-Wuninitialized','-Wsometimes-uninitialized','-Werror=sign-compare','-Werror=uninitialized','-Werror=sometimes-uninitialized',
    '-Wno-unused-parameter','-Wno-inconsistent-missing-override','-Wno-invalid-offsetof','-Wno-missing-field-initializers','-Wno-c99-designator',
    '-Wno-gnu-variable-sized-type-not-at-end','-Wno-mismatched-tags','-Wno-macro-redefined','-Wno-unused-function','-Wno-shadow','-Wno-ignored-qualifiers',
    # A header turns on the conversion warnings; they were reviewed for 0.5.0 and are noise (truncation into Apple's fixed-width fields).
    '-Wno-sign-conversion','-Wno-implicit-int-conversion','-Wno-implicit-int-conversion-on-negation','-Wno-shorten-64-to-32']
def sources(v1=False,itlwm=False):
    # The kext's translation units, in link order. Taken from the AirportItlwm-Tahoe target this was forked from.
    names=[l.strip() for l in (R/'tools/sources.txt').read_text().splitlines() if l.strip() and not l.startswith('#')]
    if v1:
        assert set(V2_ONLY)<=set(names),'sources.txt lost a V2 source'
        names=[n for n in names if n not in V2_ONLY]+V1_ONLY
    if itlwm:
        # No IO80211 controller at all. The AWDL build guard stays: the HAL asks it whether AirDrop may start.
        names=[n for n in names if not n.startswith('AirportItlwm/') or n=='AirportItlwm/AWDLBuildGuard.cpp']+ITLWM_ONLY
    missing=[n for n in names if not (R/n).exists() and n!='include/FwBinary.cpp']
    if missing:sys.exit(f'missing {missing}')
    return [R/n for n in names]
FW_DIR=R/'itlwm/firmware'
FAMILIES={'iwx':'iwlwifi-*','iwm':'iwm-*','iwn':'iwn-*'}   # every card of one driver family
def card_firmware():
    # Card name -> every firmware file the driver may load for it, read from the driver's own tables, so a card the
    # driver gains is here too. iwx (AX2xx, 9560 class): the name each iwl_dev_info_table entry logs (its own, else its
    # cfg's) and the cfg's file, plus the cfgs the Qu C0/QuZ fix-ups switch to. iwm (7260 to 9560): the card in each
    # PCI_PRODUCT_INTEL_WL_<card>_n case and the file that case sets. iwn picks its file from a hardware register,
    # not the card's name: those cards are the iwn family only.
    iwx=re.sub(r'//[^\n]*','',(R/'itlwm/hal_iwx/ItlIwx.cpp').read_text())
    cfgs={}
    for m in re.finditer(r'const struct iwl_cfg (\w+) = \{(.*?)\n\};',iwx,re.S):
        n=re.search(r'\.name = "([^"]*)"',m.group(2));f=re.search(r'\.fwname = "([^"]*)"',m.group(2))
        cfgs[m.group(1)]=(n and n.group(1),f and f.group(1))
    labels=dict(re.findall(r'const char (\w+)\[\] =\s*"([^"]*)";',iwx))
    switch={}
    for a,b in re.findall(r'if \(sc->sc_cfg == &(\w+)\)\s*sc->sc_cfg = &(\w+);',iwx):switch.setdefault(a,[]).append(b)
    t=iwx[iwx.index('iwl_dev_info_table[] = {'):];t=t[:t.index('\n};')]
    entries=[[x.strip() for x in m.group(1).split(',')] for m in re.finditer(r'\bIWL_DEV_INFO\(([^;]*?)\)\s*,',t)]
    entries=[(e[2],e[3]) for e in entries]+[(e[-2],e[-1]) for e in (
        [x.strip() for x in m.group(1).split(',')] for m in re.finditer(r'\b_IWL_DEV_INFO\(([^;]*?)\)\s*,',t,re.S))]
    cards={}
    for cfg,label in entries:
        assert cfg in cfgs and (label=='NULL' or label in labels),f'ItlIwx.cpp: card table entry {cfg}, {label} not understood'
        name=labels[label] if label!='NULL' else cfgs[cfg][0]
        for card in re.findall(r'\b(AX\d{3,4}[a-z]?|\d{4}[a-z]?)\b',name or ''):
            cards.setdefault(card,set()).update(cfgs[c][1] for c in [cfg]+switch.get(cfg,[]) if cfgs[c][1])
    assert len(entries)>100 and {'AX200','AX201','AX210','AX211','9560'}<=set(cards),'ItlIwx.cpp: card table not found'
    pending=[]
    for line in (R/'itlwm/hal_iwm/mac80211.cpp').read_text().splitlines():
        m=re.match(r'\s*case PCI_PRODUCT_INTEL_WL_(\d{4})_\d+:',line);f=re.search(r'sc->sc_fwname = "([^"]+)"',line)
        if m:pending.append(m.group(1))
        elif f:
            for card in pending:cards.setdefault(card,set()).add(f.group(1))
        elif re.match(r'\s*break;',line):pending=[]
    assert {'7260','8265','9260'}<=set(cards),'hal_iwm/mac80211.cpp: card switch not found'
    return {k:sorted(v) for k,v in cards.items()}
def with_pnvm(files,names):
    # The driver loads an AX210/AX211's PNVM by the ucode's name without its API version (ItlIwx.cpp cuts it at the
    # last '-'): iwlwifi-so-a0-gf-a0-68.ucode needs iwlwifi-so-a0-gf-a0.pnvm.
    return sorted(set(files)|{n.rsplit('-',1)[0]+'.pnvm' for n in files if n.endswith('.ucode')}&set(names))
def list_firmware():
    names={p.name for p in FW_DIR.iterdir() if p.is_file()}
    size=lambda fs:sum(len(zlib.compress((FW_DIR/f).read_bytes())) for f in fs)/1e6
    for card,files in sorted(card_firmware().items(),key=lambda kv:(not kv[0].startswith('AX'),kv[0])):
        have=with_pnvm([f for f in files if f in names],names)
        print(f'{card:9} {size(have):4.1f} MB  '+(', '.join(have) if have else 'none of its firmware is in itlwm/firmware'))
    for fam,pat in FAMILIES.items():
        print(f'{fam:9} {size(fnmatch.filter(sorted(names),pat)):4.1f} MB  every {fam} card ({pat})')
def select_firmware(patterns):
    # --firmware: card names (any case), driver families, or firmware file names and patterns, sorted into the files to
    # embed. Anything that picks no file stops the build: a typo, or a card whose firmware this tree doesn't have.
    names=sorted(p.name for p in FW_DIR.iterdir() if p.is_file() and not p.name.startswith('.'))
    pats=[x.strip() for p in patterns for x in p.split(',') if x.strip()]
    if not pats:sys.exit('--firmware: no card, file name or pattern given')
    cards=None;pick=set()
    for pat in pats:
        if pat.lower() in FAMILIES:m=fnmatch.filter(names,FAMILIES[pat.lower()])
        elif any(c in pat for c in '*?[') or pat.startswith(('iwlwifi-','iwm-','iwn-')):m=fnmatch.filter(names,pat)
        else:
            cards=cards or {k.lower():(k,v) for k,v in card_firmware().items()}
            if pat.lower() not in cards:sys.exit(f'--firmware {pat}: no card or firmware file by that name (--firmware list shows them)')
            card,files=cards[pat.lower()];m=[f for f in files if f in names]
            if not m:sys.exit(f'--firmware {pat}: none of the {card}\'s firmware ({", ".join(files)}) is in itlwm/firmware')
        if not m:sys.exit(f'--firmware {pat}: matches nothing in itlwm/firmware')
        pick|=set(m)
    return with_pnvm(pick,names)
def firmware_source(pick,obj):
    # The firmware table of a --firmware build, made by the same script from a folder of links to the chosen files.
    # The folder is named after the choice, so a build with another choice never reuses it; the table is made anew
    # each time, in case a firmware file changed.
    d=obj/('fw-'+hashlib.sha1('\n'.join(pick).encode()).hexdigest()[:10]);files=d/'files';files.mkdir(parents=True,exist_ok=True)
    for n in pick:
        if not (files/n).is_symlink():os.symlink(FW_DIR/n,files/n)
    cpp=d/'FwBinary.cpp'
    subprocess.run([sys.executable,R/'scripts/zlib_compress_fw.py',cpp,str(files)+'/'],check=True)
    return cpp
def main():
    a=argparse.ArgumentParser();a.add_argument('--out',type=Path,default=R/'build');a.add_argument('-j',type=int,default=8)
    a.add_argument('--target',choices=sorted(TARGETS),default='tahoe')
    a.add_argument('--firmware',action='append',default=[],metavar='CARD',help='embed only these cards\' firmware (see above)')
    a=a.parse_args();T=TARGETS[a.target]
    if [x.strip().lower() for x in a.firmware]==['list']:list_firmware();return
    out=a.out;obj=out/'obj';obj.mkdir(parents=True,exist_ok=True)
    name=T.get('name',NAME);ident=T.get('id',ID);itlwm=T.get('kind')=='itlwm'
    fw=R/'include/FwBinary.cpp';pick=select_firmware(a.firmware) if a.firmware else None
    if pick:fw_src=firmware_source(pick,obj)
    elif not fw.exists():subprocess.run([sys.executable,R/'scripts/zlib_compress_fw.py',fw,str(FW_DIR)+'/'],check=True)
    sdk=R/'MacKernelSDK'
    dirs=sorted({p.parent for p in R.rglob('*.h') if 'MacKernelSDK' not in p.parts and 'build' not in p.parts and not set(T['skip'])&set(p.parts)})
    info=obj/'_info.cpp'
    info.write_text(f'''#include <mach/mach_types.h>
#include <mach/kmod.h>
extern "C" {{
extern kern_return_t _start(kmod_info_t *,void *);
extern kern_return_t _stop(kmod_info_t *,void *);
KMOD_EXPLICIT_DECL({ident},"{VER}",_start,_stop)
__attribute__((visibility("hidden"))) kmod_start_func_t *_realmain=0;
__attribute__((visibility("hidden"))) kmod_stop_func_t *_antimain=0;
__attribute__((visibility("hidden"))) int _kext_apple_cc=__APPLE_CC__;
}}
''')
    base=['xcrun','clang','-arch','x86_64','-O1','-g0','-mmacosx-version-min='+T.get('min','10.15'),'-mkernel','-nostdinc','-fno-builtin','-fno-common','-DKERNEL','-DKERNEL_PRIVATE','-DDRIVER_PRIVATE','-DAPPLE','-DNeXT',
      *([] if itlwm else ['-D__IO80211_TARGET='+T['io80211'],'-DAIRPORT']),*(['-DAIRPORT_WCL','-DAIRPORT_VTD'] if T.get('wcl',True) else []),'-D__PRIVATE_SPI__',
      # V1 targets use Apple's supplicant and the IO80211Controller headers, as in the Xcode project.
      *([] if itlwm else ['-DUSE_APPLE_SUPPLICANT'] if T.get('v1') else ['-DIO80211FAMILY_V2']),'-DIEEE80211_STA_ONLY','-DITLWM_VERSION="'+VER+'"','-DGIT_COMMIT="_awdl"',
      '-DITL_FORBIDDEN_BUILD="'+T['marker']+'"','-ftrivial-auto-var-init=zero','-fstack-protector-strong','-w','-include',str(R/'itlwm/PrivateSPI.pch'),'-I'+str(sdk/'Headers')]
    for d in ('itl80211/openbsd','itl80211','include'):base+=['-isystem',str(R/d)]
    for d in dirs:base+=['-iquote',str(d)]
    def compile(src):
        o=obj/(src.stem+'-'+hashlib.sha1(str(src).encode()).hexdigest()[:6]+'.o')
        # Header changes can alter the private IOKit class layout across source
        # files. Recompile every object until dependency tracking is available.
        extra=['-x','c++','-std=gnu++14','-fapple-kext','-fno-exceptions','-fno-rtti','-Wno-deprecated-register'] # GCC_INPUT_FILETYPE=sourcecode.cpp.cpp
        # The inherited driver stays at -w. This project's own files get warnings, and
        # the two classes that hide memory bugs (sign mixing, uninitialised reads) fail the build.
        # The V1 controller is upstream itlwm's code as it is, so it keeps upstream's warning level.
        if (src.is_relative_to(R/'AirportItlwm') and str(src.relative_to(R)) not in V1_UPSTREAM) or src.name in OWN_NET80211:extra+=PROJECT_WARNINGS
        cmd=base+extra
        if PROJECT_WARNINGS[0] in extra:cmd=[x for x in cmd if x!='-w']
        r=subprocess.run(cmd+['-c',str(src),'-o',str(o)],capture_output=True,text=True)
        if not r.returncode and r.stderr.strip():print(f'--- warnings in {src.relative_to(R)}\n{r.stderr[-3000:]}')
        if r.returncode:print(f'--- {src}\n{r.stderr[-3000:]}');raise SystemExit(1)
        return o
    src=[s for s in sources(T.get('v1',False),itlwm) if T.get('wcl',True) or s.parent.name!='WCL']+[info]
    if pick:
        assert src.count(fw)==1,'sources.txt lost include/FwBinary.cpp'
        src[src.index(fw)]=fw_src
    with concurrent.futures.ThreadPoolExecutor(a.j) as e:objs=list(e.map(compile,src))
    kext=out/(name+'.kext')/'Contents';(kext/'MacOS').mkdir(parents=True,exist_ok=True)
    exe=kext/'MacOS'/name
    subprocess.run(['xcrun','clang++','-arch','x86_64','-mmacosx-version-min='+T.get('min','10.15'),'-nostdlib','-Xlinker','-kext','-Xlinker','-no_fixup_chains','-lkmodc++','-lkmod','-lcc_kext','-L'+str(sdk/'Library/x86_64'),'-o',exe,*objs],check=True)
    # A kext links with undefined symbols (the kernel binds them at load), so a method declared and never defined
    # in this target links too and leaves its vtable slot pointing nowhere (#114: Sonoma 0.7.0-alpha.4 panicked
    # at boot). Fail on any undefined symbol of a class this kext defines.
    defined=subprocess.run(['nm','-m',exe],capture_output=True,text=True,check=True).stdout
    own={m.group(1) for m in re.finditer(r'\(__DATA,__const\) (?:non-)?external __ZTV(\d+[A-Za-z_]\w*)$',defined,re.M)}
    undefined=subprocess.run(['nm','-u',exe],capture_output=True,text=True,check=True).stdout.split()
    missing=[u for u in undefined if any(u.startswith(('__ZN'+c,'__ZNK'+c)) for c in own)]
    if missing:print('--- undefined methods of this kext\'s own classes:\n'+'\n'.join(missing));raise SystemExit(1)
    p=plistlib.loads((R/T.get('plist','AirportItlwm/WCL/Info.plist')).read_bytes())
    def sub(v):
        if isinstance(v,dict):return {k:sub(x) for k,x in v.items()}
        if isinstance(v,str):
            return v.replace('$(PRODUCT_NAME)',name).replace('$(PRODUCT_BUNDLE_IDENTIFIER)',ident).replace('$(MODULE_VERSION)',VER).replace('$(EXECUTABLE_NAME)',name).replace('$(PRODUCT_BUNDLE_PACKAGE_TYPE)','KEXT').replace('$(DEVELOPMENT_LANGUAGE)','en')
        return v
    p=sub(p)
    if pick:p['ITLEmbeddedFirmware']=pick
    (kext/'Info.plist').write_bytes(plistlib.dumps(p))
    print('built',a.target,exe,exe.stat().st_size,hashlib.sha256(exe.read_bytes()).hexdigest()[:16])
    if pick:print('firmware:',', '.join(pick),'(only these cards)')
if __name__=='__main__':main()
