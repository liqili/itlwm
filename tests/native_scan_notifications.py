"""Exercise the actual non-WCL completion dispatch with malformed and stale firmware events."""
from pathlib import Path
import subprocess,tempfile
root=Path(__file__).resolve().parents[1]
source=(root/'itlwm/hal_iwx/ItlIwx.cpp').read_text()
blocks=[]
for marker in ('case IWX_SCAN_COMPLETE_UMAC:', 'case IWX_SCAN_ITERATION_COMPLETE_UMAC:'):
    start=source.index('#ifndef AIRPORT_WCL',source.index(marker))+len('#ifndef AIRPORT_WCL')
    blocks.append(source[start:source.index('#endif',start)])
program=r'''
#include <ItlNativeScan.hpp>
#include <cassert>
#include <cstdio>
#include <cerrno>
using ItlNativeScan::State;
enum { IWX_SCAN_OFFLOAD_COMPLETED=1,IWX_FLAG_SCANNING=1,IWX_FLAG_BGSCAN=2,IEEE80211_F_BGSCAN=4 };
struct Sc { struct { unsigned ic_flags=0; } sc_ic; unsigned sc_flags=0;
    int ns_nstate=0,ns_arg=0; void *sc_nswq=nullptr; int newstate_task=0; };
struct Notif { uint32_t uid; unsigned status; };
struct Gate { void commandWakeup(void *) {} };
static uint32_t le32toh(uint32_t v) { return v; }
#define IWX_NOTIF_FITS(p,t) (p)
class Driver {
public:
    State nativeScan={}; Sc com; Gate gate;
    bool nativeDeferredState=false,awdlBackgroundScanActive=false,awdlCountryDiscovery=false,awdlCountryScanDone=false;
    int nativeNextState=0,nativeNextArg=0,queued=0;
    Gate *getMainCommandGate(){ return &gate; }
    void iwx_add_task(Sc *,void *,int *){ ++queued; }
    void complete(bool pkt, Notif *notif){ Sc *sc=&com; do {
// COMPLETE_BLOCK
    } while(false); }
    bool iteration(bool pkt, Notif *notif){ Sc *sc=&com; do {
// ITERATION_BLOCK
        return true;
    } while(false); return false; }
};
int main(){
    ItlNativeScan::Request r={}; Driver d;
    const uint32_t uid=d.nativeScan.begin(r); d.nativeScan.submitted=true;
    d.com.sc_flags=IWX_FLAG_SCANNING;
    Notif n{uid,1}; d.complete(false,&n); assert(d.nativeScan.pending);
    n.uid=uid+256; d.complete(true,&n); assert(d.nativeScan.pending);
    n.uid=0; d.complete(true,&n); assert(d.nativeScan.pending && d.com.sc_flags==IWX_FLAG_SCANNING);
    n.uid=uid; assert(!d.iteration(true,&n) && d.nativeScan.pending);
    d.complete(true,&n); assert(!d.nativeScan.pending && !d.nativeScan.submitted && d.com.sc_flags==0 && !d.nativeScan.result);
    d.nativeScan.begin(r); d.nativeScan.submitted=true;
    d.complete(true,&n); assert(d.nativeScan.pending); // prior transaction must not complete this one
    n.uid=d.nativeScan.uid; d.nativeScan.cancel(ETIMEDOUT);
    d.nativeDeferredState=true; d.nativeNextState=9; d.nativeNextArg=17;
    d.complete(true,&n);
    assert(!d.nativeScan.draining && !d.nativeDeferredState && d.queued==1 && d.com.ns_nstate==9 && d.com.ns_arg==17);
    d.complete(true,&n); assert(d.queued==1); // duplicate terminal event
    d.nativeScan.begin(r); d.nativeScan.submitted=false;
    d.nativeNormalScanInFlight=true;
    n.uid=0; d.com.sc_flags=IWX_FLAG_SCANNING;
    d.complete(true,&n); assert(!d.nativeNormalScanInFlight && d.nativeScan.pending && d.com.sc_flags==0);
    std::puts("native scan dispatch: malformed, iteration, stale UID, cancellation/deferred join, normal-scan handover: passed");
}
'''.replace('// COMPLETE_BLOCK',blocks[0]).replace('// ITERATION_BLOCK',blocks[1])
# The completion block updates this persistent flag as well.
program=program.replace('State nativeScan={}; Sc com; Gate gate;','State nativeScan={}; Sc com; Gate gate; bool nativeNormalScanInFlight=false;')
with tempfile.TemporaryDirectory(prefix='native-scan-notify-') as directory:
    p=Path(directory);(p/'test.cpp').write_text(program)
    subprocess.run(['xcrun','clang++','-std=c++14','-I'+str(root/'include'),'-fsanitize=address,undefined',str(p/'test.cpp'),'-o',str(p/'test')],check=True)
    subprocess.run([str(p/'test')],check=True)
