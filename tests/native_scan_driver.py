"""Run the production native scan entry/submission/poll methods with a mock firmware engine."""
from pathlib import Path
import subprocess, tempfile, re
root = Path(__file__).resolve().parents[1]
source = (root / 'itlwm/hal_iwx/ItlIwx.cpp').read_text()
bodies = []
for signature in ('IOReturn ItlIwx::startNativeScan(', 'int ItlIwx::submitNativeScan(', 'IOReturn ItlIwx::pollNativeScan('):
    start = source.index(signature)
    bodies.append(source[start:source.index('\n}\n', start) + 3])
program = r'''
#include <ItlNativeScan.hpp>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <functional>
using IOReturn = int;
struct OSObject {};
enum { kIOReturnSuccess, kIOReturnUnsupported, kIOReturnNotReady, kIOReturnBusy, kIOReturnError, kIOReturnAborted };
enum { IWX_FLAG_SCANNING = 1, IWX_FLAG_BGSCAN = 2, IWX_FLAG_SHUTDOWN = 4, IFF_RUNNING = 1,
       IEEE80211_S_INIT, IEEE80211_S_SCAN, IEEE80211_S_AUTH, IEEE80211_S_ASSOC, IEEE80211_S_RUN,
       IEEE80211_CHAN_MAX = 255, IWX_LONG_GROUP = 1, IWX_SCAN_ABORT_UMAC = 2 };
struct Channel { int ic_flags; };
struct Interface { int if_flags; };
struct ieee80211com { int ic_state; Interface ic_if; Channel ic_channels[256]; };
struct iwx_softc { ieee80211com sc_ic; int sc_flags; int sc_generation; };
struct iwx_umac_scan_abort { uint32_t uid, flags; };
static uint32_t htole32(uint32_t v) { return v; }
static int IWX_WIDE_ID(int a, int b) { return a + b; }
struct Loop { bool inGate() { return true; } };
struct Gate {
    IOReturn runAction(IOReturn (*f)(OSObject *, void *, void *, void *, void *), void *a, void *b) {
        return f(nullptr, a, b, nullptr, nullptr);
    }
};
class ItlIwx {
public:
    iwx_softc com = {};
    ItlNativeScan::State nativeScan = {};
    bool nativeScanSubmitting = false, nativeNormalScanInFlight = false, dmaDetaching = false;
    bool stopped = false;
    int starts = 0, background = -1, error = 0, aborts = 0;
    uint32_t abortedUid = 0;
    std::function<void()> duringSend;
    Loop loop; Gate gate;
    Loop *getMainWorkLoop() { return &loop; }
    Gate *getMainCommandGate() { return &gate; }
    bool isShutDown() { return stopped; }
    IOReturn startNativeScan(const ItlNativeScan::Request &);
    IOReturn pollNativeScan(bool);
    int submitNativeScan();
    int iwx_umac_scan_owned(iwx_softc *, int bg, bool own) {
        assert(own && nativeScanSubmitting && nativeScan.submitted);
        ++starts; background = bg;
        if (duringSend) duringSend();
        return error;
    }
    int iwx_send_cmd_pdu(iwx_softc *, int, int, size_t size, void *p) {
        assert(size == sizeof(iwx_umac_scan_abort));
        ++aborts; abortedUid = static_cast<iwx_umac_scan_abort *>(p)->uid;
        return 0;
    }
    ItlIwx() {
        com.sc_ic.ic_state = IEEE80211_S_SCAN;
        com.sc_ic.ic_if.if_flags = IFF_RUNNING;
        com.sc_ic.ic_channels[6].ic_flags = 1;
    }
};
''' + '\n'.join(bodies) + r'''
int main() {
    ItlNativeScan::Request req = {}; req.active = true; req.count = 1;
    req.ssids[0].length = 3; req.ssids[0].bytes[0] = 'a'; req.ssids[0].bytes[2] = 'b';
    ItlIwx unassociated;
    assert(unassociated.startNativeScan(req) == kIOReturnSuccess && unassociated.starts == 1);
    assert(unassociated.background == 0 && unassociated.nativeScan.request.ssids[0].bytes[1] == 0);
    assert(unassociated.startNativeScan(req) == kIOReturnBusy);
    assert(unassociated.pollNativeScan(false) == kIOReturnBusy);
    const uint32_t first = unassociated.nativeScan.uid;
    assert(unassociated.pollNativeScan(true) == kIOReturnAborted);
    assert(unassociated.aborts == 1 && unassociated.abortedUid == first);
    assert(unassociated.startNativeScan(req) == kIOReturnBusy); // terminal event still outstanding
    unassociated.nativeScan.reset(1); unassociated.com.sc_flags = 0;
    assert(unassociated.startNativeScan(req) == kIOReturnSuccess && !unassociated.nativeScan.owns(first));
    ItlIwx associated; associated.com.sc_ic.ic_state = IEEE80211_S_RUN;
    assert(associated.startNativeScan(req) == kIOReturnSuccess && associated.background == 1);
    ItlIwx queued; queued.nativeNormalScanInFlight = true;
    assert(queued.startNativeScan(req) == kIOReturnSuccess && queued.starts == 0);
    assert(queued.pollNativeScan(false) == kIOReturnBusy && queued.starts == 0);
    queued.nativeNormalScanInFlight = false;
    assert(queued.pollNativeScan(false) == kIOReturnBusy && queued.starts == 1);
    ItlIwx timeout; timeout.nativeNormalScanInFlight = true;
    assert(timeout.startNativeScan(req) == kIOReturnSuccess);
    assert(timeout.pollNativeScan(true) == kIOReturnAborted && timeout.aborts == 0 && !timeout.nativeScan.busy());
    ItlIwx failed; failed.error = EIO;
    assert(failed.startNativeScan(req) == kIOReturnError && !failed.nativeScan.busy() && failed.com.sc_flags == 0);
    ItlIwx reset;
    reset.duringSend = [&] { ++reset.com.sc_generation; reset.nativeScan.reset(1); reset.nativeScanSubmitting = false; };
    assert(reset.startNativeScan(req) == kIOReturnError && !reset.nativeScan.busy());
    ItlIwx early;
    early.duringSend = [&] { early.nativeScan.finish(0); early.nativeScan.submitted = false; early.com.sc_flags = 0; };
    assert(early.startNativeScan(req) == kIOReturnSuccess && early.pollNativeScan(false) == kIOReturnSuccess);
    ItlIwx stopped; stopped.stopped = true;
    assert(stopped.startNativeScan(req) == kIOReturnNotReady && stopped.starts == 0);
    ItlIwx restricted; req.restricted = true; req.channels[149 / 8] = 1 << (149 % 8);
    assert(restricted.startNativeScan(req) == kIOReturnUnsupported);
    std::puts("production native scan: connected, unassociated, queue, early completion, failure, timeout, reset: passed (mock firmware)");
}
'''
# Regression: the native callback must pass the manager's full allocation, not
# sizeof the inherited 128-channel declaration. Compile its actual decode call.
callback = (root / 'ForbiddenItlwm/AirportItlwmSkywalkInterface.cpp').read_text()
call = re.search(r'ItlNativeScan::decode\(sd, [^\n]+?, scan\)', callback).group(0)
# Regression: an unrecognised request, or one that arrives during a directed
# scan, must keep the old cache path instead of failing macOS's scan.
req_body = callback[callback.index('setSCAN_REQ(struct apple80211_scan_data'):callback.index('void AirportItlwmSkywalkInterface::completeNativeScan')]
assert 'kIOReturnBusy' not in req_body, 'setSCAN_REQ must not refuse a scan during a directed scan'
assert re.search(r'decode\([^\n]*\)\)\n\s*scan = \{\};', req_body), 'decode failure must fall back to the cache path'
callback_fixture = r'''
struct LegacyScanPrefix { uint8_t bytes[0x648]; };
static bool decodeNativeCallback(const void *input, ItlNativeScan::Request &scan) {
    const auto *sd = static_cast<const LegacyScanPrefix *>(input);
    return CALLBACK_DECODE;
}
static void checkNativeCallbackBuffer() {
    uint8_t bytes[ItlNativeScan::NativeSize] = {};
    bytes[0] = 1; bytes[0x34] = 1;
    bytes[0x44] = 0x90; bytes[0x45] = 1; // 400 channels
    ItlNativeScan::Request scan = {};
    assert(decodeNativeCallback(bytes, scan));
}
'''.replace('CALLBACK_DECODE', call)
program = program.replace('int main() {', callback_fixture + '\nint main() {\n    checkNativeCallbackBuffer();')
with tempfile.TemporaryDirectory(prefix='native-scan-driver-') as directory:
    p = Path(directory)
    (p / 'test.cpp').write_text(program)
    subprocess.run(['xcrun', 'clang++', '-std=c++14', '-I' + str(root / 'include'),
                    '-fsanitize=address,undefined', str(p / 'test.cpp'), '-o', str(p / 'test')], check=True)
    subprocess.run([str(p / 'test')], check=True)
