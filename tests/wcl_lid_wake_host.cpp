// Interleave OS radio requests, power transitions, and genuine WCL availability reports.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <vector>
#define AIRPORT_WCL 1
#define XYLog(...) (void)0
#define IOLog(...) (void)0
#define OSDynamicCast(t, obj) dynamic_cast<t *>(obj)
using IOReturn = int;
using AbsoluteTime = uint64_t;
enum { IFF_UP=1, IFF_RUNNING=2, kPowerStateOff=0, kPowerStateOn=1, kIOReturnSuccess=0,
       kIOReturnError=5, THREAD_UNINT=0, THREAD_AWAKENED=0, THREAD_TIMED_OUT=1, kMillisecondScale=1000000 };
const char *kRootDomainSleepReasonKey="reason", *kIOPMClamshellSleepKey="Clamshell Sleep", *kAppleClamshellStateKey="lid";
struct OSObject { virtual ~OSObject() = default; unsigned refs=1; void release() { assert(refs>1); --refs; } };
struct OSString : OSObject {
    std::string value="Clamshell Sleep"; bool isEqualTo(const char *s) const { return value==s; }
};
OSObject openLid, closedLid; OSObject *kOSBooleanFalse=&openLid;
struct IOService {
    OSString reason; OSObject *lid=&openLid; OSObject *why=&reason;
    OSObject *copyProperty(const char *k) { auto *p=std::strcmp(k,"reason")==0?why:lid; if(p) ++p->refs; return p; }
    static IOService *getPMRootDomain();
} root;
IOService *domain=&root;
IOService *IOService::getPMRootDomain() { return domain; }
void clock_interval_to_deadline(unsigned t,unsigned scale,uint64_t *out) {
    assert(t==1000 && scale==kMillisecondScale); *out=3456789; }
struct apple80211_power_data { int num_radios=1; unsigned power_state[4]={}; };
struct Hal {
    struct { struct { unsigned if_flags=IFF_UP|IFF_RUNNING; } ac_if; } ic_ac;
    bool ic_wcl_mac_reconfig=false; Hal *get80211Controller() { return this; }
};
void net80211_ifstats(Hal *) {}
struct Gate {
    int waits=0,signals=0; bool inside=true; std::function<int()> atSleep=[] { return THREAD_TIMED_OUT; };
    int commandSleep(void *,AbsoluteTime deadline,unsigned mode) {
        assert(inside && deadline==3456789 && mode==THREAD_UNINT && ++waits<=3); return atSleep(); }
    void commandWakeup(void *) { ++signals; }
    bool inGate() const { return inside; }
};
struct AirportItlwm {
    bool lidWakeEnabled=true,lidRadioWasUp=false,lidFirmwareReady=false,lidWakeWaiting=false;
    bool enableAwaitingPowerOn=false,stopping=false; uint32_t radioOffGeneration=0,sleepRadioGeneration=0,enableDeferrals=0;
    unsigned power_state=1,pmPowerState=kPowerStateOn;
    Hal hal; Hal *fHalService=&hal; void *bsdInterface=this,*watchdogTimer=this; Gate gate;
    AirportItlwm *pmPolicyMaker=this; bool fail=false; std::function<void()> onStart=[]{};
    std::vector<std::string> seq; std::string status;
    bool isInactive() const { return stopping; } Gate *getCommandGate() { return &gate; } Gate *getWorkQueue() { return &gate; }
    void setProperty(const char *,const char *s) { status=s; }
    void setProperty(const char *,uint32_t,unsigned) {}
    void acknowledgeSetPowerState() { seq.emplace_back("ack"); }
    void changePowerStateToPriv(unsigned) {}
    void disableAdapter(void *) { hal.ic_ac.ac_if.if_flags=0; lidWakeAvailability(false); }
    IOReturn enableAdapter(void *) {
        seq.emplace_back("enable"); if(fail) return kIOReturnError;
        hal.ic_ac.ac_if.if_flags|=IFF_UP; onStart(); return kIOReturnSuccess; }
    void delivery(bool ready) { seq.emplace_back(ready?"ready":"stopped");lidWakeAvailability(ready); }
    void off() { apple80211_power_data arg; setPOWER(nullptr,&arg); }
    void sleep() { setPowerStateOff();seq.clear(); }
    void wake() { setPowerStateOn(); assert(!lidWakeWaiting); }
    void setPowerStateOn(); void setPowerStateOff(); void restoreLidRadio(); void lidWakeAvailability(bool);
    void enableAdapterWhenPowered(); IOReturn setPOWER(OSObject *,apple80211_power_data *);
};
#include "wake.inc"
int main() {
    using Seq=std::vector<std::string>;
    { AirportItlwm a;a.sleep(); a.gate.atSleep=[&]{a.delivery(true);return THREAD_AWAKENED;};a.wake();
      assert((a.seq==Seq{"enable","ready","ack"}) && a.gate.signals==1 && a.status=="ready before PM ack"); }
    { AirportItlwm a;a.sleep();a.enableAdapterWhenPowered();assert(a.enableDeferrals==1);
      a.onStart=[&]{a.delivery(true);};a.wake();assert((a.seq==Seq{"enable","ready","ack"}) && !a.gate.waits); }
    { AirportItlwm a;a.sleep();a.wake();a.delivery(true);
      assert((a.seq==Seq{"enable","ack","ready"}) && a.gate.waits==1 && a.status=="no ready event before PM ack"); }
    { AirportItlwm a;a.sleep();a.gate.atSleep=[&]{if(a.gate.waits==2)a.delivery(true);return THREAD_AWAKENED;};
      a.wake();assert((a.seq==Seq{"enable","ready","ack"}) && a.gate.waits==2); }
    { AirportItlwm a;a.sleep();a.gate.atSleep=[&]{a.delivery(false);return THREAD_AWAKENED;};a.wake();
      assert((a.seq==Seq{"enable","stopped","ack"}) && !a.lidFirmwareReady); }
    { AirportItlwm a;a.sleep();a.off();a.wake();assert(a.seq==Seq{"ack"} && !a.power_state); }
    { AirportItlwm a;a.sleep();a.off();apple80211_power_data on;on.power_state[0]=1;a.setPOWER(nullptr,&on);a.wake();
      assert((a.seq==Seq{"ack","enable"}) && !a.gate.waits); }
    { AirportItlwm a;a.sleep();a.gate.atSleep=[&]{a.off();return THREAD_AWAKENED;};a.wake();
      assert((a.seq==Seq{"enable","ack"}) && !a.power_state && !(a.hal.ic_ac.ac_if.if_flags & IFF_UP)); }
    { AirportItlwm a;a.sleep();a.fail=true;a.enableAdapterWhenPowered();a.wake();
      assert((a.seq==Seq{"enable","ack","enable"}) && !a.gate.waits && a.status=="start failed"); }
    { AirportItlwm a;a.sleep();a.lidFirmwareReady=true;a.wake();assert(a.seq==Seq{"ack"} && !a.gate.waits); }
    { AirportItlwm a;a.wake();assert(a.seq==Seq{"ack"}); } // cold boot
    { AirportItlwm a;a.hal.ic_ac.ac_if.if_flags=0;a.sleep();a.wake();assert(a.seq==Seq{"ack"}); }
    { AirportItlwm a;a.sleep();a.gate.inside=false;a.wake();assert(a.seq==Seq{"ack"}); }
    { AirportItlwm a;a.sleep();a.stopping=true;a.wake();assert(a.seq==Seq{"ack"}); }
    { AirportItlwm a;a.lidWakeEnabled=false;a.sleep();a.enableAdapterWhenPowered();a.wake();
      assert((a.seq==Seq{"ack","enable"}) && a.status.empty()); }
    { AirportItlwm a;a.lidWakeEnabled=false;a.sleep();a.wake();assert(a.seq==Seq{"ack"}); }
    for (auto *lid : {&closedLid,(OSObject *)nullptr}) {
        root.lid=lid;AirportItlwm a;a.sleep();a.wake();assert(a.seq==Seq{"ack"}); }
    root.lid=&closedLid;
    { AirportItlwm a;a.sleep();a.enableAdapterWhenPowered();a.wake();assert((a.seq==Seq{"ack","enable"})); }
    root.lid=&openLid;root.reason.value="Idle Sleep";
    { AirportItlwm a;a.sleep();a.wake();assert(a.seq==Seq{"ack"}); }
    root.reason.value="Clamshell Sleep";root.why=nullptr;
    { AirportItlwm a;a.sleep();a.wake();assert(a.seq==Seq{"ack"}); }
    root.why=&root.reason;domain=nullptr;
    { AirportItlwm a;a.sleep();a.wake();assert(a.seq==Seq{"ack"}); }
    assert(openLid.refs==1 && closedLid.refs==1 && root.reason.refs==1);
    std::puts("WCL lid wake: native fallback, cancellation, deadline and delivery order passed");
}
