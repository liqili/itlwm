// Drives Ventura's awdl0 (AirportAWDLLegacy.cpp, compiled unchanged) as macOS and the HAL would, against the model
// in kernel_model.hpp. Run by tests/awdl_legacy_sim.py, one scenario per process: the driver reads its boot
// arguments once.
#include "AirportItlwm.hpp"
#include "AirportAWDLLegacy.hpp"
#include <AWDLFrameParser.hpp>
#include <AWDLDataFrame.hpp>
#include <AWDLPeerProbe.hpp>
#include <AWDLElection.hpp>

#define CHECK ITL_CHECK

extern IO80211WorkLoop *_fWorkloop;   // the controller's (controller.cpp)

// ---- The model's state.
namespace Model {
std::vector<std::string> bootArgs;
uint64_t nowNS = 5000000000ULL;
int failMallocAfter = -1, failMbufAfter = -1, failLockAfter = -1;
std::map<void *, size_t> allocations;
unsigned lockAllocations;
std::set<mbuf_t> liveMbufs, freedMbufs;
std::set<IOTimerEventSource *> liveTimers;
IOWorkLoop *timerLoop;
}

// The "kernel" memory the peer manager's buffers come from.
alignas(16) static uint8_t gArena[1 << 16];
static size_t gArenaUsed;
bool itlModelKernelAddress(uintptr_t address)
{
    return address >= uintptr_t(gArena) && address < uintptr_t(gArena + sizeof(gArena));
}
static uint8_t *kernelCopy(const void *bytes, size_t length)
{
    gArenaUsed = (gArenaUsed + 15) & ~size_t(15);
    CHECK(gArenaUsed + length <= sizeof(gArena));
    uint8_t *p = gArena + gArenaUsed;
    if (bytes)
        memcpy(p, bytes, length);
    gArenaUsed += length;
    return p;
}

// ---- The HAL's side of the glue (ItlIwx.cpp), as plain switches.
namespace Hal {
bool allowed = true, verified = true, forced = false;
bool clock = false, execPlan = false;
uint8_t execSlots[16];
unsigned fixedChannel = 149, channelClass = 0;
bool awStart = true, awEnd = true;
uint64_t awNextUS = 100000;
unsigned frameDumps, awStartCalls;
unsigned cacheChanges;   // itlAWDLPeerCacheChanged calls: the requests awdl0 accepted
uint32_t cacheLastOp;
uint8_t cacheLastPeer[6];
}
void itlAWDLPeerCacheChanged(uint32_t opcode, const uint8_t *mac)
{
    CHECK(mac);
    ++Hal::cacheChanges;
    Hal::cacheLastOp = opcode;
    memcpy(Hal::cacheLastPeer, mac, 6);
}
bool itlResFlag(const char *name, uint32_t)
{
    int dummy = 0;
    return PE_parse_boot_argn(name, &dummy, sizeof(dummy));
}
bool itlAWDLBuildAllowed() { return Hal::allowed; }
bool itlAWDLBuildVerified() { return Hal::verified; }
bool itlAWDLBuildForced() { return Hal::forced; }
const char *itlAWDLBuildStatus() { return Hal::verified ? "verified" : Hal::allowed ? "allowed" : "blocked"; }
bool itlAWDLExecPlan(uint8_t *out)
{
    if (Hal::execPlan)
        memcpy(out, Hal::execSlots, 16);
    return Hal::execPlan;
}
bool itlAWDLClockState(ItlAWDL::ElectionAdvert *, ItlAWDL::Clock *) { return Hal::clock; }
unsigned itlAWDLFixedChannel() { return Hal::fixedChannel; }
unsigned itlAWDLChannelClass() { return Hal::channelClass; }
void itlAWDLFrameDumpTx(const uint8_t *frame, size_t length, uint64_t)
{
    CHECK(frame && length >= 24);
    ++Hal::frameDumps;
}
volatile uint32_t itlAWDLAwStartFollowing;   // set by the HAL's itlAWDLAwStart: 1 when it synced to a peer
bool itlAWDLAwStart(uint8_t *out36, uint64_t *nextInUS)
{
    ++Hal::awStartCalls;
    memset(out36, 0x41, 36);
    *nextInUS = Hal::awNextUS;
    return Hal::awStart;
}
bool itlAWDLAwEnd(uint8_t *out, size_t length)
{
    CHECK(length == 40);
    memset(out, 0x43, length);
    return Hal::awEnd;
}

// ---- What the driver gives the HAL (the glue ItlIwx.cpp declares) and the state it publishes.
IOReturn itlAWDLReceiveAction(IOEthernetController *, mbuf_t, size_t, uint32_t, int32_t);
void itlAWDLObserveData(IOEthernetController *, const uint8_t *, size_t);
IOReturn itlAWDLBuildSyncProbe(IOEthernetController *, mbuf_t *, uint64_t);
IOReturn itlAWDLBuildTransmit(IOEthernetController *, mbuf_t *);
IOReturn itlAWDLBuildTransmit(IOEthernetController *, mbuf_t *, const uint8_t *);
IOReturn itlAWDLBuildTransmit(IOEthernetController *, mbuf_t *, const uint8_t *, bool, const ItlAWDL::TxPassList *,
                              const ItlAWDL::TxPassList *);
IOReturn itlAWDLBuildTransmitFor(IOEthernetController *, mbuf_t *, const uint8_t *, size_t);
unsigned itlAWDLTransmitQueued(IOEthernetController *);
unsigned itlAWDLTransmitHeldShort(IOEthernetController *);
bool itlAWDLServiceTransmit(IOEthernetController *);
extern uint8_t itlAWDLPlanChannels[16];
extern volatile uint32_t itlAWDLPlanVersion;
extern volatile uint32_t itlAWDLRxParseBad, itlAWDLRxNotOurs, itlAWDLRxSelf, itlAWDLRxAllocFail, itlAWDLRxPrepFail,
    itlAWDLRxCopyFail, itlAWDLRxQueueFail, itlAWDLRxDelivered, itlAWDLRxDisabled, itlAWDLRxMetaOther;
extern ItlAWDL::MacOSElectionChoice itlAWDLMacChoice;
extern volatile uint32_t itlAWDLMacChoiceVersion, itlAWDLMacChoiceParams, itlAWDLMacChoiceAdvertisers,
    itlAWDLMacChoiceRejected;
extern volatile uint32_t itlAWDLReqSecondaryMaster;
extern volatile uint32_t itlAWDLUmiPending, itlAWDLUmiGo;
extern volatile uint32_t itlAWDLMiBitmap, itlAWDLMiOffsetUS;
extern volatile int itlAWDLForceMI, itlAWDLLastBuildMI;
extern volatile int32_t itlAWDLElectionRssiFromMacOS;
extern volatile uint32_t itlAWDLSyncOn;

// ---- The rig: a controller, its work loop and HAL, and awdl0.
struct Gate {
    Gate() { ++_fWorkloop->gateDepth; }
    ~Gate() { --_fWorkloop->gateDepth; }
};
static const uint8_t kMac[6] = {0x0a, 0x11, 0x22, 0x33, 0x44, 0x55};    // the address macOS gives awdl0
static const uint8_t kPeer[6] = {0x5e, 0x01, 0x02, 0x03, 0x04, 0x05};   // an iPhone's awdl0
static const uint8_t kPeer2[6] = {0x6a, 0x07, 0x08, 0x09, 0x0a, 0x0b};
static const uint8_t kGroup[6] = {0x33, 0x33, 0, 0, 0, 1};
static const uint8_t kBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};

struct Rig {
    AirportItlwm *controller;
    std::string lastName;
    Rig()
    {
        CHECK(!_fWorkloop);
        _fWorkloop = new IO80211WorkLoop;
        Model::timerLoop = _fWorkloop;
        controller = new AirportItlwm;
        itlAWDLLegacyStart(controller);   // AirportItlwm::start(), before its watchdog exists
        controller->fHalService = new ItlHalService;
        controller->fHalService->ic.ic_sup_mcs[0] = 0xff;
        controller->fHalService->ic.ic_sup_mcs[1] = 0xff;   // two streams
    }
    ItlAWDLLegacyInterface *awdl() { return OSDynamicCast(ItlAWDLLegacyInterface, controller->fAWDLInterface); }
    IOReturn create(UInt role = APPLE80211_VIF_AWDL)
    {
        Gate g;   // IO80211's requests run under the controller's gate
        apple80211_virt_if_create_data d = {};
        d.version = 1;
        memcpy(d.mac, kMac, 6);
        d.role = role;
        const IOReturn r = controller->setVIRTUAL_IF_CREATE(nullptr, &d);
        lastName = reinterpret_cast<char *>(d.bsd_name);
        return r;
    }
    IOReturn destroy()
    {
        Gate g;
        apple80211_virt_if_delete_data d = {};
        d.version = 1;
        strlcpy(reinterpret_cast<char *>(d.bsd_name), "awdl0", sizeof(d.bsd_name));
        return controller->setVIRTUAL_IF_DELETE(controller->fAWDLInterface, &d);
    }
    SInt32 set(int request, void *data)
    {
        Gate g;
        return controller->apple80211VirtualRequest(SIOCSA80211, request, controller->fAWDLInterface, data);
    }
    SInt32 get(int request, void *data)
    {
        Gate g;
        return controller->apple80211VirtualRequest(SIOCGA80211, request, controller->fAWDLInterface, data);
    }
    // The controller's stop() and releaseAll(), as far as awdl0 goes.
    void finish()
    {
        if (controller->fAWDLInterface)
            CHECK(destroy() == kIOReturnSuccess);
        itlAWDLLegacyStop(controller);
        OSSafeReleaseNULL(controller->fHalService);
        controller->release();
        Model::timerLoop = nullptr;
        _fWorkloop->release();
        _fWorkloop = nullptr;
        CHECK(Model::allocations.empty());
        CHECK(Model::liveMbufs.empty());
        CHECK(Model::liveTimers.empty());
        CHECK(Model::lockAllocations == 0);
    }
};

// ---- Frames.
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void put16be(uint8_t *p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }

// An AWDL action frame from `from`, as the HAL hands it over: 802.11 header, body, then four FCS bytes past the
// frame's length. Returns the frame's length (without the FCS).
static size_t peerAction(uint8_t *out, const uint8_t *from, uint8_t subtype = 0, size_t extra = 0)
{
    size_t n = 0;
    out[n++] = 0xd0; out[n++] = 0;
    out[n++] = 0; out[n++] = 0;
    memset(out + n, 0xff, 6); n += 6;
    memcpy(out + n, from, 6); n += 6;
    memcpy(out + n, kBssid, 6); n += 6;
    out[n++] = 0x50; out[n++] = 0x01;   // sequence 0x015, fragment 0
    const uint8_t category[6] = {0x7f, 0x00, 0x17, 0xf2, 0x08, 0x10};
    memcpy(out + n, category, 6); n += 6;
    out[n++] = subtype; out[n++] = 0;
    put32(out + n, 1000); n += 4;
    put32(out + n, 1100); n += 4;
    out[n++] = 4; out[n++] = 27; out[n++] = 0;   // synchronization parameters
    for (unsigned i = 0; i < 27; ++i)
        out[n++] = uint8_t(i == 0 || i == 3 ? 149 : i);
    out[n++] = 21; out[n++] = 2; out[n++] = 0; out[n++] = 0x3e; out[n++] = 8;   // version
    if (extra) {
        out[n++] = 2; out[n++] = uint8_t(extra); out[n++] = uint8_t(extra >> 8);
        memset(out + n, 0x22, extra);
        n += extra;
    }
    memset(out + n, 0xcc, 4);   // FCS
    return n;
}
// The HAL's received packet: the frame and its FCS in one mbuf.
static mbuf_t halPacket(const uint8_t *frame, size_t length, size_t fcs = 4)
{
    mbuf_t m = nullptr;
    CHECK(!mbuf_getpacket(MBUF_DONTWAIT, &m));
    memcpy(mbuf_data(m), frame, length + fcs);
    mbuf_setlen(m, length + fcs);
    mbuf_pkthdr_setlen(m, length + fcs);
    return m;
}
// An IPv6/UDP packet in an Ethernet frame, `payload` bytes after the IPv6 header, its id in the first byte.
static size_t ethernet(uint8_t *out, const uint8_t *to, const uint8_t *from, size_t payload, uint8_t id)
{
    memcpy(out, to, 6);
    memcpy(out + 6, from, 6);
    out[12] = 0x86; out[13] = 0xdd;
    uint8_t *ip = out + 14;
    memset(ip, 0, 40);
    ip[0] = 0x60;
    put16be(ip + 4, uint16_t(payload));
    ip[6] = 17; ip[7] = 255;
    ip[8] = 0xfe; ip[9] = 0x80; memcpy(ip + 18, from, 6);
    ip[24] = 0xfe; ip[25] = 0x80; memcpy(ip + 34, to, 6);
    for (size_t i = 0; i < payload; ++i)
        ip[40 + i] = uint8_t(i * 7 + id);
    ip[40] = id;
    return 14 + 40 + payload;
}
// The same packet as 13.7.8's IO80211 hands it to awdl0 (IO80211AWDLPeerManager::addAwdlSnapHeader): an 802.3 frame
// with the AWDL LLC header on, 16 bytes longer.
static size_t withAwdlHeader(uint8_t *out, const uint8_t *eth, size_t length, uint16_t sequence)
{
    memcpy(out, eth, 12);
    put16be(out + 12, uint16_t(length - 14 + 16));
    const uint8_t llc[14] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00, 3, 4, 0, 0,
                             uint8_t(sequence), uint8_t(sequence >> 8)};
    memcpy(out + 14, llc, sizeof(llc));
    memcpy(out + 28, eth + 12, length - 12);   // the ethertype, then the packet
    return length + 16;
}
// The AWDL data frame a peer sends for `eth`, byte by byte from the wire layout (seemoo-lab/owl), not from the
// driver's builder; four FCS bytes after it. qos: a QoS data header (26 bytes). outer: the extra LLC header peers
// put before the AWDL one on some frames.
static size_t peerData(uint8_t *out, const uint8_t *eth, size_t length, uint16_t sequence, bool qos = false,
                       bool outer = false, uint8_t minExtension = 3, uint8_t presence = 4)
{
    size_t n = 0;
    out[n++] = qos ? 0x88 : 0x08; out[n++] = 0;
    out[n++] = 0; out[n++] = 0;
    memcpy(out + n, eth, 6); n += 6;          // receiver: the destination
    memcpy(out + n, eth + 6, 6); n += 6;      // transmitter: the source
    memcpy(out + n, kBssid, 6); n += 6;
    out[n++] = uint8_t(sequence << 4); out[n++] = uint8_t(sequence >> 4);
    if (qos) { out[n++] = 0; out[n++] = 0; }
    const size_t ipLength = length - 14;
    if (outer) {
        const uint8_t llc[6] = {0xaa, 0xaa, 3, 0, 0, 0};
        memcpy(out + n, llc, 6); n += 6;
        put16be(out + n, uint16_t(16 + ipLength)); n += 2;
    }
    const uint8_t llc[8] = {0xaa, 0xaa, 3, 0x00, 0x17, 0xf2, 0x08, 0x00};
    memcpy(out + n, llc, 8); n += 8;
    out[n++] = minExtension; out[n++] = presence;
    out[n++] = uint8_t(sequence); out[n++] = uint8_t(sequence >> 8);
    out[n++] = 0; out[n++] = 0;
    out[n++] = 0x86; out[n++] = 0xdd;
    memcpy(out + n, eth + 14, ipLength); n += ipLength;
    memset(out + n, 0xcc, 4);
    return n + 4;   // with the FCS, as the HAL passes data frames
}
// Every TLV from `offset` to `length` is whole, and the walk ends exactly at `length`.
static bool wholeTLVs(const uint8_t *p, size_t offset, size_t length, uint32_t *types = nullptr)
{
    while (offset < length) {
        if (length - offset < 3)
            return false;
        const size_t count = ItlAWDL::read16(p + offset + 1);
        if (count > length - offset - 3)
            return false;
        if (types)
            types[p[offset] >> 5] |= 1u << (p[offset] & 31);
        offset += 3 + count;
    }
    return offset == length;
}
static bool hasType(const uint32_t *types, uint8_t t) { return types[t >> 5] & (1u << (t & 31)); }

// A template as macOS sends: service parameters (6), HT capabilities (7), data path state (12), arpa (16), version.
static size_t macOSTemplate(uint8_t *out)
{
    size_t n = 0;
    auto tlv = [&](uint8_t type, size_t length, uint8_t fill) {
        out[n++] = type; out[n++] = uint8_t(length); out[n++] = uint8_t(length >> 8);
        memset(out + n, fill, length);
        n += length;
    };
    tlv(6, 4, 0);
    tlv(7, 18, 0x11);
    tlv(12, 14, 0x0c);
    tlv(16, 10, 0x16);
    out[n++] = 21; out[n++] = 2; out[n++] = 0; out[n++] = 0x3e; out[n++] = 8;
    return n;
}
// A master indication as the peer manager hands one over: it must carry an election TLV (24, 28 bytes or more).
static size_t macOSMasterIndication(uint8_t *out, bool election = true)
{
    size_t n = macOSTemplate(out);
    if (election) {
        out[n++] = 24; out[n++] = 32; out[n++] = 0;
        memset(out + n, 0x18, 32);
        n += 32;
    }
    out[n++] = 2; out[n++] = 6; out[n++] = 0;
    memset(out + n, 0x02, 6);
    n += 6;
    return n;
}
// AWDL_OOB_AUTO_REQUEST (225) and AWDL_OOB_REQUEST (149): 13.7.8's layout, peer +0x04, offset +0x0c, bitmap +0x10,
// length +0x28, body pointer +0x30.
static void oobRequest(apple80211_awdl_oob_request *r, const uint8_t *peer, const void *body, uint16_t length,
                       uint32_t offset = 0, uint32_t bitmap = 0xffffffff)
{
    memset(r, 0, sizeof(*r));
    auto *raw = reinterpret_cast<uint8_t *>(r);
    put32(raw, 1);
    if (peer)
        memcpy(raw + 0x04, peer, 6);
    put32(raw + 0x0c, offset);
    put32(raw + 0x10, bitmap);
    raw[0x14] = 6;
    memcpy(raw + 0x28, &length, 2);
    memcpy(raw + 0x30, &body, sizeof(body));
}

// ---- Scenarios.

static void lifecycle()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess && r.lastName == "awdl0");
    auto *a = r.awdl();
    CHECK(a && a->ready() && a->attached && a->registered && a->peerManager && a->role == APPLE80211_VIF_AWDL);
    CHECK(a->references == 2);                    // ours (fAWDLInterface) and the registry's
    CHECK(a->sharedWorkLoop() == _fWorkloop && _fWorkloop->references == 2);
    CHECK(r.controller->property("ItlwmAWDLFactoryStage") == "initialized");
    CHECK(a->property("ItlwmAWDLFamily") == "IO80211FamilyLegacy (Ventura)");
    CHECK(a->property("ItlwmAWDLInterfaceBuild") == "host-sim");
    CHECK(a->property("ItlwmAWDLTxQueueFrames") == "4096" && a->property("ItlwmAWDLTxParkFrames") == "2048");
    CHECK(a->property("ItlwmAWDLMiState") == "on" && a->property("ItlwmAWDLNativeUp") == "true");
    // macOS asks again (wifip2pd restarts): the same awdl0, nothing new allocated.
    const size_t allocated = Model::allocations.size();
    CHECK(r.create() == kIOReturnSuccess && r.awdl() == a && r.lastName == "awdl0" &&
          Model::allocations.size() == allocated);
    // Other roles stay the family's (unsupported on 13.x, as before).
    CHECK(r.create(APPLE80211_VIF_P2P_DEVICE) == kIOReturnUnsupported && r.awdl() == a);
    // Requests of the wrong kind, and requests for another interface, aren't awdl0's.
    {
        Gate g;
        apple80211_awdl_sync_enabled e = {1, 0, 1};
        CHECK(r.controller->apple80211VirtualRequest(0, APPLE80211_IOC_AWDL_SYNC_ENABLED, a, &e) == kIOReturnError);
        CHECK(r.controller->apple80211VirtualRequest(SIOCSA80211, APPLE80211_IOC_AWDL_SYNC_ENABLED, nullptr, &e) ==
              kItlModelControllerAnswered);
    }
    // Deleted: forgotten before it goes, freed with everything it allocated, the work loop's reference returned.
    CHECK(r.destroy() == kIOReturnSuccess && !r.controller->fAWDLInterface && _fWorkloop->references == 1);
    CHECK(Model::allocations.empty() && Model::lockAllocations == 0);
    // The HAL's glue after awdl0 went: nothing to reach, nothing used after free.
    uint8_t frame[256];
    const size_t length = peerAction(frame, kPeer);
    {
        Gate g;
        mbuf_t m = halPacket(frame, length);
        CHECK(itlAWDLReceiveAction(r.controller, m, length, 149, -50) == kIOReturnNotReady);
        mbuf_freem(m);
        mbuf_t out = nullptr;
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnNotReady && !out);
        CHECK(itlAWDLBuildSyncProbe(r.controller, &out, 1) == kIOReturnNotReady && !out);
        CHECK(!itlAWDLServiceTransmit(r.controller) && !itlAWDLTransmitQueued(r.controller));
    }
    // And created again.
    CHECK(r.create() == kIOReturnSuccess && r.awdl() && r.awdl() != nullptr);
    r.finish();
    puts("  lifecycle: create through attachVirtualInterface, repeat, other roles, delete, glue after delete");
}

static void requests()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    // Nothing stored yet: NotReady, the reply untouched.
    apple80211_awdl_sync_params params;
    memset(&params, 0xee, sizeof(params));
    CHECK(r.get(APPLE80211_IOC_AWDL_SYNC_PARAMS, &params) == kIOReturnNotReady && params.version == 0xeeeeeeee);

    apple80211_awdl_sync_enabled enabled = {1, 0, 1};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_ENABLED, &enabled) == kIOReturnSuccess && itlAWDLSyncOn == 1);
    apple80211_awdl_sync_enabled readBack = {};
    CHECK(r.get(APPLE80211_IOC_AWDL_SYNC_ENABLED, &readBack) == kIOReturnSuccess && readBack.enabled == 1 &&
          readBack.version == APPLE80211_VERSION);
    enabled.enabled = 2;
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_ENABLED, &enabled) == kIOReturnBadArgument);
    enabled = {2, 0, 1};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_ENABLED, &enabled) == kIOReturnBadArgument);

    apple80211_awdl_sync_state state = {1, 3};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_STATE, &state) == kIOReturnSuccess);
    apple80211_awdl_sync_state stateBack = {};
    CHECK(r.get(APPLE80211_IOC_AWDL_SYNC_STATE, &stateBack) == kIOReturnSuccess && stateBack.state == 3);
    state.state = 0;
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_STATE, &state) == kIOReturnBadArgument);
    state.state = 4;
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_STATE, &state) == kIOReturnBadArgument);

    params = {1, 16, 16, 3, 110, 0};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_PARAMS, &params) == kIOReturnSuccess);
    apple80211_awdl_sync_params paramsBack = {};
    CHECK(r.get(APPLE80211_IOC_AWDL_SYNC_PARAMS, &paramsBack) == kIOReturnSuccess &&
          !memcmp(&params, &paramsBack, sizeof(params)));
    apple80211_awdl_sync_params later = {2, 1, 1, 1, 1, 1};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_PARAMS, &later) == kIOReturnBadArgument);
    CHECK(r.get(APPLE80211_IOC_AWDL_SYNC_PARAMS, &paramsBack) == kIOReturnSuccess && paramsBack.synchronization_frame_period == 110);

    // The sync frame template: the peer manager's buffer, read once; anything that isn't a kernel buffer refused
    // without being read (a read of 0x1000 would crash this test).
    uint8_t tlvs[256];
    const size_t tlvLength = macOSTemplate(tlvs);
    apple80211_awdl_sync_frame_template t = {1, uint32_t(tlvLength), kernelCopy(tlvs, tlvLength)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess &&
          a->property("ItlwmAWDLTemplateStored") == "true");
    apple80211_awdl_sync_frame_template bad = {1, 5, reinterpret_cast<void *>(0x1000)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &bad) == kIOReturnBadArgument);
    uint8_t userBuffer[8] = {};
    bad.payload = userBuffer;
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &bad) == kIOReturnBadArgument);
    bad = {1, uint32_t(ItlAWDLFrameTemplate::capacity + 1), kernelCopy(nullptr, ItlAWDLFrameTemplate::capacity + 1)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &bad) == kIOReturnBadArgument);
    bad = {2, uint32_t(tlvLength), t.payload};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &bad) == kIOReturnBadArgument);
    apple80211_awdl_sync_frame_template empty = {1, 0, nullptr};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &empty) == kIOReturnSuccess &&
          a->property("ItlwmAWDLTemplateStored") == "false");

    apple80211_awdl_extension_state_machine_parameter sm = {1, 2, 3, 4, 5}, smBack = {};
    CHECK(r.set(APPLE80211_IOC_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS, &sm) == kIOReturnSuccess);
    CHECK(r.get(APPLE80211_IOC_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS, &smBack) == kIOReturnSuccess && smBack.unk4 == 5);
    apple80211_awdl_bssid bssid = {}, bssidBack = {};
    memcpy(bssid.bssid, kBssid, 6);   // the peer manager's own BSSID request leaves the version 0
    CHECK(r.set(APPLE80211_IOC_AWDL_BSSID, &bssid) == kIOReturnSuccess);
    CHECK(r.get(APPLE80211_IOC_AWDL_BSSID, &bssidBack) == kIOReturnSuccess && !memcmp(bssidBack.bssid, kBssid, 6));

    // The channel sequence: 16 steps of 3 slots is macOS's plan, which the HAL's follower takes.
    apple80211_awdl_sync_channel_sequence seq;
    auto sequence = [&](unsigned length, unsigned steps, unsigned firstChannel) {
        memset(&seq, 0, sizeof(seq));
        seq.version = 1;
        seq.length = uint8_t(length);
        seq.step_count = uint8_t(steps);
        seq.encoding = 3;
        auto *bytes = reinterpret_cast<uint8_t *>(&seq);
        for (unsigned i = 0; i < (sizeof(seq) - 16) / 12; ++i)
            put32(bytes + 16 + 12 * i, i < 8 ? firstChannel : 149);
    };
    const uint32_t planBefore = itlAWDLPlanVersion;
    sequence(16, 3, 6);
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, &seq) == kIOReturnSuccess);
    CHECK(itlAWDLPlanVersion == planBefore + 2 && itlAWDLPlanChannels[0] == 6 && itlAWDLPlanChannels[7] == 6 &&
          itlAWDLPlanChannels[8] == 149 && itlAWDLPlanChannels[15] == 149);
    CHECK(a->property("ItlwmAWDLReqSeqSets") == "1" &&
          a->property("ItlwmAWDLReqSeqChannels") == "06060606060606069595959595959595");
    sequence(15, 3, 44);
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, &seq) == kIOReturnSuccess &&
          itlAWDLPlanVersion == planBefore + 2);   // not a plan: kept and shown, not followed
    sequence(16, 2, 44);
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, &seq) == kIOReturnSuccess &&
          itlAWDLPlanVersion == planBefore + 2);
    sequence(255, 3, 300);   // more entries than the request holds, and a channel past 255
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, &seq) == kIOReturnSuccess &&
          itlAWDLPlanVersion == planBefore + 2 && a->property("ItlwmAWDLReqSeqChannels").size() == 64 &&
          !a->property("ItlwmAWDLReqSeqChannels").compare(0, 2, "ff"));
    apple80211_awdl_sync_channel_sequence seqBack;
    CHECK(r.get(APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, &seqBack) == kIOReturnSuccess &&
          seqBack.length == 255);

    apple80211_awdl_master_channel master = {1, 149}, masterBack = {};
    CHECK(r.set(APPLE80211_IOC_AWDL_MASTER_CHANNEL, &master) == kIOReturnSuccess &&
          a->property("ItlwmAWDLReqMasterChannel") == "149");
    CHECK(r.get(APPLE80211_IOC_AWDL_MASTER_CHANNEL, &masterBack) == kIOReturnSuccess && masterBack.master_channel == 149);
    apple80211_awdl_secondary_master_channel secondary = {1, 6};
    CHECK(r.set(APPLE80211_IOC_AWDL_SECONDARY_MASTER_CHANNEL, &secondary) == kIOReturnSuccess &&
          itlAWDLReqSecondaryMaster == 6);

    // The RSSI threshold sits at +0x10, past the 16 bytes the header's struct has: IO80211's request is larger.
    uint8_t rssi[0x18] = {};
    put32(rssi, 1);
    put32(rssi + 0x10, uint32_t(-70));
    CHECK(r.set(APPLE80211_IOC_AWDL_ELECTION_RSSI_THRESHOLDS, rssi) == kIOReturnSuccess &&
          itlAWDLElectionRssiFromMacOS == -70);
    put32(rssi + 0x10, uint32_t(-20));   // outside -100..-30: kept as a request, not used
    CHECK(r.set(APPLE80211_IOC_AWDL_ELECTION_RSSI_THRESHOLDS, rssi) == kIOReturnSuccess &&
          itlAWDLElectionRssiFromMacOS == -70);

    apple80211_awdl_presence_mode presence = {1, 4}, presenceBack = {};
    CHECK(r.set(APPLE80211_IOC_AWDL_PRESENCE_MODE, &presence) == kIOReturnSuccess);
    CHECK(r.get(APPLE80211_IOC_AWDL_PRESENCE_MODE, &presenceBack) == kIOReturnSuccess && presenceBack.mode == 4);

    // HT and VHT capabilities: 13.7.8 builds TLV 7 from the HT answer, and wifip2pd refuses a TLV 7 with no MCS map
    // (AWDLCapabilities.hpp). Answered by awdl0 itself, not the controller's stub.
    apple80211_ht_capability ht;
    memset(&ht, 0xee, sizeof(ht));
    CHECK(r.get(APPLE80211_IOC_HT_CAPABILITY, &ht) == kIOReturnSuccess && ht.version == APPLE80211_VERSION &&
          ht.hc_id == 45 && ht.hc_len == 26 && ht.hc_cap == 0x006f && ht.hc_param == 0x1b &&
          ht.hc_mcsset[0] == 0xff && ht.hc_mcsset[1] == 0xff && ht.hc_mcsset[2] == 0 && ht.hc_antenna == 0);
    apple80211_vht_capability vht;
    memset(&vht, 0xee, sizeof(vht));
    CHECK(r.get(APPLE80211_IOC_VHT_CAPABILITY, &vht) == kIOReturnSuccess && vht.version == APPLE80211_VERSION &&
          reinterpret_cast<const uint8_t *>(&vht)[4] == 191 && reinterpret_cast<const uint8_t *>(&vht)[5] == 12 &&
          reinterpret_cast<const uint8_t *>(&vht)[10] == 0xfa && reinterpret_cast<const uint8_t *>(&vht)[19] == 0);

    // macOS's own election choice (ELECTION_PARAMS 155, ADVERTISERS 229), published to the HAL as a versioned copy.
    uint8_t electionParams[0x38] = {}, advertisers[0x2c] = {};
    put32(electionParams + 0x08, 1);
    electionParams[0x12] = 0x34; electionParams[0x13] = 0x12;
    electionParams[0x14] = 1;
    memcpy(electionParams + 0x16, kPeer, 6);
    put32(electionParams + 0x1c, 524);
    put32(electionParams + 0x20, 515);
    memcpy(advertisers + 0x26, kPeer, 6);
    const uint32_t choiceBefore = itlAWDLMacChoiceVersion;
    CHECK(r.set(APPLE80211_IOC_AWDL_AWDL_ADVERTISERS, advertisers) == kIOReturnSuccess);
    CHECK(r.set(APPLE80211_IOC_AWDL_ELECTION_PARAMS, electionParams) == kIOReturnSuccess);
    CHECK(itlAWDLMacChoiceVersion == choiceBefore + 4 && !(itlAWDLMacChoiceVersion & 1));
    CHECK(itlAWDLMacChoice.valid && itlAWDLMacChoice.electionId == 0x1234 && itlAWDLMacChoice.haveParent &&
          !memcmp(itlAWDLMacChoice.root, kPeer, 6));
    electionParams[0x08] = 2;   // a later layout: refused, the published choice kept
    const uint32_t rejected = itlAWDLMacChoiceRejected;
    CHECK(r.set(APPLE80211_IOC_AWDL_ELECTION_PARAMS, electionParams) == kIOReturnSuccess &&
          itlAWDLMacChoiceRejected == rejected + 1 && itlAWDLMacChoiceVersion == choiceBefore + 4);

    uint8_t registration[0x40] = {};
    CHECK(r.set(APPLE80211_IOC_AWDL_PEER_TRAFFIC_REGISTRATION, registration) == kIOReturnSuccess);
    uint8_t afMode[8] = {}, afBack[8] = {};
    put32(afMode, 1);
    put32(afMode + 4, 2);
    CHECK(r.set(APPLE80211_IOC_AWDL_AF_TX_MODE, afMode) == kIOReturnSuccess && a->property("ItlwmAWDLAfTxMode") == "2");
    CHECK(r.get(APPLE80211_IOC_AWDL_AF_TX_MODE, afBack) == kIOReturnSuccess && get32(afBack) == APPLE80211_VERSION &&
          get32(afBack + 4) == 2);

    // The master indication: copied once from the peer manager's buffer and checked.
    uint8_t mi[256];
    const size_t miLength = macOSMasterIndication(mi);
    apple80211_awdl_oob_request oob;
    oobRequest(&oob, nullptr, kernelCopy(mi, miLength), uint16_t(miLength), 1234, 0x00ff00ff);
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess);
    CHECK(itlAWDLMiBitmap == 0x00ff00ff && itlAWDLMiOffsetUS == 1234 &&
          a->property("ItlwmAWDLMiLength") == std::to_string(miLength) && a->property("ItlwmAWDLMiUpdates") == "1");
    uint8_t noElection[256];
    const size_t noElectionLength = macOSMasterIndication(noElection, false);
    oobRequest(&oob, nullptr, kernelCopy(noElection, noElectionLength), uint16_t(noElectionLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess &&
          a->property("ItlwmAWDLMiRejected") == "1");
    oobRequest(&oob, nullptr, reinterpret_cast<void *>(0x1000), 64);
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess &&
          a->property("ItlwmAWDLMiRejected") == "2");
    oobRequest(&oob, nullptr, kernelCopy(nullptr, 0x4b1), 0x4b1);
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess &&
          a->property("ItlwmAWDLMiRejected") == "3");
    oobRequest(&oob, nullptr, t.payload, 0);
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess &&
          a->property("ItlwmAWDLMiRejected") == "4" && a->property("ItlwmAWDLMiLength") == std::to_string(miLength));
    // A unicast MI without -itlawdlumi: acknowledged, nothing kept.
    oobRequest(&oob, kPeer, kernelCopy(mi, miLength), uint16_t(miLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_REQUEST, &oob) == kIOReturnSuccess && !itlAWDLUmiPending);

    // No peer cache without -itlpeercache: refused, as before, so IO80211 keeps its own default.
    uint8_t cache[64] = {};
    CHECK(a->property("ITLAWDLPeerCache") == "off");
    CHECK(r.set(APPLE80211_IOC_PEER_CACHE_CONTROL, cache) == kIOReturnUnsupported &&
          a->property("ItlwmAWDLLastUnsupported") == "setPEER_CACHE_CONTROL" && Hal::cacheChanges == 0);
    CHECK(r.get(APPLE80211_IOC_PEER_CACHE_MAXIMUM_SIZE, cache) == kIOReturnUnsupported);
    for (int request : {APPLE80211_IOC_AWDL_MIN_RATE, APPLE80211_IOC_AWDL_ENCRYPTION_KEYS,
                        APPLE80211_IOC_AWDL_ENCRYPTION_TYPE, APPLE80211_IOC_AWDL_TXCAL_PERIOD,
                        APPLE80211_IOC_AWDL_PIGGYBACK_SCAN_REQ, APPLE80211_IOC_AWDL_ENABLE_ROAMING,
                        APPLE80211_IOC_AWDL_FORCED_ROAM_CONFIG, APPLE80211_IOC_AWDL_AES_KEY})
        CHECK(r.set(request, cache) == kIOReturnSuccess);
    // Not an AWDL request: the controller's.
    CHECK(r.set(APPLE80211_IOC_SSID, cache) == kItlModelControllerAnswered);
    CHECK(r.get(APPLE80211_IOC_CARD_CAPABILITIES, cache) == kItlModelControllerAnswered);
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_PARAMS, nullptr) == kIOReturnBadArgument);
    r.finish();
    puts("  requests: every AWDL request set and read back, bad versions, sizes and pointers refused unread");
}

static void managementReceive()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    uint8_t frame[2048];
    const size_t length = peerAction(frame, kPeer, 0, 40);
    mbuf_t m = halPacket(frame, length);
    // Outside the gate the glue doesn't reach awdl0.
    CHECK(itlAWDLReceiveAction(r.controller, m, length, 149, -55) == kIOReturnNotReady && a->peerManager->actions.empty());
    {
        Gate g;
        CHECK(itlAWDLReceiveAction(r.controller, m, length, 149, -55) == kIOReturnSuccess);
        CHECK(a->peerManager->actions.size() == 1 && !a->peerManager->badOUI);
        const auto &act = a->peerManager->actions[0];
        CHECK(act.body.size() == length - 24 && !memcmp(act.body.data(), frame + 24, length - 24));
        CHECK(!memcmp(act.metadata, kPeer, 6) && get32(act.metadata + 12) == 1 && get32(act.metadata + 16) == 149 &&
              get32(act.metadata + 20) == APPLE80211_C_FLAG_5GHZ && int32_t(get32(act.metadata + 0x2c)) == -55);
        CHECK(Model::liveMbufs.size() == 1);   // only the HAL's own packet: the copy went, freed after the tap
        CHECK(itlAWDLReceiveAction(r.controller, m, length, 6, -80) == kIOReturnSuccess &&
              get32(a->peerManager->actions[1].metadata + 20) == APPLE80211_C_FLAG_2GHZ);
        // The HAL's span must leave exactly the four FCS bytes.
        CHECK(itlAWDLReceiveAction(r.controller, m, length + 1, 149, -55) == kIOReturnNotReady);
        CHECK(itlAWDLReceiveAction(r.controller, m, length - 1, 149, -55) == kIOReturnNotReady);
        CHECK(itlAWDLReceiveAction(r.controller, m, length + 5, 149, -55) == kIOReturnNotReady);
        CHECK(itlAWDLReceiveAction(r.controller, nullptr, length, 149, -55) == kIOReturnNotReady);
        // A chained packet isn't handed over.
        mbuf_t chain = itlModelChain(frame, length + 4, 2);
        CHECK(itlAWDLReceiveAction(r.controller, chain, length, 149, -55) == kIOReturnNotReady);
        mbuf_freem(chain);
        // Not a frame the peer manager can take: refused before anything is allocated.
        CHECK(itlAWDLReceiveAction(r.controller, m, length, 0, -55) == kIOReturnBadArgument);
        uint8_t other[2048];
        memcpy(other, frame, length + 4);
        other[16] ^= 1;   // another BSSID
        mbuf_t mo = halPacket(other, length);
        CHECK(itlAWDLReceiveAction(r.controller, mo, length, 149, -55) == kIOReturnBadArgument);
        mbuf_freem(mo);
        memcpy(other, frame, length + 4);
        other[length - 40 - 1] = 0x01;   // the last TLV's length (its high byte) now runs past the frame
        mbuf_t mt = halPacket(other, length);
        CHECK(itlAWDLReceiveAction(r.controller, mt, length, 149, -55) == kIOReturnBadArgument);
        mbuf_freem(mt);
        // No mbuf for the copy: nothing delivered, nothing leaked.
        Model::failMbufAfter = 0;
        CHECK(itlAWDLReceiveAction(r.controller, m, length, 149, -55) == kIOReturnNoResources);
        CHECK(a->peerManager->actions.size() == 2 && Model::liveMbufs.size() == 1);
        // The largest frame the HAL's 2048-byte packet holds.
        const size_t big = peerAction(frame, kPeer, 3, 2048 - 4 - 24 - 6 - 2 - 8 - 30 - 5 - 3);
        mbuf_t mb = halPacket(frame, big);
        CHECK(big + 4 == 2048 && itlAWDLReceiveAction(r.controller, mb, big, 149, -55) == kIOReturnSuccess &&
              a->peerManager->actions.back().body.size() == big - 24);
        mbuf_freem(mb);
    }
    mbuf_freem(m);
    r.finish();
    puts("  action frames: body and 72-byte header to bpfTapInput(DLT 12), copy freed once, bad spans refused");
}

static void dataReceive()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    auto &packets = a->peerManager->packets;
    uint8_t eth[1600], frame[1700];
    const size_t ethLength = ethernet(eth, kMac, kPeer, 100, 1);
    size_t length = peerData(frame, eth, ethLength, 0x123);
    // The hand-built frame is what the driver's own builder makes for the same packet (two independent encoders).
    {
        uint8_t built[1700];
        size_t builtLength = 0;
        CHECK(ItlAWDL::buildDataFrameFromEthernet(eth, ethLength, kPeer, 0x123, built, sizeof(built), &builtLength) ==
              ItlAWDL::BuildResult::Ready && builtLength + 4 == length && !memcmp(built, frame, builtLength));
    }
    itlAWDLObserveData(r.controller, frame, length);   // outside the gate
    CHECK(packets.empty() && itlAWDLRxDisabled == 1);
    {
        Gate g;
        itlAWDLObserveData(r.controller, frame, length);
        CHECK(packets.size() == 1 && packets[0].size() == ethLength && !memcmp(packets[0].data(), eth, ethLength));
        CHECK(itlAWDLRxDelivered == 1 && Model::liveMbufs.empty());
        // A QoS data frame, a frame with the extra LLC header, and other per-frame settings: the same packet up.
        const size_t qos = peerData(frame, eth, ethLength, 0x124, true);
        itlAWDLObserveData(r.controller, frame, qos);
        const size_t outer = peerData(frame, eth, ethLength, 0x125, false, true);
        itlAWDLObserveData(r.controller, frame, outer);
        const size_t meta = peerData(frame, eth, ethLength, 0x126, false, false, 0, 1);
        itlAWDLObserveData(r.controller, frame, meta);
        CHECK(packets.size() == 4 && itlAWDLRxMetaOther == 1);
        for (const auto &p : packets)
            CHECK(p.size() == ethLength && !memcmp(p.data(), eth, ethLength));
        // A group frame (IPv6 multicast) is ours too; another station's unicast and our own echo aren't.
        uint8_t groupEth[1600];
        const size_t groupLength = ethernet(groupEth, kGroup, kPeer, 64, 2);
        itlAWDLObserveData(r.controller, frame, peerData(frame, groupEth, groupLength, 7));
        CHECK(packets.size() == 5 && !memcmp(packets[4].data(), kGroup, 6));
        uint8_t otherEth[1600];
        itlAWDLObserveData(r.controller, frame, peerData(frame, otherEth, ethernet(otherEth, kPeer2, kPeer, 64, 3), 8));
        CHECK(packets.size() == 5 && itlAWDLRxNotOurs == 1);
        itlAWDLObserveData(r.controller, frame, peerData(frame, otherEth, ethernet(otherEth, kGroup, kMac, 64, 4), 9));
        CHECK(packets.size() == 5 && itlAWDLRxSelf == 1);
        // Malformed: cut short, a wrong IPv6 length, not AWDL's BSSID, too short for a header.
        length = peerData(frame, eth, ethLength, 10);
        itlAWDLObserveData(r.controller, frame, length - 10);
        frame[24 + 16 + 5] ^= 1;
        itlAWDLObserveData(r.controller, frame, length);
        frame[24 + 16 + 5] ^= 1;
        frame[16] ^= 1;
        itlAWDLObserveData(r.controller, frame, length);
        frame[16] ^= 1;
        itlAWDLObserveData(r.controller, frame, 20);
        itlAWDLObserveData(r.controller, nullptr, 100);
        CHECK(packets.size() == 5 && itlAWDLRxParseBad == 5);
        // The largest IPv6 packet AWDL carries (1500 bytes): 1514 up.
        uint8_t bigEth[1600];
        const size_t bigLength = ethernet(bigEth, kMac, kPeer, 1460, 5);
        itlAWDLObserveData(r.controller, frame, peerData(frame, bigEth, bigLength, 11));
        CHECK(packets.size() == 6 && packets[5].size() == 1514 && !memcmp(packets[5].data(), bigEth, 1514));
        // No mbuf: counted, nothing leaked.
        Model::failMbufAfter = 0;
        itlAWDLObserveData(r.controller, frame, peerData(frame, eth, ethLength, 12));
        CHECK(packets.size() == 6 && itlAWDLRxAllocFail == 1 && Model::liveMbufs.empty());
        // wifip2pd gives awdl0 a new address: frames to it are taken once the driver has followed it (the HAL's
        // service tick), and frames to the old one aren't.
        const uint8_t next[6] = {0x0a, 0x99, 0x88, 0x77, 0x66, 0x55};
        memcpy(a->address, next, 6);
        uint8_t nextEth[1600];
        const size_t nextLength = ethernet(nextEth, next, kPeer, 80, 6);
        itlAWDLObserveData(r.controller, frame, peerData(frame, nextEth, nextLength, 13));
        CHECK(packets.size() == 6 && itlAWDLRxNotOurs == 2);
        itlAWDLServiceTransmit(r.controller);
        itlAWDLObserveData(r.controller, frame, peerData(frame, nextEth, nextLength, 14));
        itlAWDLObserveData(r.controller, frame, peerData(frame, eth, ethLength, 15));
        CHECK(packets.size() == 7 && !memcmp(packets[6].data(), next, 6) && itlAWDLRxNotOurs == 3);
    }
    CHECK(Model::liveMbufs.empty());
    r.finish();
    puts("  data receive: AWDL data to 802.3 byte for byte (QoS, outer LLC, 1500-byte MTU), filters, mbufs");
}

// The 802.3 frame inside an AWDL data frame the driver built.
static std::vector<uint8_t> unwrap(mbuf_t m)
{
    ItlAWDL::DataFrameView view;
    CHECK(ItlAWDL::parseDataFrame(static_cast<uint8_t *>(mbuf_data(m)), mbuf_len(m), false, &view) ==
          ItlAWDL::ParseResult::Valid);
    std::vector<uint8_t> out(1600);
    size_t written = 0;
    CHECK(ItlAWDL::copyDataEthernet(view, out.data(), out.size(), &written) == ItlAWDL::BuildResult::Ready);
    out.resize(written);
    return out;
}
static void send(ItlAWDLLegacyInterface *a, const uint8_t *eth, size_t length, unsigned segments, UInt32 expected)
{
    mbuf_t m = itlModelChain(eth, length, segments);
    CHECK(a->outputPacket(m, nullptr) == expected);
    CHECK(!Model::liveMbufs.count(m));   // freed, queued or not
}

static void transmit()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    uint8_t eth[8][1600];
    size_t ethLength[8];
    for (uint8_t i = 0; i < 8; ++i)
        ethLength[i] = ethernet(eth[i], i == 2 ? kPeer2 : kPeer, kMac, i < 4 ? 1300 : 100, uint8_t(i + 1));
    CHECK(a->outputPacket(nullptr, nullptr) == 1);
    {
        Gate g;
        send(a, eth[0], ethLength[0], 3, 0);   // macOS's packets often come as chains
        send(a, eth[1], ethLength[1], 1, 0);
    }
    send(a, eth[2], ethLength[2], 2, 0);      // outside the gate: through runAction
    {
        Gate g;
        CHECK(itlAWDLTransmitQueued(r.controller) == 3);
        uint8_t tiny[13] = {};
        send(a, tiny, sizeof(tiny), 1, 1);
        uint8_t huge[1515];
        memcpy(huge, eth[0], 14);
        send(a, huge, sizeof(huge), 2, 1);
        CHECK(itlAWDLTransmitQueued(r.controller) == 3);
        // Popped in order as AWDL data frames from awdl0, numbered one after another, each the packet macOS sent.
        mbuf_t out = nullptr;
        unsigned lastSequence = 0;
        for (unsigned i = 0; i < 3; ++i) {
            CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess && out);
            const auto *f = static_cast<uint8_t *>(mbuf_data(out));
            CHECK(f[0] == 0x08 && !memcmp(f + 10, kMac, 6) && !memcmp(f + 16, kBssid, 6));
            CHECK(mbuf_pkthdr_len(out) == mbuf_len(out));
            const unsigned sequence = ItlAWDL::read16(f + 22) >> 4;
            CHECK(!i || sequence == lastSequence + 1);
            lastSequence = sequence;
            const auto e = unwrap(out);
            CHECK(e.size() == ethLength[i] && !memcmp(e.data(), eth[i], ethLength[i]));
            mbuf_freem(out);
            out = nullptr;
        }
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnNotFound && !out && Model::liveMbufs.empty());
        mbuf_t busy = reinterpret_cast<mbuf_t>(0x10);
        CHECK(itlAWDLBuildTransmit(r.controller, &busy) == kIOReturnNotReady);
        // The radio holds kPeer (its window is shut): its large frame parks, kPeer2's goes, then kPeer's in order.
        send(a, eth[0], ethLength[0], 1, 0);
        send(a, eth[2], ethLength[2], 1, 0);
        CHECK(itlAWDLBuildTransmit(r.controller, &out, kPeer) == kIOReturnSuccess &&
              !memcmp(static_cast<uint8_t *>(mbuf_data(out)) + 4, kPeer2, 6));
        mbuf_freem(out); out = nullptr;
        CHECK(itlAWDLBuildTransmit(r.controller, &out, kPeer) == kIOReturnNotFound && itlAWDLTransmitQueued(r.controller) == 1);
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess && unwrap(out)[54] == 1);
        mbuf_freem(out); out = nullptr;
        // The A-MSDU path's take: only the head, only for that peer, only within the length.
        send(a, eth[4], ethLength[4], 1, 0);
        CHECK(itlAWDLBuildTransmitFor(r.controller, &out, kPeer2, 2000) == kIOReturnNotFound && !out);
        CHECK(itlAWDLBuildTransmitFor(r.controller, &out, kPeer, 100) == kIOReturnNotFound && !out);
        CHECK(itlAWDLBuildTransmitFor(r.controller, &out, kPeer, 2000) == kIOReturnSuccess && unwrap(out)[54] == 5);
        mbuf_freem(out); out = nullptr;
        // Not IPv6: queued (awdl0 takes what macOS sends) but dropped when popped, as the Sonoma code does.
        uint8_t ipv4[100];
        memcpy(ipv4, eth[4], sizeof(ipv4));
        ipv4[12] = 0x08; ipv4[13] = 0x00;
        send(a, ipv4, sizeof(ipv4), 1, 0);
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnNotFound && !itlAWDLTransmitQueued(r.controller));
        // 13.7.8 hands packets over with its AWDL header on: it comes off, and the frame on the air carries the packet
        // as from an Ethernet frame. The largest (awdl0's MTU, 1484) is 1514 bytes that way.
        uint8_t framed[1600], largest[1600];
        size_t framedLength = withAwdlHeader(framed, eth[4], ethLength[4], 77);
        send(a, framed, framedLength, 2, 0);
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess &&
              unwrap(out) == std::vector<uint8_t>(eth[4], eth[4] + ethLength[4]));
        mbuf_freem(out); out = nullptr;
        const size_t largestLength = ethernet(largest, kPeer, kMac, 1444, 8);
        framedLength = withAwdlHeader(framed, largest, largestLength, 78);
        CHECK(framedLength == 1514);
        send(a, framed, framedLength, 3, 0);
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess &&
              unwrap(out) == std::vector<uint8_t>(largest, largest + largestLength));
        mbuf_freem(out); out = nullptr;
        // A length that doesn't match isn't taken for that header: refused when popped, as any other non-IPv6 frame.
        framedLength = withAwdlHeader(framed, eth[4], ethLength[4], 79);
        framed[13] ^= 1;
        send(a, framed, framedLength, 1, 0);
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnNotFound && !itlAWDLTransmitQueued(r.controller));
        // No mbuf for the frame: the packet stays queued.
        send(a, eth[5], ethLength[5], 1, 0);
        Model::failMbufAfter = 0;
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnNoMemory && itlAWDLTransmitQueued(r.controller) == 1);
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess);
        mbuf_freem(out); out = nullptr;
        // A full queue drops what comes after, and frees it.
        for (unsigned i = 0; i < 4096; ++i)
            send(a, eth[6], ethLength[6], 1, 0);
        send(a, eth[7], ethLength[7], 1, 1);
        CHECK(itlAWDLTransmitQueued(r.controller) == 4096);
        CHECK(itlAWDLServiceTransmit(r.controller));
        for (unsigned i = 0; i < 4096; ++i) {
            CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess);
            mbuf_freem(out); out = nullptr;
        }
        CHECK(!itlAWDLServiceTransmit(r.controller));
        const std::string counters = a->property("ItlwmAWDLLegacyCounters");
        // 4110 offered (the null packet isn't one): 4107 queued, 2 too short or long and 1 past the full queue
        // dropped on arrival, the IPv4 one and the bad 802.3 one dropped when popped; one frame parked and one went
        // past it.
        CHECK(counters.find("tx offered 4110 accepted 4107 popped 4107 dropped 5 parked 1 (peak 1, table full 0) "
                            "passed 1;") == 0);
        CHECK(counters.find("outside gate 1;") != std::string::npos);
        // Of the queued frames, the IPv4 one and the 802.3 one with the wrong length were refused when popped.
        CHECK(a->property("ItlwmAWDLTxCheck") ==
              "AWDL header taken off 2; will refuse: short 0, not IPv6 2 (last type 0x009d), no destination 0, "
              "bad IPv6 length 0; address from macOS's frames no (taken 0 times)");
        // macOS's frames come from an address IO80211's copy doesn't have (on 13.7.8 getInterfaceAddress reads
        // IOMACAddress, the frames carry the ifnet's): the driver takes theirs, so they go out rather than all being
        // refused, and keeps it while IO80211's address stays the same.
        const uint8_t lladdr[6] = {0x0a, 0x50, 0x11, 0x70, 0x9b, 0xe3};
        uint8_t moved[1600];
        const size_t movedLength = ethernet(moved, kPeer, lladdr, 100, 9);
        send(a, moved, movedLength, 1, 0);
        CHECK(itlAWDLServiceTransmit(r.controller));   // the HAL's tick reads IO80211's address: unchanged
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess);
        CHECK(!memcmp(static_cast<uint8_t *>(mbuf_data(out)) + 10, lladdr, 6) && unwrap(out) ==
              std::vector<uint8_t>(moved, moved + movedLength));
        mbuf_freem(out); out = nullptr;
        CHECK(!itlAWDLServiceTransmit(r.controller));
        CHECK(a->property("ItlwmAWDLTxCheck").find("address from macOS's frames yes (taken 1 times)") !=
              std::string::npos);
        // IO80211's address changes (wifip2pd gave awdl0 a new one): from the next tick that is awdl0's address
        // again, and macOS's frames from it aren't taken as a change.
        const uint8_t next[6] = {0x0a, 0x99, 0x88, 0x77, 0x66, 0x55};
        memcpy(a->address, next, 6);
        CHECK(!itlAWDLServiceTransmit(r.controller));
        uint8_t fresh[1600];
        const size_t freshLength = ethernet(fresh, kPeer, next, 100, 10);
        send(a, fresh, freshLength, 1, 0);
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess);
        CHECK(!memcmp(static_cast<uint8_t *>(mbuf_data(out)) + 10, next, 6));
        mbuf_freem(out); out = nullptr;
        CHECK(!itlAWDLServiceTransmit(r.controller));
        CHECK(a->property("ItlwmAWDLTxCheck").find("address from macOS's frames no (taken 1 times)") !=
              std::string::npos);
    }
    r.finish();
    puts("  transmit: chains copied and freed in and out of the gate, 802.3 to AWDL data, order, holds, full queue");
}

static mbuf_t syncFrame(Rig &r, uint64_t nowUS, IOReturn expected = kIOReturnSuccess)
{
    Gate g;
    mbuf_t m = nullptr;
    CHECK(itlAWDLBuildSyncProbe(r.controller, &m, nowUS) == expected);
    CHECK((expected == kIOReturnSuccess) == (m != nullptr));
    return m;
}
// A sync frame as a peer parses it: a valid AWDL action frame from awdl0, every TLV whole.
static ItlAWDL::ActionFrame parseSync(mbuf_t m, const uint8_t *receiver, uint32_t *types)
{
    const auto *f = static_cast<const uint8_t *>(mbuf_data(m));
    const size_t length = mbuf_len(m);
    CHECK(length <= 2048 && mbuf_pkthdr_len(m) == length);
    ItlAWDL::ActionFrame decoded = {};
    CHECK(ItlAWDL::parseAction(f, length, &decoded) == ItlAWDL::ParseResult::Valid && decoded.hasSync);
    CHECK(!memcmp(f + 4, receiver, 6) && !memcmp(f + 10, kMac, 6) && !memcmp(f + 16, kBssid, 6));
    CHECK(wholeTLVs(f, 40, length, types));
    return decoded;
}

static void syncFrames()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    CHECK(!syncFrame(r, 1000, kIOReturnNotReady));   // no template yet
    {
        mbuf_t m = nullptr;
        CHECK(itlAWDLBuildSyncProbe(r.controller, &m, 1000) == kIOReturnNotReady);   // outside the gate
    }
    apple80211_awdl_sync_params params = {1, 16, 16, 3, 110, 0};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_PARAMS, &params) == kIOReturnSuccess);
    uint8_t tlvs[ItlAWDLFrameTemplate::capacity + 8];
    const size_t tlvLength = macOSTemplate(tlvs);
    apple80211_awdl_sync_frame_template t = {1, uint32_t(tlvLength), kernelCopy(tlvs, tlvLength)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
    // Without a master indication every frame carries the template; the extra fields (-itlawdlelicit) are added.
    for (unsigned i = 0; i < 2; ++i) {
        mbuf_t m = syncFrame(r, 2000 + i);
        uint32_t types[8] = {};
        const auto decoded = parseSync(m, broadcast, types);
        CHECK(decoded.subtype == 3 && !itlAWDLLastBuildMI);
        for (uint8_t type : {6, 7, 12, 16, 21})
            CHECK(hasType(types, type));
        mbuf_freem(m);
    }
    // With macOS's master indication: odd frames are MIFs from it, even ones PSFs from the template.
    uint8_t mi[256];
    const size_t miLength = macOSMasterIndication(mi);
    apple80211_awdl_oob_request oob;
    oobRequest(&oob, nullptr, kernelCopy(mi, miLength), uint16_t(miLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess);
    unsigned mifs = 0, psfs = 0;
    for (unsigned i = 0; i < 4; ++i) {
        mbuf_t m = syncFrame(r, 3000 + i);
        uint32_t types[8] = {};
        const auto decoded = parseSync(m, broadcast, types);
        if (decoded.subtype == 3) {
            CHECK(itlAWDLLastBuildMI && hasType(types, 24));
            ++mifs;
        } else {
            CHECK(decoded.subtype == 0 && !itlAWDLLastBuildMI && !hasType(types, 24));
            ++psfs;
        }
        mbuf_freem(m);
    }
    CHECK(mifs == 2 && psfs == 2);
    // The HAL's schedule is the one that goes out: a template with its own channel sequence (18) is refused, and
    // so is one whose TLVs run past its end. Nothing leaks either way.
    uint8_t withSequence[64] = {18, 3, 0, 1, 2, 3, 21, 2, 0, 0x3e, 8};
    t = {1, 11, kernelCopy(withSequence, 11)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
    for (unsigned i = 0; i < 2; ++i)
        if (mbuf_t m = syncFrame(r, 4000 + i, i ? kIOReturnSuccess : kIOReturnBadArgument)) {
            uint32_t types[8] = {};
            CHECK(parseSync(m, broadcast, types).subtype == 3 && itlAWDLLastBuildMI);   // the MIF is macOS's MI
            mbuf_freem(m);
        }
    uint8_t overrun[8] = {6, 16, 0, 1, 2};
    t = {1, 5, kernelCopy(overrun, 5)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
    syncFrame(r, 5000, kIOReturnBadArgument);
    CHECK(Model::liveMbufs.empty());
    // The largest template IO80211 can store: the frame still fits the 2048-byte mbuf, or isn't sent; never more.
    size_t big = 0;
    while (big + 3 + 255 <= ItlAWDLFrameTemplate::capacity) {
        tlvs[big] = 2; tlvs[big + 1] = 255; tlvs[big + 2] = 0;
        memset(tlvs + big + 3, 0x20, 255);
        big += 3 + 255;
    }
    t = {1, uint32_t(big), kernelCopy(tlvs, big)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
    for (unsigned i = 0; i < 2; ++i) {
        Gate g;
        mbuf_t m = nullptr;
        const IOReturn result = itlAWDLBuildSyncProbe(r.controller, &m, 6000 + i);
        if (result == kIOReturnSuccess) {
            uint32_t types[8] = {};
            parseSync(m, broadcast, types);
            mbuf_freem(m);
        } else {
            CHECK(!m && result == kIOReturnError);
        }
    }
    CHECK(Model::liveMbufs.empty());
    // No mbuf, and a caller that already holds one.
    t = {1, uint32_t(tlvLength), kernelCopy(macOSTemplate(tlvs) ? tlvs : tlvs, tlvLength)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
    Model::failMbufAfter = 0;
    syncFrame(r, 7000, kIOReturnNoMemory);
    {
        Gate g;
        mbuf_t busy = reinterpret_cast<mbuf_t>(0x10);
        CHECK(itlAWDLBuildSyncProbe(r.controller, &busy, 7001) == kIOReturnBadArgument);
    }
    const std::string counters = a->property("ItlwmAWDLLegacyCounters");
    (void)counters;
    r.finish();
    puts("  sync frames: PSF and MIF from macOS's template and MI parse as AWDL action frames; bad templates refused");
}

static void unicastMI()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    apple80211_awdl_sync_params params = {1, 16, 16, 3, 110, 0};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_PARAMS, &params) == kIOReturnSuccess);
    uint8_t tlvs[256], mi[256];
    const size_t tlvLength = macOSTemplate(tlvs), miLength = macOSMasterIndication(mi);
    apple80211_awdl_sync_frame_template t = {1, uint32_t(tlvLength), kernelCopy(tlvs, tlvLength)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
    apple80211_awdl_oob_request oob;
    oobRequest(&oob, kPeer, kernelCopy(mi, miLength), uint16_t(miLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_REQUEST, &oob) == kIOReturnSuccess && itlAWDLUmiPending == 1);
    // Held until the HAL says the peer's window is open.
    mbuf_t m = syncFrame(r, Model::nowNS / 1000);
    uint32_t types[8] = {};
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    parseSync(m, broadcast, types);
    mbuf_freem(m);
    itlAWDLUmiGo = 1;
    m = syncFrame(r, Model::nowNS / 1000 + 1000);
    memset(types, 0, sizeof(types));
    CHECK(parseSync(m, kPeer, types).subtype == 3 && hasType(types, 24) && !itlAWDLUmiPending);
    mbuf_freem(m);
    // Too late (the peer's window it was meant for has gone): not sent; the frame is an ordinary one.
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_REQUEST, &oob) == kIOReturnSuccess && itlAWDLUmiPending == 1);
    m = syncFrame(r, Model::nowNS / 1000 + 3000000);
    memset(types, 0, sizeof(types));
    parseSync(m, broadcast, types);
    mbuf_freem(m);
    // A group peer, a user pointer and a malformed body are refused.
    oobRequest(&oob, kGroup, kernelCopy(mi, miLength), uint16_t(miLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_REQUEST, &oob) == kIOReturnSuccess && !itlAWDLUmiPending);
    oobRequest(&oob, kPeer, reinterpret_cast<void *>(0x2000), uint16_t(miLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_REQUEST, &oob) == kIOReturnSuccess && !itlAWDLUmiPending);
    oobRequest(&oob, kPeer, kernelCopy(tlvs, tlvLength), uint16_t(tlvLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_REQUEST, &oob) == kIOReturnSuccess && !itlAWDLUmiPending);
    {
        Gate g;
        itlAWDLServiceTransmit(r.controller);
    }
    r.finish();
    puts("  unicast MI (-itlawdlumi): sent to the peer when the HAL says so, stale and bad ones dropped");
}

static void notAccepted()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    CHECK(a->property("ItlwmAWDLNativeUp").empty());
    apple80211_awdl_sync_enabled e = {1, 0, 1};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_ENABLED, &e) == kIOReturnUnsupported &&
          a->property("ItlwmAWDLLastUnsupported") == "setAWDL_SYNC_ENABLED");
    e.enabled = 0;
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_ENABLED, &e) == kIOReturnSuccess);
    apple80211_awdl_sync_state s = {1, 3};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_STATE, &s) == kIOReturnUnsupported);
    s.state = 1;
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_STATE, &s) == kIOReturnSuccess);
    uint8_t buffer[0x40] = {};
    for (int request : {APPLE80211_IOC_AWDL_ELECTION_PARAMS, APPLE80211_IOC_AWDL_AWDL_ADVERTISERS,
                        APPLE80211_IOC_AWDL_PEER_TRAFFIC_REGISTRATION, APPLE80211_IOC_AWDL_AF_TX_MODE,
                        APPLE80211_IOC_AWDL_MIN_RATE, APPLE80211_IOC_AWDL_AES_KEY})
        CHECK(r.set(request, buffer) == kIOReturnUnsupported);
    CHECK(r.get(APPLE80211_IOC_AWDL_AF_TX_MODE, buffer) == kIOReturnUnsupported);
    apple80211_awdl_oob_request oob;
    oobRequest(&oob, kPeer, kernelCopy(buffer, 8), 8);
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnUnsupported);
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_REQUEST, &oob) == kIOReturnUnsupported);
    // -itlpeercache is set in this scenario, but awdl0 isn't accepting requests: the cache is refused too.
    uint8_t cache[0x1d0] = {};
    CHECK(r.set(APPLE80211_IOC_PEER_CACHE_CONTROL, cache) == kIOReturnUnsupported && Hal::cacheChanges == 0);
    itlAWDLLegacyWatchdog(r.controller);
    CHECK(a->peerManager->events.empty());
    r.finish();
    puts("  -itlawdlnonativeup: the peer manager kept inactive, as before");
}

static void noData()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    CHECK(a->property("ItlwmAWDLTxQueueFrames").empty());
    uint8_t eth[1600], frame[1700];
    const size_t ethLength = ethernet(eth, kPeer, kMac, 100, 1);
    {
        Gate g;
        send(a, eth, ethLength, 1, 1);
        mbuf_t out = nullptr;
        CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnNotFound && !out);
        uint8_t in[1600];
        const size_t inLength = ethernet(in, kMac, kPeer, 100, 2);
        itlAWDLObserveData(r.controller, frame, peerData(frame, in, inLength, 1));
        CHECK(a->peerManager->packets.empty() && itlAWDLRxDisabled == 1);
    }
    r.finish();
    puts("  -itlawdlnocoexdata: awdl0's packets dropped and freed, received data not delivered");
}

static void noInterface()
{
    Rig r;
    CHECK(r.create() == kIOReturnUnsupported && !r.controller->fAWDLInterface);
    IO80211VirtualInterface *v = nullptr;
    ether_addr address;
    memcpy(&address, kMac, 6);
    CHECK(!r.controller->attachVirtualInterface(&v, &address, APPLE80211_VIF_AWDL, true) && !v);
    r.finish();
    puts("  -itlawdlnoiface: awdl0 stays the family's");
}

static void unverified()
{
    Hal::verified = false;
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    CHECK(a->property("ItlwmAWDLMiState") == "blocked: build not verified");
    uint8_t mi[256];
    const size_t miLength = macOSMasterIndication(mi);
    apple80211_awdl_oob_request oob;
    oobRequest(&oob, nullptr, kernelCopy(mi, miLength), uint16_t(miLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess && a->property("ItlwmAWDLMiLength").empty());
    r.finish();
    Hal::forced = true;   // -itlawdlanybuild
    Rig forced;
    CHECK(forced.create() == kIOReturnSuccess && forced.awdl()->property("ItlwmAWDLMiState") == "on");
    forced.finish();
    puts("  unverified build: the master indication isn't copied, unless forced");
}

static void failures()
{
    {   // No lock: awdl0 isn't created, nothing is left behind.
        Rig r;
        Model::failLockAfter = 0;
        CHECK(r.create() == kIOReturnError && !r.controller->fAWDLInterface);
        CHECK(r.controller->property("ItlwmAWDLFactoryStage") == "initialization-failed");
        CHECK(_fWorkloop->references == 1);
        r.finish();
    }
    {   // No transmit queue: awdl0 works, its packets are dropped.
        Rig r;
        Model::failMallocAfter = 0;
        CHECK(r.create() == kIOReturnSuccess);
        auto *a = r.awdl();
        CHECK(a->property("ItlwmAWDLTxQueueFrames") == "0" && a->property("ItlwmAWDLTxParkFrames") == "2048");
        uint8_t eth[1600];
        {
            Gate g;
            send(a, eth, ethernet(eth, kPeer, kMac, 100, 1), 1, 1);
        }
        r.finish();
    }
    {   // No parking: a held peer's frame waits at the head instead, nothing is lost.
        Rig r;
        Model::failMallocAfter = 1;
        CHECK(r.create() == kIOReturnSuccess);
        auto *a = r.awdl();
        CHECK(a->property("ItlwmAWDLTxParkFrames") == "0");
        uint8_t eth[1600], eth2[1600];
        {
            Gate g;
            send(a, eth, ethernet(eth, kPeer, kMac, 1300, 1), 1, 0);
            send(a, eth2, ethernet(eth2, kPeer2, kMac, 100, 2), 1, 0);
            mbuf_t out = nullptr;
            CHECK(itlAWDLBuildTransmit(r.controller, &out, kPeer) == kIOReturnNotFound &&
                  itlAWDLTransmitQueued(r.controller) == 2);
            CHECK(itlAWDLBuildTransmit(r.controller, &out) == kIOReturnSuccess && unwrap(out)[54] == 1);
            mbuf_freem(out);
        }
        r.finish();
    }
    {   // No memory for the master indication's copy, or for a sync frame's snapshot: nothing kept, nothing leaked.
        Rig r;
        CHECK(r.create() == kIOReturnSuccess);
        uint8_t mi[256], tlvs[256];
        const size_t miLength = macOSMasterIndication(mi), tlvLength = macOSTemplate(tlvs);
        apple80211_awdl_oob_request oob;
        oobRequest(&oob, nullptr, kernelCopy(mi, miLength), uint16_t(miLength));
        Model::failMallocAfter = 0;
        CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess &&
              r.awdl()->property("ItlwmAWDLMiLength").empty());
        apple80211_awdl_sync_frame_template t = {1, uint32_t(tlvLength), kernelCopy(tlvs, tlvLength)};
        CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
        Model::failMallocAfter = 0;
        syncFrame(r, 1000, kIOReturnNoMemory);
        CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess);
        for (int after = 0; after < 3; ++after) {   // the MI's copy, its TLV scratch, the snapshot
            Model::failMallocAfter = after;
            Gate g;
            mbuf_t m = nullptr;
            itlAWDLBuildSyncProbe(r.controller, &m, 2000 + after);
            if (m)
                mbuf_freem(m);
        }
        Model::failMallocAfter = -1;
        r.finish();
    }
    puts("  allocation failures: no lock, no queue, no parking, no copies; nothing leaked or freed twice");
}

static void availabilityWindows()
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    itlAWDLLegacyWatchdog(r.controller);
    CHECK(Model::liveTimers.size() == 1 && _fWorkloop->sources.size() == 1);
    IOTimerEventSource *timer = *Model::liveTimers.begin();
    CHECK(timer->armed && timer->timeoutUS == 100000 && r.controller->property("ItlwmAWDLBuildCheck") == "verified");
    // Each window: END (43, 40 bytes) then START (41, 36 bytes) on awdl0; the next one when the HAL says, 2..200 ms.
    Hal::awNextUS = 500;
    CHECK(timer->fire());
    CHECK(a->messages.size() == 2 && a->messages[0].type == APPLE80211_M_AWDL_AVAILABILITY_WINDOW_END &&
          a->messages[0].data.size() == 40 && a->messages[1].type == APPLE80211_M_AWDL_AVAILABILITY_WINDOW_START &&
          a->messages[1].data.size() == 36);
    // The start's +4 is the sync role, which 13.7.8's peer manager takes as its sync state (0 drops every received
    // action frame): 1 while the driver is its own master, 2 once it follows a peer. The HAL's other bytes stay.
    uint32_t role = 0;
    memcpy(&role, a->messages[1].data.data() + 4, sizeof(role));
    CHECK(role == 1 && a->messages[1].data[3] == 0x41 && a->messages[1].data[8] == 0x41);
    CHECK(timer->armed && timer->timeoutUS == 2000);
    Hal::awNextUS = 1000000000;
    itlAWDLAwStartFollowing = 1;
    CHECK(timer->fire() && timer->timeoutUS == 200000);
    CHECK(a->messages.size() == 4 && a->messages[3].type == APPLE80211_M_AWDL_AVAILABILITY_WINDOW_START);
    memcpy(&role, a->messages[3].data.data() + 4, sizeof(role));
    CHECK(role == 2);
    Hal::awStart = false;
    CHECK(timer->fire() && a->messages.size() == 5 && timer->armed);
    Hal::awStart = true;
    for (unsigned tick = 0; tick < 5; ++tick)
        itlAWDLLegacyWatchdog(r.controller);
    CHECK(Model::liveTimers.size() == 1 &&
          r.controller->property("ITLAWDLAwStartPosts") == "posted 2 idle 1; sync role 2 (1 master, 2 slave)");
    itlAWDLAwStartFollowing = 0;
    // awdl0 deleted: the timer keeps running, posting nothing.
    CHECK(r.destroy() == kIOReturnSuccess);
    CHECK(timer->fire() && timer->armed);
    // The controller stops (AirportItlwm::stop): the timer goes before the HAL does.
    itlAWDLLegacyStop(r.controller);
    CHECK(Model::liveTimers.empty() && _fWorkloop->sources.empty());
    // The watchdog runs on its own work loop until releaseAll cancels it, after stop() and after releaseAll has
    // stopped the timer again: a tick in between must not start the timer again, as it would then read the HAL
    // after it was released and fire on a controller that's gone.
    itlAWDLLegacyWatchdog(r.controller);
    CHECK(Model::liveTimers.empty() && _fWorkloop->sources.empty());
    // Not even when IO80211 asks for awdl0 again while the controller stops: only start() clears the stopped state.
    CHECK(r.create() == kIOReturnSuccess);
    itlAWDLLegacyWatchdog(r.controller);
    CHECK(Model::liveTimers.empty() && _fWorkloop->sources.empty());
    itlAWDLLegacyStop(r.controller);   // releaseAll
    itlAWDLLegacyWatchdog(r.controller);
    CHECK(Model::liveTimers.empty() && _fWorkloop->sources.empty());
    r.finish();
    // A controller started after that (a later match in the same load) gets its timer again: its start() clears the
    // stopped state before its watchdog exists.
    Rig next;
    CHECK(next.create() == kIOReturnSuccess);
    itlAWDLLegacyWatchdog(next.controller);
    CHECK(Model::liveTimers.size() == 1);
    CHECK((*Model::liveTimers.begin())->fire() && next.awdl()->messages.size() == 2);
    next.finish();
    puts("  -itlawstart: window events on awdl0, clamped period, stopped before the HAL goes and never restarted after");
}

// ---- The peer cache (-itlpeercache), against the model of 13.7.8's (kernel_model.hpp).

// IO80211P2PDataPathManager::sendIoctlToCachePeer as 13.7.8's: the 464-byte request, version +0, opcode +4, peer +8.
// An add awdl0 accepts counts the peer as cached, and as "being cached" until the chip's indication.
static SInt32 cacheRequest(Rig &r, uint32_t opcode, const uint8_t *peer)
{
    uint8_t control[0x1d0] = {};
    put32(control, 1);
    put32(control + 4, opcode);
    memcpy(control + 8, peer, 6);
    ItlModelPeerManager *pm = r.awdl()->peerManager;
    ++pm->inRequest;
    const SInt32 result = r.set(APPLE80211_IOC_PEER_CACHE_CONTROL, control);
    --pm->inRequest;
    if (result == kIOReturnSuccess && opcode == 0) {
        ++pm->cachedCount;
        ItlModelPeerManager::Address address;
        memcpy(address.data(), peer, 6);
        pm->beingCached.push_back(address);
    }
    return result;
}

// awTimer: -itlawstart too, so the AW-start timer posts the indications; else the watchdog does, each second.
static void peerCache(bool awTimer)
{
    Rig r;
    CHECK(r.create() == kIOReturnSuccess);
    auto *a = r.awdl();
    ItlModelPeerManager *pm = a->peerManager;
    CHECK(a->property("ITLAWDLPeerCache") == "on, no requests yet");
    itlAWDLLegacyWatchdog(r.controller);
    CHECK(Model::liveTimers.size() == (awTimer ? 1u : 0u));
    IOTimerEventSource *timer = awTimer ? *Model::liveTimers.begin() : nullptr;
    auto tick = [&] {
        if (timer)
            CHECK(timer->fire());
        else
            itlAWDLLegacyWatchdog(r.controller);
    };

    // An add: accepted and counted. Its indication isn't posted inside the request, but at the driver's next tick.
    CHECK(cacheRequest(r, 0, kPeer) == kIOReturnSuccess);
    CHECK(pm->cachedCount == 1 && pm->beingCached.size() == 1 && pm->events.empty());
    CHECK(Hal::cacheChanges == 1 && Hal::cacheLastOp == 0 && !memcmp(Hal::cacheLastPeer, kPeer, 6));
    tick();
    CHECK(pm->events.size() == 1 && pm->events[0] == 51 && pm->addIndications == 1 && pm->beingCached.empty());
    CHECK(a->property("ITLAWDLPeerCache") ==
          "adds 1 updates 0 deletes 0 other 0 refused 0; last op 0 ver 1 peer ..:04:05; indications posted 1 lost 0");
    tick();
    CHECK(pm->events.size() == 1);   // nothing more owed
    // An update (the peer's capabilities or channel sequence changed): indication 1 again, the count unchanged.
    CHECK(cacheRequest(r, 6, kPeer) == kIOReturnSuccess);
    tick();
    CHECK(pm->cachedCount == 1 && pm->addIndications == 2);
    // A delete: the count falls with its indication. The handler may cache a waiting peer from inside
    // (handlePeerDeleteIndication); that request is accepted, and its own indication follows in the same tick.
    pm->onDeleteIndication = [&] {
        pm->onDeleteIndication = nullptr;
        CHECK(cacheRequest(r, 0, kPeer2) == kIOReturnSuccess);
    };
    CHECK(cacheRequest(r, 2, kPeer) == kIOReturnSuccess && pm->cachedCount == 1);
    tick();
    CHECK(pm->deleteIndications == 1 && pm->cachedCount == 1 && pm->addIndications == 3 && pm->beingCached.empty());
    CHECK(pm->events.size() == 4 && Hal::cacheChanges == 4 && Hal::cacheLastOp == 0 &&
          !memcmp(Hal::cacheLastPeer, kPeer2, 6));
    // The chip's own opcodes (1 and 3) aren't requests: refused, and nothing is owed for them.
    CHECK(cacheRequest(r, 1, kPeer) == kIOReturnUnsupported && cacheRequest(r, 3, kPeer) == kIOReturnUnsupported);
    tick();
    CHECK(pm->events.size() == 4 && Hal::cacheChanges == 4);
    // Room for 16 indications: a request with none left is refused, so IO80211 doesn't count an add that would never
    // be confirmed. One tick posts all 16.
    for (unsigned i = 0; i < 16; ++i)
        CHECK(cacheRequest(r, 6, kPeer2) == kIOReturnSuccess);
    CHECK(cacheRequest(r, 0, kPeer) == kIOReturnNoResources && pm->cachedCount == 1);
    tick();
    CHECK(pm->addIndications == 3 + 16 && pm->cachedCount == 1 && pm->beingCached.empty());
    CHECK(a->property("ITLAWDLPeerCache") ==
          "adds 2 updates 17 deletes 1 other 2 refused 1; last op 0 ver 1 peer ..:04:05; indications posted 20 lost 1");
    // With AWDL off, 13.7.8 ignores the indication ("Ignoring cache operation"); the driver posts it all the same.
    pm->awdlOn = false;
    CHECK(cacheRequest(r, 2, kPeer2) == kIOReturnSuccess);
    tick();
    CHECK(pm->ignored == 1 && pm->cachedCount == 1);
    pm->awdlOn = true;
    CHECK(pm->stray == 0);
    // awdl0 deleted while an indication is owed: nothing is posted to it, and nothing is left over.
    CHECK(cacheRequest(r, 0, kPeer) == kIOReturnSuccess);
    CHECK(r.destroy() == kIOReturnSuccess);
    tick();
    r.finish();
    printf("  peer cache (%s): adds, updates and deletes accepted, each indication posted once, outside IO80211's "
           "request\n", awTimer ? "AW-start timer" : "watchdog");
}

// ---- Bounded fuzzing: the peer manager's requests and the air's frames, mutated, against one awdl0.
struct Random {
    uint64_t s;
    uint32_t next() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return uint32_t(s >> 11); }
    uint32_t below(uint32_t n) { return n ? next() % n : 0; }
};

static void fuzz()
{
    static const int kRequests[] = {
        APPLE80211_IOC_AWDL_SYNC_ENABLED, APPLE80211_IOC_AWDL_SYNC_STATE, APPLE80211_IOC_AWDL_SYNC_PARAMS,
        APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, APPLE80211_IOC_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS,
        APPLE80211_IOC_AWDL_ELECTION_ID, APPLE80211_IOC_AWDL_ELECTION_METRIC, APPLE80211_IOC_AWDL_BSSID,
        APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, APPLE80211_IOC_AWDL_MASTER_CHANNEL,
        APPLE80211_IOC_AWDL_SECONDARY_MASTER_CHANNEL, APPLE80211_IOC_AWDL_ELECTION_RSSI_THRESHOLDS,
        APPLE80211_IOC_AWDL_PRESENCE_MODE, APPLE80211_IOC_AWDL_ELECTION_PARAMS, APPLE80211_IOC_AWDL_AWDL_ADVERTISERS,
        APPLE80211_IOC_AWDL_PEER_TRAFFIC_REGISTRATION, APPLE80211_IOC_AWDL_AF_TX_MODE,
        APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, APPLE80211_IOC_AWDL_OOB_REQUEST, APPLE80211_IOC_PEER_CACHE_CONTROL,
        APPLE80211_IOC_PEER_CACHE_MAXIMUM_SIZE, APPLE80211_IOC_AWDL_MIN_RATE};
    unsigned cases = 0;
    for (uint64_t seed : {0x1234567ULL, 0x9e3779b97f4a7c15ULL, 0x5151ULL}) {
        Random rnd{seed};
        gArenaUsed = 0;
        Rig r;
        CHECK(r.create() == kIOReturnSuccess);
        auto *a = r.awdl();
        uint8_t tlvs[256], mi[256];
        const size_t tlvLength = macOSTemplate(tlvs), miLength = macOSMasterIndication(mi);
        uint8_t *arena = kernelCopy(nullptr, 0x2000);
        for (unsigned step = 0; step < 6000; ++step, ++cases) {
            if ((step & 1023) == 1023)
                gArenaUsed = size_t(arena - gArena) + 0x2000;   // keep the arena from filling
            Model::nowNS += 1000000ULL * rnd.below(50);
            itlAWDLUmiGo = rnd.below(2);
            itlAWDLForceMI = rnd.below(4) == 0;
            Gate g;
            switch (rnd.below(6)) {
            case 0: {   // a request: IO80211's buffer is at least the struct, filled from a valid one or at random
                alignas(8) uint8_t buffer[0x800];
                for (auto &b : buffer)
                    b = uint8_t(rnd.next());
                put32(buffer, rnd.below(3));   // the version: mostly 0 or 1
                // Pointer fields (template +8, OOB +0x30): sometimes into the arena, sometimes not.
                // The pointed-to bytes: macOS's template or MI with its own length (half the time intact), or a
                // length that doesn't match them.
                const bool isMI = rnd.below(2);
                memcpy(arena, isMI ? mi : tlvs, isMI ? miLength : tlvLength);
                size_t length = isMI ? miLength : tlvLength;
                if (!rnd.below(3))
                    length = rnd.below(0x800);
                if (rnd.below(2))
                    for (unsigned flips = 1 + rnd.below(3); flips; --flips)
                        arena[rnd.below(uint32_t(miLength))] = uint8_t(rnd.next());
                void *pointer = rnd.below(4) ? static_cast<void *>(arena) : reinterpret_cast<void *>(uintptr_t(rnd.next()) << 3);
                memcpy(buffer + 8, &pointer, sizeof(pointer));
                memcpy(buffer + 4, &length, 4);
                memcpy(buffer + 0x30, &pointer, sizeof(pointer));
                const uint16_t length16 = uint16_t(length);
                memcpy(buffer + 0x28, &length16, 2);
                const int request = kRequests[rnd.below(sizeof(kRequests) / sizeof(kRequests[0]))];
                if (request == APPLE80211_IOC_AWDL_OOB_REQUEST && rnd.below(2))
                    memcpy(buffer + 4, kPeer, 6);   // the unicast MI's peer, over the template's length
                Gate inner;
                // Reads of what awdl0 only takes as a write (the template, the OOB requests) go on to the
                // controller, as they did before; everything else is answered here.
                const bool write = rnd.below(3);
                const SInt32 result = r.controller->apple80211VirtualRequest(write ? SIOCSA80211 : SIOCGA80211,
                                                                             request, a, buffer);
                CHECK(result != kItlModelControllerAnswered || !write ||
                      request == APPLE80211_IOC_PEER_CACHE_MAXIMUM_SIZE);
                break;
            }
            case 1: {   // an action frame, mutated
                uint8_t frame[2048];
                const size_t length = peerAction(frame, kPeer, uint8_t(rnd.below(2) * 3), rnd.below(300));
                for (unsigned flips = rnd.below(6); flips; --flips)
                    frame[24 + rnd.below(uint32_t(length - 24))] = uint8_t(rnd.next());
                const size_t span = rnd.below(8) ? length : rnd.below(uint32_t(length + 8));
                mbuf_t m = halPacket(frame, length);
                if (span <= length) {
                    mbuf_setlen(m, span + 4);
                    itlAWDLReceiveAction(r.controller, m, span, rnd.below(200), int32_t(rnd.next()));
                }
                mbuf_freem(m);
                break;
            }
            case 2: {   // a data frame, mutated
                uint8_t eth[1600], frame[1700];
                const size_t ethLength = ethernet(eth, rnd.below(4) ? kMac : kGroup, kPeer, rnd.below(1461), 1);
                size_t length = peerData(frame, eth, ethLength, uint16_t(rnd.next()), rnd.below(2), rnd.below(3) == 0);
                for (unsigned flips = rnd.below(4); flips; --flips)
                    frame[rnd.below(uint32_t(length))] = uint8_t(rnd.next());
                if (!rnd.below(4))
                    length = rnd.below(uint32_t(length + 1));
                const size_t before = a->peerManager->packets.size();
                itlAWDLObserveData(r.controller, frame, length);
                if (a->peerManager->packets.size() > before) {
                    const auto &p = a->peerManager->packets.back();
                    CHECK(p.size() >= 14 + 40 && p.size() <= 1514 && p[12] == 0x86 && p[13] == 0xdd);
                }
                break;
            }
            case 3: {   // awdl0's output
                uint8_t eth[1600];
                size_t length = ethernet(eth, rnd.below(3) ? kPeer : rnd.below(2) ? kPeer2 : kGroup, kMac,
                                         rnd.below(1461), uint8_t(step));
                if (!rnd.below(8))
                    length = rnd.below(1600);
                if (!rnd.below(8))
                    eth[rnd.below(uint32_t(length ? length : 1))] ^= uint8_t(rnd.next());
                mbuf_t m = itlModelChain(eth, length ? length : 1, 1 + rnd.below(3));
                if (!length)
                    mbuf_pkthdr_setlen(m, 0);
                if (rnd.below(2)) {
                    a->outputPacket(m, nullptr);
                } else {
                    --_fWorkloop->gateDepth;   // from IO80211's output thread
                    a->outputPacket(m, nullptr);
                    ++_fWorkloop->gateDepth;
                }
                break;
            }
            case 4: {   // the HAL pops
                mbuf_t out = nullptr;
                ItlAWDL::TxPassList pass;
                pass.active = rnd.below(4) == 0;
                if (rnd.below(2))
                    pass.add(kPeer2);
                const IOReturn result = rnd.below(4)
                    ? itlAWDLBuildTransmit(r.controller, &out, rnd.below(2) ? kPeer : nullptr, rnd.below(2), &pass, nullptr)
                    : itlAWDLBuildTransmitFor(r.controller, &out, kPeer, 600 + rnd.below(1500));
                if (result == kIOReturnSuccess) {
                    CHECK(out);
                    unwrap(out);
                    mbuf_freem(out);
                } else {
                    CHECK(!out);
                }
                itlAWDLServiceTransmit(r.controller);
                break;
            }
            default: {   // a sync frame
                mbuf_t m = nullptr;
                if (itlAWDLBuildSyncProbe(r.controller, &m, Model::nowNS / 1000) == kIOReturnSuccess) {
                    const auto *f = static_cast<const uint8_t *>(mbuf_data(m));
                    ItlAWDL::ActionFrame decoded = {};
                    CHECK(ItlAWDL::parseAction(f, mbuf_len(m), &decoded) == ItlAWDL::ParseResult::Valid && decoded.hasSync);
                    CHECK(wholeTLVs(f, 40, mbuf_len(m)));
                    mbuf_freem(m);
                } else {
                    CHECK(!m);
                }
                break;
            }
            }
            CHECK(Model::liveMbufs.empty());
        }
        {
            Gate g;
            itlAWDLServiceTransmit(r.controller);
        }
        // The fuzz has to reach the deep paths, not only the early refusals.
        const std::string counters = a->property("ItlwmAWDLLegacyCounters");
        for (const char *none : {"accepted 0 ", "popped 0 ", "parked 0 ", "rx frames to peer manager 0 ",
                                 "data delivered 0;", "sync built 0 ", "(MI 0,", "PSF 0)", "MI updates 0 ",
                                 "UMI 0 ", "sent 0 "})
            CHECK(counters.find(none) == std::string::npos);
        r.finish();
    }
    printf("  fuzz: %u mutated requests, action frames, data frames, outputs, pops and sync frames (3 seeds)\n", cases);
}

// ---- The peer's view: 13.7.8's peer manager builds TLVs 7 and 17 of the template from awdl0's HT and VHT answers,
// and an Apple peer's wifip2pd parses every TLV of each of our action frames its kernel forwards (event 48). A frame
// it can't parse is dropped, and the sender never becomes a peer: wifip2pd posts no presence for it, and that
// peer's kernel drops all the sender's data (IO80211AWDLPeer::inputPacket, "could not be stashed").

// 13.7.8's IO80211AWDLPeerManager::configure, run at each AWDL enable, as far as TLVs 7 and 17 go.
// IO80211PeerManager::getHtCapabilityIE keeps the 28 bytes from hc_id at +380 and sets +408 to the index of the last
// nonzero one, plus one. IO80211AWDLPeerManager::buildEnhDataRateTlv writes two zero bytes, then +408 bytes from +382
// (hc_cap on). getVHtCapabilityIE keeps the 14 bytes after the version, which TLV 17 carries.
struct LegacyRateTLVs {
    uint8_t ht[2 + 28];
    size_t htLength;
    uint8_t vht[14];
};
static LegacyRateTLVs legacyConfigure(Rig &r)
{
    LegacyRateTLVs out = {};
    apple80211_ht_capability ht;
    memset(&ht, 0xee, sizeof(ht));
    CHECK(r.get(APPLE80211_IOC_HT_CAPABILITY, &ht) == kIOReturnSuccess);
    uint8_t kept[30] = {};   // +380 on: the 28 bytes, then +408 itself, which a full count copies too
    memcpy(kept, reinterpret_cast<const uint8_t *>(&ht) + 4, 28);
    uint32_t count = 0;
    for (uint32_t i = 0; i < 28; ++i)
        if (kept[i])
            count = i + 1;
    kept[28] = uint8_t(count);
    memcpy(out.ht + 2, kept + 2, count);
    out.htLength = 2 + count;
    apple80211_vht_capability vht;
    memset(&vht, 0xee, sizeof(vht));
    CHECK(r.get(APPLE80211_IOC_VHT_CAPABILITY, &vht) == kIOReturnSuccess);
    memcpy(out.vht, reinterpret_cast<const uint8_t *>(&vht) + 4, 14);
    return out;
}

// macOS's template in the order the iMac received it (2026-12-06): data path state (12), HT (7), sync tree (20), VHT
// (17), version (21), service parameters (6). With `election`, the master indication: the same and an election (24).
static size_t legacyTemplate(uint8_t *out, const LegacyRateTLVs &rates, bool election = false)
{
    size_t n = 0;
    auto tlv = [&](uint8_t type, const uint8_t *value, size_t length) {
        out[n++] = type; out[n++] = uint8_t(length); out[n++] = uint8_t(length >> 8);
        memcpy(out + n, value, length);
        n += length;
    };
    uint8_t fill[48];
    memset(fill, 0x0c, sizeof(fill));
    tlv(12, fill, 47);
    tlv(7, rates.ht, rates.htLength);
    tlv(20, kMac, 6);
    tlv(17, rates.vht, sizeof(rates.vht));
    const uint8_t version[2] = {0x3e, 8};
    tlv(21, version, 2);
    memset(fill, 0, sizeof(fill));
    tlv(6, fill, 9);
    if (election) {
        memset(fill, 0x18, sizeof(fill));
        tlv(24, fill, 40);
    }
    return n;
}

// An Apple peer's wifip2pd on the TLVs of one of our action frames (CoreP2P/IO80211Driver.swift, event 48), for the
// fields our capability answers decide. Its types, from wifip2pd's Swift field metadata (22H730): TLV 7 is {junk:
// UInt16, info: UInt16, ampduParameters: UInt8, mcs: Data}; TLV 17 is a VHT Capabilities element, {info: UInt32,
// rxMCSMap, rxHighLGIRate, txMCSMap, txHighLGIRate: UInt16}. That the MCS map can't be empty is what hardware showed,
// not read from wifip2pd's code: an iMac logged "Failed to parse event[48]" for every frame whose TLV 7 ended at the
// A-MPDU byte (kCapturedRefused below, 2026-12-06), and AirDrop worked once TLV 7 carried the map.
enum class PeerParse { Accepted, BrokenTLV, HtNoMcs, VhtShort };
static PeerParse wifip2pdParse(const uint8_t *p, size_t length)
{
    for (size_t offset = 0; offset < length;) {
        if (length - offset < 3)
            return PeerParse::BrokenTLV;
        const size_t count = ItlAWDL::read16(p + offset + 1);
        if (count > length - offset - 3)
            return PeerParse::BrokenTLV;
        const uint8_t *value = p + offset + 3;
        if (p[offset] == 7 && count < 2 + 2 + 1 + 1)
            return PeerParse::HtNoMcs;
        if (p[offset] == 17 && (count < 2 + 12 || value[0] != 191 || value[1] < 12))
            return PeerParse::VhtShort;
        offset += 3 + count;
    }
    return PeerParse::Accepted;
}
// A TLV's value in a TLV stream; nullptr if it isn't there.
static const uint8_t *findTLV(const uint8_t *p, size_t length, uint8_t type, size_t *count)
{
    for (size_t offset = 0; offset + 3 <= length;) {
        const size_t n = ItlAWDL::read16(p + offset + 1);
        if (offset + 3 + n > length)
            return nullptr;
        if (p[offset] == type) {
            *count = n;
            return p + offset + 3;
        }
        offset += 3 + n;
    }
    return nullptr;
}

// One of the X1C8's action frames that the iMac refused on 2026-12-06 (body from the category byte, as event 48
// carried it after its 72-byte header), with the X1C8's AWDL address replaced by kMac. Its TLV 7 is 00 00 62 00 00.
static const uint8_t kCapturedRefused[] =
    "\x7f\x00\x17\xf2\x08\x10\x00\x00\x53\x18\x50\x6c\x2f\x18\x50\x6c\x04\x49\x00\x2c\x3a\x00\x2c\x00\x10\x00\x6e\x00\x00\x18\x10\x00\x10\x00\x0a\x00\x03\x03\x03\x03\x0a\x11\x22\x33\x44\x55\x04\x00"
    "\x40\xb1\x00\x00\x0f\x01\x00\x03\xff\xff\x1b\x2c\x00\x00\x1b\x2c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1b\x2c\x1b\x2c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05\x15\x00\x00"
    "\x00\x00\x00\x00\x0a\x11\x22\x33\x44\x55\x18\x02\x00\x00\x18\x02\x00\x00\x00\x00\x12\x29\x00\x0f\x03\x00\x03\xff\xff\x2c\x80\x00\x00\x2c\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x2c"
    "\x80\x2c\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x06\x09\x00\x00\x00\x00\x38\x00\x00\x00\x00\x00\x18\x28\x00\x0a\x11\x22\x33\x44\x55\x0a\x11\x22\x33\x44\x55\xe6\x01\x00\x00\x00"
    "\x00\x00\x00\x18\x02\x00\x00\x18\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xe6\x01\x00\x00\x0c\x2f\x00\x23\x9f\x44\x45\x00\x03\x00\x00\x00\x00\x00\x00\x00\x28\x00\x0a\x11\x22\x33\x44\x55\x04"
    "\x00\x00\x00\x00\x00\x2d\x00\x00\x00\xe6\x01\x00\x00\x79\xb2\x16\x00\x00\xb1\x00\x00\x7f\x03\x00\x00\x07\x05\x00\x00\x00\x62\x00\x00\x11\x0e\x00\xbf\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x15\x02\x00\x71\x01\x14\x06\x00\x0a\x11\x22\x33\x44\x55";

static void hexLine(char *out, size_t size, const uint8_t *p, size_t n)
{
    out[0] = 0;
    for (size_t i = 0, used = 0; i < n && used + 4 <= size; ++i)
        used += size_t(snprintf(out + used, size - used, i ? " %02x" : "%02x", p[i]));
}

static void peerParse(bool oneStream)
{
    // The model against the real refusal: the captured frame is refused for its TLV 7 alone. With that TLV
    // replaced by the one the fixed answer gives, the same frame is accepted.
    {
        const uint8_t *tlvs = kCapturedRefused + 16;
        const size_t length = sizeof(kCapturedRefused) - 1 - 16;
        size_t count = 0;
        const uint8_t *ht = findTLV(tlvs, length, 7, &count);
        const uint8_t refusedHt[] = {0, 0, 0x62, 0, 0};
        CHECK(ht && count == sizeof(refusedHt) && !memcmp(ht, refusedHt, count));
        CHECK(wifip2pdParse(tlvs, length) == PeerParse::HtNoMcs);
        uint8_t patched[512];
        const size_t before = size_t(ht - 3 - tlvs), after = length - before - 3 - count;
        const uint8_t fixedHt[] = {7, 9, 0, 0, 0, 0x6f, 0, 0x1b, 0xff, 0xff, 0, 0};
        memcpy(patched, tlvs, before);
        memcpy(patched + before, fixedHt, sizeof(fixedHt));
        memcpy(patched + before + sizeof(fixedHt), ht + count, after);
        CHECK(wifip2pdParse(patched, before + sizeof(fixedHt) + after) == PeerParse::Accepted);
    }

    Rig r;
    if (oneStream)
        r.controller->fHalService->ic.ic_sup_mcs[1] = 0;
    CHECK(r.create() == kIOReturnSuccess);
    apple80211_awdl_sync_params params = {1, 16, 16, 3, 110, 0};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_PARAMS, &params) == kIOReturnSuccess);
    const LegacyRateTLVs rates = legacyConfigure(r);
    uint8_t tlvs[256], mi[256];
    const size_t tlvLength = legacyTemplate(tlvs, rates), miLength = legacyTemplate(mi, rates, true);
    apple80211_awdl_sync_frame_template t = {1, uint32_t(tlvLength), kernelCopy(tlvs, tlvLength)};
    CHECK(r.set(APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE, &t) == kIOReturnSuccess);
    apple80211_awdl_oob_request oob;
    oobRequest(&oob, nullptr, kernelCopy(mi, miLength), uint16_t(miLength));
    CHECK(r.set(APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST, &oob) == kIOReturnSuccess);

#if defined(ITL_MODEL_OLD_HT_ANSWER)
    // awdl0 before it answered HT and VHT itself: the controller's answers, as the X1C8 sent them.
    const uint8_t wantHt[] = {0, 0, 0x62, 0, 0};
    const uint8_t wantVht[14] = {191, 12};
    const PeerParse want = PeerParse::HtNoMcs;
#else
    const uint8_t wantHt2[] = {0, 0, 0x6f, 0, 0x1b, 0xff, 0xff, 0, 0}, wantHt1[] = {0, 0, 0x6f, 0, 0x1b, 0xff, 0, 0};
    const uint8_t *wantHt = oneStream ? wantHt1 : wantHt2;
    const uint8_t s = oneStream ? 0xfe : 0xfa;
    const uint8_t wantVht[14] = {191, 12, 0x30, 0x00, 0x80, 0x03, s, 0xff, 0, 0, s, 0xff, 0, 0};
    const PeerParse want = PeerParse::Accepted;
#endif
    const size_t wantHtLength = oneStream && want == PeerParse::Accepted ? 8 : want == PeerParse::Accepted ? 9 : 5;
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    unsigned frames = 0, mifs = 0, matching = 0;
    char htText[64] = "", vhtText[64] = "";
    for (unsigned i = 0; i < 6; ++i) {
        mbuf_t m = syncFrame(r, 2000 + i);
        uint32_t types[8] = {};
        const auto decoded = parseSync(m, broadcast, types);
        const auto *f = static_cast<const uint8_t *>(mbuf_data(m));
        const size_t length = mbuf_len(m);
        size_t htCount = 0, vhtCount = 0;
        const uint8_t *ht = findTLV(f + 40, length - 40, 7, &htCount);
        const uint8_t *vht = findTLV(f + 40, length - 40, 17, &vhtCount);
        // macOS's TLVs go out as the peer manager built them: one TLV 7 (ours isn't added next to it) and TLV 17.
        CHECK(ht && htCount == wantHtLength && !memcmp(ht, wantHt, htCount));
        CHECK(findTLV(ht + htCount, size_t(f + length - (ht + htCount)), 7, &htCount) == nullptr);
        CHECK(vht && vhtCount == 14 && !memcmp(vht, wantVht, 14));
        hexLine(htText, sizeof(htText), ht, wantHtLength);
        hexLine(vhtText, sizeof(vhtText), vht, 14);
        if (wifip2pdParse(f + 40, length - 40) == want)
            ++matching;
        mifs += decoded.subtype == 3 && itlAWDLLastBuildMI;
        ++frames;
        mbuf_freem(m);
    }
    CHECK(matching == frames && mifs > 0 && mifs < frames);
    r.finish();
    printf("  peer, %s: TLV 7 %s, TLV 17 %s: wifip2pd %s %u of %u frames (MIFs and PSFs)\n",
           oneStream ? "one stream" : "two streams", htText, vhtText,
           want == PeerParse::Accepted ? "accepts" : "refuses (the iMac's \"Failed to parse event[48]\")",
           matching, frames);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    const std::string scenario = argv[1];
    printf("awdl_legacy_sim %s:\n", scenario.c_str());
    if (scenario == "defaults") {
        lifecycle();
        requests();
        managementReceive();
        dataReceive();
        transmit();
        syncFrames();
    } else if (scenario == "umi") {
        Model::bootArgs = {"-itlawdlumi"};
        unicastMI();
    } else if (scenario == "noaccept") {
        Model::bootArgs = {"-itlawdlnonativeup", "-itlpeercache"};
        notAccepted();
    } else if (scenario == "nodata") {
        Model::bootArgs = {"-itlawdlnocoexdata"};
        noData();
    } else if (scenario == "noiface") {
        Model::bootArgs = {"-itlawdlnoiface"};
        noInterface();
    } else if (scenario == "unverified") {
        unverified();
    } else if (scenario == "failures") {
        failures();
    } else if (scenario == "awstart") {
        Model::bootArgs = {"-itlawstart"};
        availabilityWindows();
    } else if (scenario == "peer") {
        peerParse(false);
    } else if (scenario == "peer1") {
        peerParse(true);
    } else if (scenario == "peercache") {
        Model::bootArgs = {"-itlpeercache", "-itlawstart"};
        peerCache(true);
    } else if (scenario == "peercachewd") {
        Model::bootArgs = {"-itlpeercache"};
        peerCache(false);
    } else if (scenario == "fuzz") {
        Model::bootArgs = {"-itlawdlumi", "-itlpeercache"};
        fuzz();
    } else {
        CHECK(!"unknown scenario");
    }
    return 0;
}
