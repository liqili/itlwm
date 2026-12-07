// Host model of what AirportItlwm/AirportAWDLLegacy.cpp uses from the kernel and from 13.7.8's IO80211FamilyLegacy,
// for tests/awdl_legacy_sim.py. The production file and its header are compiled unchanged against this.
//
// What the model checks for every test, on top of ASan and UBSan:
// - mbufs: each one freed exactly once, never used after it was freed, none left over (chains included).
// - IOMalloc/IOFree and IONew/IODelete: freed with the size they were allocated with (the kernel's kalloc panics on a
//   wrong size), none left over.
// - IOLock: never taken twice by the same caller (IOLock isn't recursive), always released.
// - Objects: retain and release balance; free() runs once, when the last reference goes.
// - The work loop's gate: what the driver says must run inside it does.
//
// What is modelled, not proven: IO80211's own behaviour. bpfTapInput, inputPacket, postMessage, init and
// attachVirtualInterface behave as 13.7.8's were read to behave (AirportAWDLLegacy.cpp's comments), so a test that
// passes says the driver keeps that contract, not that Apple's peer manager accepts the frames.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <libkern/OSTypes.h>
#include <IOKit/IOReturn.h>
#include <array>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <Airport/apple80211_ioctl.h>

#define ITL_CHECK(condition) do { if (!(condition)) { fprintf(stderr, "%s:%d: model check failed: %s\n", \
    __FILE__, __LINE__, #condition); abort(); } } while (0)

// ---- Boot arguments, the clock and failure injection (set by the harness).
namespace Model {
extern std::vector<std::string> bootArgs;
extern uint64_t nowNS;              // mach_absolute_time() in nanoseconds (absolutetime is 1:1 here)
extern int failMallocAfter;         // IOMalloc fails once this many more succeed (-1: never)
extern int failMbufAfter;           // mbuf_getpacket likewise
extern int failLockAfter;           // IOLockAlloc likewise
extern std::map<void *, size_t> allocations;
extern unsigned lockAllocations;
}

inline bool PE_parse_boot_argn(const char *name, void *out, int size)
{
    const size_t n = strlen(name);
    for (const auto &arg : Model::bootArgs) {
        if (arg == name) {
            if (out && size >= 4)
                *static_cast<int *>(out) = 1;
            return true;
        }
        if (arg.size() > n && !arg.compare(0, n, name) && arg[n] == '=') {
            if (out && size >= 4)
                *static_cast<int *>(out) = atoi(arg.c_str() + n + 1);
            return true;
        }
    }
    return false;
}

// A host has no address at or above 0xffffff8000000000, where the driver accepts the peer manager's buffers. The
// test moves that bound to the model's "kernel" arena (a static buffer in the harness), and checks the production
// expression it replaced (awdl_legacy_sim.py). Pointers outside the arena stand for user or garbage pointers.
bool itlModelKernelAddress(uintptr_t address);

inline uint64_t itlModelAbsoluteTime() { return Model::nowNS; }
#define mach_absolute_time itlModelAbsoluteTime
inline void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) { *ns = t; }

// ---- Memory.
inline bool itlModelFail(int &countdown)
{
    if (countdown < 0)
        return false;
    if (countdown == 0) {
        countdown = -1;
        return true;
    }
    --countdown;
    return false;
}
inline void *IOMalloc(size_t size)
{
    if (itlModelFail(Model::failMallocAfter))
        return nullptr;
    void *p = malloc(size ? size : 1);
    ITL_CHECK(p);
    memset(p, 0xa5, size);   // kalloc doesn't zero: catch reads of what was never written
    Model::allocations[p] = size;
    return p;
}
inline void IOFree(void *p, size_t size)
{
    if (!p)
        return;
    auto it = Model::allocations.find(p);
    ITL_CHECK(it != Model::allocations.end());   // freed twice, or never allocated
    ITL_CHECK(it->second == size);               // the kernel's kalloc panics on a wrong size
    Model::allocations.erase(it);
    free(p);
}
#define IONew(type, count) static_cast<type *>(IOMalloc(sizeof(type) * (count)))
#define IODelete(p, type, count) IOFree((p), sizeof(type) * (count))
inline unsigned min(unsigned a, unsigned b) { return a < b ? a : b; }
inline unsigned max(unsigned a, unsigned b) { return a > b ? a : b; }

// ---- Locks: not recursive, as IOLock.
struct IOLock { bool held = false; };
inline IOLock *IOLockAlloc()
{
    if (itlModelFail(Model::failLockAfter))
        return nullptr;
    ++Model::lockAllocations;
    return new IOLock;
}
inline void IOLockFree(IOLock *l)
{
    ITL_CHECK(l && !l->held);
    --Model::lockAllocations;
    delete l;
}
inline void IOLockLock(IOLock *l) { ITL_CHECK(l && !l->held); l->held = true; }
inline void IOLockUnlock(IOLock *l) { ITL_CHECK(l && l->held); l->held = false; }

// ---- Objects.
class OSMetaClassBase {
public:
    virtual ~OSMetaClassBase() {}
};
class OSObject : public OSMetaClassBase {
public:
    int references = 1;
    bool freed = false;
    virtual void retain() { ITL_CHECK(references > 0); ++references; }
    virtual void release()
    {
        ITL_CHECK(references > 0);
        if (!--references)
            free();
    }
    virtual void free()
    {
        ITL_CHECK(!freed);
        freed = true;
        delete this;
    }
};
#define OSDeclareDefaultStructors(className) public: className() {} virtual ~className() {} private:
#define OSDefineMetaClassAndStructors(className, superclassName)
#define OSDynamicCast(type, inst) dynamic_cast<type *>(inst)
#define OSSafeReleaseNULL(inst) do { if (inst) { (inst)->release(); (inst) = nullptr; } } while (0)

class OSData : public OSObject {
public:
    std::vector<uint8_t> bytes;
    static OSData *withBytes(const void *p, unsigned n)
    {
        auto *d = new OSData;
        d->bytes.assign(static_cast<const uint8_t *>(p), static_cast<const uint8_t *>(p) + n);
        return d;
    }
};

// The I/O Registry's properties, as text, for the tests to read back.
class IORegistryEntry : public OSObject {
public:
    std::map<std::string, std::string> properties;
    bool setProperty(const char *key, const char *value) { properties[key] = value; return true; }
    bool setProperty(const char *key, bool value) { properties[key] = value ? "true" : "false"; return true; }
    bool setProperty(const char *key, unsigned long long value, unsigned bits)
    {
        ITL_CHECK(bits == 8 || bits == 16 || bits == 32 || bits == 64);
        if (bits < 64)
            value &= (1ULL << bits) - 1;
        properties[key] = std::to_string(value);
        return true;
    }
    bool setProperty(const char *key, OSObject *object)
    {
        ITL_CHECK(object && !object->freed);
        std::string text;
        if (auto *data = OSDynamicCast(OSData, object)) {
            char hex[3];
            for (uint8_t b : data->bytes) {
                snprintf(hex, sizeof(hex), "%02x", b);
                text += hex;
            }
        }
        properties[key] = text;
        return true;
    }
    std::string property(const char *key) const
    {
        auto it = properties.find(key);
        return it == properties.end() ? std::string() : it->second;
    }
};
class IOService : public IORegistryEntry {
public:
    bool attached = false, registered = false;
};

// ---- mbufs: a packet header and a 2048-byte cluster, as mbuf_getpacket gives; chains for awdl0's output.
struct __mbuf {
    uint8_t cluster[2048];
    size_t length = 0, packetLength = 0;
    __mbuf *next = nullptr;
    bool header = true;
};
typedef __mbuf *mbuf_t;
enum { MBUF_DONTWAIT = 1, MBUF_WAITOK = 0 };
namespace Model {
extern std::set<mbuf_t> liveMbufs;
extern std::set<mbuf_t> freedMbufs;
}
inline void itlModelLiveMbuf(mbuf_t m) { ITL_CHECK(m && Model::liveMbufs.count(m)); }
inline int mbuf_getpacket(int how, mbuf_t *m)
{
    ITL_CHECK(m);
    ITL_CHECK(how == MBUF_DONTWAIT);   // the driver may be in the gate or a timer: never sleep
    if (itlModelFail(Model::failMbufAfter))
        return 12;   // ENOMEM
    *m = new __mbuf;
    memset((*m)->cluster, 0x5a, sizeof((*m)->cluster));
    Model::liveMbufs.insert(*m);
    return 0;
}
// A chain of `segments` mbufs holding `bytes` (the test's own packets for awdl0's output).
inline mbuf_t itlModelChain(const uint8_t *bytes, size_t length, unsigned segments)
{
    mbuf_t head = nullptr, tail = nullptr;
    size_t at = 0;
    for (unsigned s = 0; s < segments; ++s) {
        mbuf_t m = new __mbuf;
        Model::liveMbufs.insert(m);
        const size_t take = s + 1 == segments ? length - at : (length - at) / (segments - s);
        ITL_CHECK(take <= sizeof(m->cluster));
        memcpy(m->cluster, bytes + at, take);
        m->length = take;
        m->header = !s;
        at += take;
        if (tail)
            tail->next = m;
        else
            head = m;
        tail = m;
    }
    head->packetLength = length;
    return head;
}
inline void *mbuf_data(mbuf_t m) { itlModelLiveMbuf(m); return m->cluster; }
inline size_t mbuf_maxlen(mbuf_t m) { itlModelLiveMbuf(m); return sizeof(m->cluster); }
inline size_t mbuf_len(mbuf_t m) { itlModelLiveMbuf(m); return m->length; }
inline mbuf_t mbuf_next(mbuf_t m) { itlModelLiveMbuf(m); return m->next; }
inline size_t mbuf_pkthdr_len(mbuf_t m) { itlModelLiveMbuf(m); ITL_CHECK(m->header); return m->packetLength; }
inline void mbuf_setlen(mbuf_t m, size_t n) { itlModelLiveMbuf(m); ITL_CHECK(n <= sizeof(m->cluster)); m->length = n; }
inline void mbuf_pkthdr_setlen(mbuf_t m, size_t n) { itlModelLiveMbuf(m); ITL_CHECK(m->header); m->packetLength = n; }
inline int mbuf_copydata(mbuf_t m, size_t offset, size_t length, void *out)
{
    itlModelLiveMbuf(m);
    auto *o = static_cast<uint8_t *>(out);
    for (; m && offset >= m->length; m = m->next)
        offset -= m->length;
    while (length) {
        if (!m)
            return 22;   // EINVAL: past the chain's end
        itlModelLiveMbuf(m);
        const size_t take = m->length - offset < length ? m->length - offset : length;
        memcpy(o, m->cluster + offset, take);
        o += take;
        length -= take;
        offset = 0;
        m = m->next;
    }
    return 0;
}
inline void mbuf_freem(mbuf_t m)
{
    ITL_CHECK(m);
    ITL_CHECK(!Model::freedMbufs.count(m));   // freed twice
    while (m) {
        ITL_CHECK(Model::liveMbufs.erase(m) == 1);
        mbuf_t next = m->next;
        Model::freedMbufs.insert(m);   // never reused, so a second free is always seen
        m->length = 0xdead;
        m = next;
    }
}

// ---- Work loops and timers.
class IOEventSource;
class IOTimerEventSource;
class IOWorkLoop : public OSObject {
public:
    typedef IOReturn (*Action)(OSObject *, void *, void *, void *, void *);
    unsigned gateDepth = 0;
    std::set<IOEventSource *> sources;
    bool inGate() const { return gateDepth > 0; }
    IOReturn runAction(Action action, OSObject *target, void *a0 = nullptr, void *a1 = nullptr, void *a2 = nullptr,
                       void *a3 = nullptr)
    {
        ++gateDepth;
        const IOReturn r = action(target, a0, a1, a2, a3);
        --gateDepth;
        return r;
    }
    IOReturn addEventSource(IOEventSource *source);
    IOReturn removeEventSource(IOEventSource *source);
    void free() override
    {
        ITL_CHECK(sources.empty());   // an event source left on a work loop that goes away
        OSObject::free();
    }
};
class IO80211WorkLoop : public IOWorkLoop {};
class IOEventSource : public OSObject {
public:
    IOWorkLoop *workLoop = nullptr;
};
namespace Model {
extern std::set<IOTimerEventSource *> liveTimers;
// The shared work loop. The watchdog (its own work loop), stop() (the termination thread) and the timer itself run
// on different threads, so the driver creates, adds and removes its timers only inside this loop's gate.
extern IOWorkLoop *timerLoop;
}
class IOTimerEventSource : public IOEventSource {
public:
    typedef void (*Action)(OSObject *, IOTimerEventSource *);
    OSObject *owner = nullptr;
    Action action = nullptr;
    bool armed = false;
    uint64_t timeoutUS = 0;
    static IOTimerEventSource *timerEventSource(OSObject *owner, Action action)
    {
        ITL_CHECK(!Model::timerLoop || Model::timerLoop->inGate());
        auto *t = new IOTimerEventSource;
        t->owner = owner;
        t->action = action;
        Model::liveTimers.insert(t);
        return t;
    }
    IOReturn setTimeoutMS(uint32_t ms) { return setTimeoutUS(uint64_t(ms) * 1000); }
    IOReturn setTimeoutUS(uint64_t us)
    {
        ITL_CHECK(!freed);
        armed = true;
        timeoutUS = us;
        return kIOReturnSuccess;
    }
    void cancelTimeout() { armed = false; }
    void free() override
    {
        ITL_CHECK(!workLoop);   // released while still on a work loop
        Model::liveTimers.erase(this);
        IOEventSource::free();
    }
    // The model's clock: an armed timer on a work loop fires under that loop's gate.
    bool fire()
    {
        if (!armed || !workLoop)
            return false;
        armed = false;
        ++workLoop->gateDepth;
        action(owner, this);
        --workLoop->gateDepth;
        return true;
    }
};
inline IOReturn IOWorkLoop::addEventSource(IOEventSource *source)
{
    ITL_CHECK(source && !source->workLoop);
    ITL_CHECK(this != Model::timerLoop || inGate());
    source->retain();
    source->workLoop = this;
    sources.insert(source);
    return kIOReturnSuccess;
}
inline IOReturn IOWorkLoop::removeEventSource(IOEventSource *source)
{
    ITL_CHECK(source && source->workLoop == this);
    ITL_CHECK(this != Model::timerLoop || inGate());
    sources.erase(source);
    source->workLoop = nullptr;
    source->release();
    return kIOReturnSuccess;
}

// ---- IO80211FamilyLegacy, as 13.7.8's was read.
struct packet_info_tag;
class IO80211Controller;

// What IO80211AWDLPeerManager would see. One per awdl0 (IO80211P2PInterface::init creates it for role 6).
struct ItlModelPeerManager {
    struct Action { std::vector<uint8_t> body; uint8_t metadata[72]; };
    std::vector<Action> actions;
    std::vector<std::vector<uint8_t>> packets;
    unsigned badOUI = 0;

    // The peer cache (IO80211P2PDataPathManager), as far as awdl0's answers reach it. sendIoctlToCachePeer counts an
    // add awdl0 accepted (_currentPeerCacheSize) and marks the peer "being cached" (+1251); the harness's
    // cacheRequest does that part. The chip's event 51 reaches handleCacheControlMessages only while AWDL is on
    // (IO80211AWDLPeerManager::reportDataPathEvents, +34088 bit 1), else "Ignoring cache operation": opcode 1 ends
    // "being cached", 3 lowers the count. An indication with nothing to match counts as stray.
    typedef std::array<uint8_t, 6> Address;
    bool awdlOn = true;
    unsigned inRequest = 0;   // IO80211 requests in progress: the chip's events never arrive inside one
    unsigned cachedCount = 0, addIndications = 0, deleteIndications = 0, ignored = 0, stray = 0;
    std::vector<Address> beingCached;
    std::vector<unsigned> events;   // every data-path event awdl0 reported, in order
    std::function<void()> onDeleteIndication;   // what handlePeerDeleteIndication then does (it may cache a peer)
    void cacheIndication(const uint8_t *control, unsigned long length)
    {
        ITL_CHECK(control && length == 0x1d0);
        if (!awdlOn) {
            ++ignored;
            return;
        }
        uint32_t opcode;
        memcpy(&opcode, control + 4, 4);
        Address peer;
        memcpy(peer.data(), control + 8, 6);
        if (opcode == 1) {
            ++addIndications;
            for (auto it = beingCached.begin(); it != beingCached.end(); ++it)
                if (*it == peer) {
                    beingCached.erase(it);
                    break;
                }
        } else if (opcode == 3 && cachedCount) {
            --cachedCount;
            ++deleteIndications;
            if (onDeleteIndication)
                onDeleteIndication();
        } else {
            ++stray;
        }
    }
};

class IO80211VirtualInterface : public IOService {
public:
    IO80211Controller *controller = nullptr;
    UInt role = 0;
    char bsdName[16] = {};
    uint8_t address[6] = {};
    bool initialised = false;
    struct Message { unsigned type; std::vector<uint8_t> data; };
    std::vector<Message> messages;
    virtual bool init(IO80211Controller *c, ether_addr *a, UInt r, const char *prefix)
    {
        ITL_CHECK(!initialised && c && a && prefix);
        controller = c;
        role = r;
        memcpy(address, a, 6);
        snprintf(bsdName, sizeof(bsdName), "%s0", prefix);
        initialised = true;
        return true;
    }
    virtual UInt32 outputPacket(mbuf_t m, void *)
    {
        mbuf_freem(m);   // IO80211's default for a chip that pulls from its flow queues: not used by awdl0 here
        return 1;
    }
    virtual UInt32 inputPacket(mbuf_t, packet_info_tag *);
    void bpfTapInput(mbuf_t, UInt, void *, unsigned long);
    bool getInterfaceAddress(unsigned char *out)
    {
        memcpy(out, address, 6);
        return true;
    }
    void postMessage(unsigned type, void *data = nullptr, unsigned long length = 0)
    {
        ITL_CHECK(!freed);
        Message m{type, {}};
        if (data)
            m.data.assign(static_cast<uint8_t *>(data), static_cast<uint8_t *>(data) + length);
        messages.push_back(m);
    }
    // 13.7.8's reportDataPathEvents runs reportDataPathEventsGated under the controller's gate, which hands the
    // event to the peer manager (event 51: the cache, above) and then to userland.
    IOReturn reportDataPathEvents(UInt type, void *data, unsigned long length)
    {
        ITL_CHECK(!freed && peerManager);
        ITL_CHECK(!Model::timerLoop || Model::timerLoop->inGate());
        ITL_CHECK(!peerManager->inRequest);   // never from inside IO80211's own request
        peerManager->events.push_back(type);
        if (type == 51)
            peerManager->cacheIndication(static_cast<const uint8_t *>(data), length);
        return kIOReturnSuccess;
    }
    const char *getBSDName() { return initialised ? bsdName : nullptr; }
    ItlModelPeerManager *peerManager = nullptr;
};

class IO80211P2PInterface : public IO80211VirtualInterface {
public:
    bool init(IO80211Controller *c, ether_addr *a, UInt r, const char *prefix) override
    {
        if (!IO80211VirtualInterface::init(c, a, r, prefix))
            return false;
        if (r == APPLE80211_VIF_AWDL)
            peerManager = new ItlModelPeerManager;   // IO80211P2PInterface::createPeerManager
        return true;
    }
    void free() override
    {
        delete peerManager;
        peerManager = nullptr;
        IO80211VirtualInterface::free();
    }
    // 13.7.8 allocates 544 bytes; the subclass's members come after.
    uint8_t familyState[544];
};

// bpfTapInput with DLT 12 on awdl0: IO80211AWDLPeerManager::actionFrameInput, then the BPF tap. Neither keeps the
// mbuf. The first thing actionFrameInput does (actionFrameHasCorrectOUI) is modelled: the body starts at the
// category byte, the OUI is at +1, the type at +4.
inline void IO80211VirtualInterface::bpfTapInput(mbuf_t m, UInt dlt, void *header, unsigned long headerLength)
{
    ITL_CHECK(!freed && peerManager);
    itlModelLiveMbuf(m);
    ITL_CHECK(dlt == 12 && header && headerLength == 72);
    ITL_CHECK(!m->next && m->header && m->packetLength == m->length);
    ItlModelPeerManager::Action a;
    a.body.assign(m->cluster, m->cluster + m->length);
    memcpy(a.metadata, header, 72);
    if (a.body.size() < 6 || a.body[0] != 0x7f || a.body[1] != 0x00 || a.body[2] != 0x17 || a.body[3] != 0xf2 ||
        a.body[4] != 8)
        ++peerManager->badOUI;
    peerManager->actions.push_back(a);
}

// inputPacket on awdl0: the peer manager's checks, then up the stack; it always keeps (here: frees) the mbuf.
inline UInt32 IO80211VirtualInterface::inputPacket(mbuf_t m, packet_info_tag *)
{
    ITL_CHECK(!freed && peerManager);
    itlModelLiveMbuf(m);
    ITL_CHECK(!m->next && m->header && m->packetLength == m->length);
    peerManager->packets.emplace_back(m->cluster, m->cluster + m->length);
    mbuf_freem(m);
    return 0;
}

class IONetworkController : public IOService {};
class IOEthernetController : public IONetworkController {};

// attachVirtualInterface as 13.7.8's: createVirtualInterface, then attach (the registry's reference) and
// registerService. detachVirtualInterface drops the registry's reference.
class IO80211Controller : public IOEthernetController {
public:
    virtual IO80211VirtualInterface *createVirtualInterface(ether_addr *, UInt) { return nullptr; }
    bool attachVirtualInterface(IO80211VirtualInterface **out, ether_addr *address, UInt role, bool)
    {
        ITL_CHECK(out);
        IO80211VirtualInterface *v = createVirtualInterface(address, role);
        *out = v;
        if (!v)
            return false;
        v->retain();
        v->attached = v->registered = true;
        return true;
    }
    bool detachVirtualInterface(IO80211VirtualInterface *v, bool)
    {
        ITL_CHECK(v && v->attached);
        v->attached = v->registered = false;
        v->release();
        return true;
    }
};

// The HAL's net80211 controller: only what itlAWDLLegacyCreate reads.
struct ieee80211com { uint8_t ic_sup_mcs[16]; };
class ItlHalService : public OSObject {
public:
    ieee80211com ic = {};
    ieee80211com *get80211Controller() { return &ic; }
};

#define XYLog(...) do { } while (0)
