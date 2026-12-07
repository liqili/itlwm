//
//  AirportAWDLLegacy.cpp
//  AirportItlwm (Ventura)
//
//  AirDrop (AWDL) on Ventura 13.x: awdl0 as an IO80211P2PInterface subclass, the AWDL requests macOS sends the
//  chip, and the glue the HAL (ItlIwx.cpp) calls for frames. See AirportAWDLLegacy.hpp. The rules follow the
//  Sonoma/Sequoia/Tahoe code in AirportItlwmV2.cpp, which is the reference: where this file differs it says why.
//

#include "AirportItlwm.hpp"
#include "AirportAWDLLegacy.hpp"

#if defined(ITL_AWDL_LEGACY)
#include <AWDLManagementFrame.hpp>
#include <AWDLLocalSchedule.hpp>
#include <AWDLPeerProbe.hpp>
#include <AWDLElection.hpp>
#include <AWDLDataPayload.hpp>
#include <AWDLDataFrame.hpp>
#include <AWDLObservation.hpp>
#include <AWDLCapabilities.hpp>

static_assert(sizeof(apple80211_ht_capability) == ItlAWDL::kHtCapabilitySize, "13.7.8's HT capability layout");
static_assert(sizeof(apple80211_vht_capability) == ItlAWDL::kVhtCapabilitySize, "13.7.8's VHT capability layout");

#ifndef ITL_FORBIDDEN_BUILD
#define ITL_FORBIDDEN_BUILD "unmarked"
#endif

extern IO80211WorkLoop *_fWorkloop;

// ---- State the HAL reads (ItlIwx.cpp's externs). The same names and meanings as in AirportItlwmV2.cpp, which
// defines them on IO80211FamilyV2 targets; on Ventura they live here.
uint8_t itlAWDLPlanChannels[16];
volatile uint32_t itlAWDLPlanVersion;
volatile uint32_t itlAWDLRxParseBad, itlAWDLRxNotOurs, itlAWDLRxSelf, itlAWDLRxAllocFail, itlAWDLRxPrepFail,
    itlAWDLRxCopyFail, itlAWDLRxQueueFail, itlAWDLRxDelivered, itlAWDLRxDisabled;
volatile uint32_t itlAWDLRxMetaOther, itlAWDLRxMetaLast;
ItlAWDL::MacOSElectionChoice itlAWDLMacChoice;
volatile uint32_t itlAWDLMacChoiceVersion;
volatile uint32_t itlAWDLMacChoiceParams, itlAWDLMacChoiceAdvertisers, itlAWDLMacChoiceRejected;
volatile uint32_t itlAWDLReqSecondaryMaster;
volatile uint32_t itlAWDLUmiPending, itlAWDLUmiGo;
volatile uint64_t itlAWDLUmiAtUS;
volatile uint64_t itlAWDLTemplateChangeUS;
volatile uint32_t itlAWDLTemplateChanges;
volatile uint32_t itlAWDLMiBitmap = 0xffffffffU, itlAWDLMiOffsetUS;
volatile int itlAWDLForceMI, itlAWDLLastBuildMI;
volatile uint32_t itlAWDLSelfMetric, itlAWDLSelfCounter, itlAWDLSelfKnown;
volatile uint32_t itlAWDLSelfElectionId, itlAWDLSelfElectionIdKnown;
volatile int32_t itlAWDLElectionRssiFromMacOS;
volatile uint32_t itlAWDLSyncOn;
volatile uint32_t itlSvcUpdates;
volatile uint64_t itlSvcLastUpdateUS;
// -itlsvctiming's log is Sonoma's (AirportItlwmV2.cpp); here only the switch, so the HAL's own timing lines work.
bool itlSvcTimingOn()
{
    static int state;
    if (!state) {
        int dummy = 0;
        state = PE_parse_boot_argn("-itlsvctiming", &dummy, sizeof(dummy)) ? 2 : 1;
    }
    return state == 2;
}

// ---- The HAL's helpers (ItlIwx.cpp) and the build guard (AWDLBuildGuard.cpp).
extern bool itlAWDLFlag(const char *name);
extern bool itlAWDLDefaults();
extern bool itlResFlag(const char *name, uint32_t bit);
extern bool itlAWDLBuildAllowed();
extern bool itlAWDLBuildVerified();
extern bool itlAWDLBuildForced();
extern const char *itlAWDLBuildStatus();
extern bool itlAWDLExecPlan(uint8_t *out);
extern bool itlAWDLClockState(ItlAWDL::ElectionAdvert *advert, ItlAWDL::Clock *clock);
extern unsigned itlAWDLFixedChannel();
extern unsigned itlAWDLChannelClass();
extern void itlAWDLFrameDumpTx(const uint8_t *frame, size_t length, uint64_t nowUS);
extern bool itlAWDLAwStart(uint8_t *out36, uint64_t *nextInUS);
extern bool itlAWDLAwEnd(uint8_t *out, size_t length);
extern volatile uint32_t itlAWDLAwStartFollowing;
extern void itlAWDLPeerCacheChanged(uint32_t opcode, const uint8_t *mac);

static uint64_t itlLegacyUptimeUS()
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000;
}

static ItlAWDL::MacOSElectionChoice itlLegacyMacChoiceWork;   // the writer's copy (requests are serialised)
static void itlLegacyMacChoicePublish()
{
    ++itlAWDLMacChoiceVersion;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    memcpy(&itlAWDLMacChoice, &itlLegacyMacChoiceWork, sizeof(itlAWDLMacChoice));
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    ++itlAWDLMacChoiceVersion;
}

// The content of macOS's master indication (every TLV but the per-frame and schedule ones), for the HAL's
// service-timing measurement: as AirportItlwmV2.cpp's itlAWDLMiContentHashOf.
static uint32_t itlLegacyMiContentHash;
static uint32_t itlLegacyMiContentHashOf(const uint8_t *tlvs, size_t length)
{
    const uint32_t volatileTypes = (1u << 4) | (1u << 5) | (1u << 12) | (1u << 18) | (1u << 20) | (1u << 21) | (1u << 24);
    uint32_t h = 2166136261U;
    for (size_t i = 0; i + 3 <= length;) {
        const size_t n = size_t(tlvs[i + 1]) | size_t(tlvs[i + 2]) << 8;
        if (i + 3 + n > length)
            break;
        if (!(volatileTypes & (1u << (tlvs[i] & 31))))
            for (size_t k = 0; k < 3 + n; ++k)
                h = (h ^ tlvs[i + k]) * 16777619U;
        i += 3 + n;
    }
    return h;
}

// -itlawdlcaps without -itlawdlcapshtonly: two HT streams and VHT, on a card not known to have one stream.
static volatile int gLegacyCardStreams;
static bool itlLegacyCaps()
{
    static int cached = -1;
    if (cached < 0) {
        int dummy = 0;
        cached = itlAWDLBuildAllowed() && itlAWDLFlag("-itlawdlcaps") &&
            !PE_parse_boot_argn("-itlawdlcapshtonly", &dummy, sizeof(dummy)) ? 1 : 0;
    }
    return cached == 1;
}

// Two HT streams in TLV 7, ours and macOS's alike (as itlAWDLTwoStreams).
static bool itlLegacyTwoStreams()
{
    return itlLegacyCaps() && gLegacyCardStreams != 1;
}

// A pointer the peer manager hands us inside a request: only ever a kernel buffer.
static bool itlKernelPointer(const void *p)
{
    return reinterpret_cast<uintptr_t>(p) >= 0xffffff8000000000ULL;
}

OSDefineMetaClassAndStructors(ItlAWDLLegacyInterface, IO80211P2PInterface)

bool ItlAWDLLegacyInterface::setup(IOWorkLoop *loop, const ether_addr &address)
{
    if (!loop || isSetUp)
        return false;
    configurationLock = IOLockAlloc();
    if (!configurationLock)
        return false;
    memcpy(localFrameAddress, &address, sizeof(localFrameAddress));
    workLoop = loop;
    workLoop->retain();
    int arg = 0;
    rawSamples = PE_parse_boot_argn("-itlawdlsamples", &arg, sizeof(arg));
    extendFrames = itlAWDLFlag("-itlawdlelicit");
    const bool coexData = itlAWDLFlag("-itlawdlcoexdata");
    dataDeliverEnabled = coexData || PE_parse_boot_argn("-itlawdldatarx", &arg, sizeof(arg));
    unicastMIEnabled = PE_parse_boot_argn("-itlawdlumi", &arg, sizeof(arg));
    // -itlpeercache (setPeerCacheControl): only the boot argument here, not the scheduler's default set it is in on
    // Sonoma, until it has run on hardware on Ventura.
    peerCacheAccept = PE_parse_boot_argn("-itlpeercache", &arg, sizeof(arg));
    setProperty("ITLAWDLPeerCache", peerCacheAccept ? "on, no requests yet" : "off");
    // The master indication's layout was read from 13.7.8 (see the header): verified there, or with
    // -itlawdlanybuild on another 13.x build, as on Sonoma.
    const bool wanted = itlAWDLFlag("-itlawdlmitx");
    masterIndicationEnabled = wanted && (itlAWDLBuildVerified() || itlAWDLBuildForced());
    setProperty("ItlwmAWDLMiState", !wanted ? "off" : masterIndicationEnabled ? "on" : "blocked: build not verified");
    if (itlAWDLFlag("-itlawdlnativeup")) {
        nativeState.accept = true;
        setProperty("ItlwmAWDLNativeUp", true);
    }
    if (PE_parse_boot_argn("-itlawdldatatx", &arg, sizeof(arg)) || coexData) {
        int requestedQueue = itlAWDLDefaults() ? 4096 : 0;
        PE_parse_boot_argn("itlawdltxqueue", &requestedQueue, sizeof(requestedQueue));
        if (requestedQueue >= int(transmitFrameDefault) && requestedQueue <= int(transmitFrameCapacity))
            transmitFrameCount = unsigned(requestedQueue);
        transmitFrames = static_cast<TransmitFrame *>(IOMalloc(sizeof(TransmitFrame) * transmitFrameCount));
        transmitFramesBytes = transmitFrames ? sizeof(TransmitFrame) * transmitFrameCount : 0;
        parkedFrameCount = min(transmitFrameCount, parkedFrameMax);
        parkedFrames = static_cast<TransmitFrame *>(IOMalloc(sizeof(TransmitFrame) * parkedFrameCount));
        if (!parkedFrames)
            parkedFrameCount = 0;
        dataTransmitEnabled = transmitFrames != nullptr;
        setProperty("ItlwmAWDLTxQueueFrames", dataTransmitEnabled ? transmitFrameCount : 0, 32);
        setProperty("ItlwmAWDLTxParkFrames", parkedFrameCount, 32);
    }
    setProperty("ItlwmAWDLInterfaceBuild", ITL_FORBIDDEN_BUILD);
    setProperty("ItlwmAWDLFamily", "IO80211FamilyLegacy (Ventura)");
    isSetUp = true;
    return true;
}

void ItlAWDLLegacyInterface::free()
{
    if (transmitFrames)
        IOFree(transmitFrames, transmitFramesBytes);
    transmitFrames = nullptr;
    if (parkedFrames)
        IOFree(parkedFrames, sizeof(TransmitFrame) * parkedFrameCount);
    parkedFrames = nullptr;
    if (configurationLock)
        IOLockFree(configurationLock);
    configurationLock = nullptr;
    OSSafeReleaseNULL(workLoop);
    IO80211P2PInterface::free();
}

static bool itlLegacyUnicastAddress(const uint8_t *a)
{
    return (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) && !(a[0] & 1);
}

// The address awdl0 has now. wifip2pd gives awdl0 a new random address; frames, filtering and the MI follow it.
// On 13.7.8 getInterfaceAddress reads awdl0's IOMACAddress property (IO80211VirtualInterface::getInterfaceAddress,
// 22H730), while macOS's frames come from the ifnet's link-layer address. When those differ, checkOutput takes the
// frames' address, and it holds until IO80211's own changes.
void ItlAWDLLegacyInterface::currentAddress(uint8_t out[6])
{
    uint8_t now[6] = {};
    if (getInterfaceAddress(now) && itlLegacyUnicastAddress(now) && configurationLock) {
        IOLockLock(configurationLock);
        if (memcmp(now, interfaceAddressSeen, sizeof(now))) {
            memcpy(interfaceAddressSeen, now, sizeof(now));
            addressFromOutput = false;
        }
        if (!addressFromOutput)
            memcpy(localFrameAddress, now, sizeof(localFrameAddress));
        IOLockUnlock(configurationLock);
    }
    memcpy(out, localFrameAddress, 6);
}

// On 13.7.8 IO80211 hands awdl0's packets over with its AWDL LLC header already on, as an 802.3 frame
// (IO80211AWDLPeerManager::addAwdlSnapHeader, 22H730): the addresses, a big-endian length of the rest, then
// aa aa 03 00 17 f2 08 00, the window extension and presence bytes, four more, and the ethertype, 16 bytes before
// the packet. popTransmit wants the Ethernet frame, as on Sonoma, and puts its own AWDL header on, so this one comes
// off. Every packet was refused before (an AX201, 2026-12-05: "not IPv6", type 0x01b9, a length). True if it did.
static bool itlLegacyStripAwdlHeader(uint8_t *eth, size_t *length)
{
    static const uint8_t llc[8] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00};
    if (*length < 14 + 16 + 40 || ((size_t(eth[12]) << 8) | eth[13]) != *length - 14 || memcmp(eth + 14, llc, 8) ||
        eth[28] != 0x86 || eth[29] != 0xdd)
        return false;
    memmove(eth + 14, eth + 30, *length - 30);
    eth[12] = 0x86;
    eth[13] = 0xdd;
    *length -= 16;
    return true;
}

// A frame macOS just queued on awdl0. Its source is awdl0's link-layer address, which popTransmit requires as the
// frame's sender: if it isn't the address the driver has, every frame is refused, so the driver takes it. The rest
// counts what popTransmit will refuse, with buildDataFrameFromEthernet's checks in its order, for ItlwmAWDLTxCheck.
// (An AX201 on 13.7.8 showed tx dropped = popped on 2026-12-05; ItlwmAWDLTxCheck says which check it was.)
void ItlAWDLLegacyInterface::checkOutput(const uint8_t *eth, size_t length)
{
    if (length >= 14 && itlLegacyUnicastAddress(eth + 6) && memcmp(eth + 6, localFrameAddress, 6) &&
        configurationLock) {
        IOLockLock(configurationLock);
        memcpy(localFrameAddress, eth + 6, sizeof(localFrameAddress));
        addressFromOutput = true;
        IOLockUnlock(configurationLock);
        ++outputAddressChanges;
    }
    if (length < 14 + 40) {
        ++refusedShort;
    } else if (eth[12] != 0x86 || eth[13] != 0xdd) {
        ++refusedNotIPv6;
        refusedLastType = uint16_t(eth[12] << 8 | eth[13]);
    } else if (!(eth[0] | eth[1] | eth[2] | eth[3] | eth[4] | eth[5])) {
        ++refusedNoDestination;
    } else if (!ItlAWDL::validIPv6Payload(eth + 14, length - 14)) {
        ++refusedPayload;
    }
}

// ---- Requests (apple80211VirtualRequest). The layouts are the shared apple80211 ones; the few Sonoma reads at
// raw offsets were checked against 13.7.8 (the header).

bool ItlAWDLLegacyInterface::handleRequest(UInt type, int request, void *data, IOReturn *result)
{
    if (!result || !isSetUp)
        return false;
    IOReturn r = kIOReturnUnsupported;
    if (type == SIOCSA80211)
        r = handleSet(request, data);
    else if (type == SIOCGA80211)
        r = handleGet(request, data);
    else
        return false;
    if (r == (IOReturn)-1)   // not one of ours
        return false;
    *result = r;
    return true;
}

IOReturn ItlAWDLLegacyInterface::handleSet(int request, void *data)
{
    if (!data)
        return kIOReturnBadArgument;
    switch (request) {
        case APPLE80211_IOC_AWDL_SYNC_ENABLED:
            return setSyncEnabled(static_cast<apple80211_awdl_sync_enabled *>(data));
        case APPLE80211_IOC_AWDL_SYNC_STATE: {
            auto *state = static_cast<apple80211_awdl_sync_state *>(data);
            const IOReturn r = nativeState.setState(state);
            if (r == kIOReturnSuccess)
                setProperty("ItlwmAWDLSyncStateRequested", state->state, 32);
            return r;
        }
        case APPLE80211_IOC_AWDL_SYNC_PARAMS:
            return storeRequested(requested_AWDL_SYNC_PARAMS, static_cast<apple80211_awdl_sync_params *>(data),
                                  "AWDL_SYNC_PARAMS");
        case APPLE80211_IOC_AWDL_SYNC_FRAME_TEMPLATE:
            return setSyncFrameTemplate(static_cast<apple80211_awdl_sync_frame_template *>(data));
        case APPLE80211_IOC_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS:
            return storeRequested(requested_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS,
                                  static_cast<apple80211_awdl_extension_state_machine_parameter *>(data),
                                  "AWDL_EXTENSION_STATE_MACHINE_PARAMETERS");
        case APPLE80211_IOC_AWDL_ELECTION_ID:
            return storeRequested(requested_AWDL_ELECTION_ID, static_cast<apple80211_awdl_election_id *>(data),
                                  "AWDL_ELECTION_ID");
        case APPLE80211_IOC_AWDL_ELECTION_METRIC:
            return storeRequested(requested_AWDL_ELECTION_METRIC, static_cast<apple80211_awdl_election_metric *>(data),
                                  "AWDL_ELECTION_METRIC");
        case APPLE80211_IOC_AWDL_BSSID:
            return storeRequested(requestedBSSID, static_cast<apple80211_awdl_bssid *>(data), "AWDL_BSSID");
        case APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE:
            return setChannelSequence(static_cast<apple80211_awdl_sync_channel_sequence *>(data));
        case APPLE80211_IOC_AWDL_MASTER_CHANNEL: {
            auto *d = static_cast<apple80211_awdl_master_channel *>(data);
            const IOReturn r = storeRequested(requested_AWDL_MASTER_CHANNEL, d, "AWDL_MASTER_CHANNEL");
            if (r == kIOReturnSuccess)
                setProperty("ItlwmAWDLReqMasterChannel", d->master_channel, 32);
            return r;
        }
        case APPLE80211_IOC_AWDL_SECONDARY_MASTER_CHANNEL: {
            auto *d = static_cast<apple80211_awdl_secondary_master_channel *>(data);
            const IOReturn r = storeRequested(requested_AWDL_SECONDARY_MASTER_CHANNEL, d, "AWDL_SECONDARY_MASTER_CHANNEL");
            if (r == kIOReturnSuccess) {
                setProperty("ItlwmAWDLReqSecondaryMasterChannel", d->secondary_master_channel, 32);
                itlAWDLReqSecondaryMaster = d->secondary_master_channel;
            }
            return r;
        }
        case APPLE80211_IOC_AWDL_ELECTION_RSSI_THRESHOLDS:
            return setElectionRssiThresholds(static_cast<apple80211_awdl_election_rssi_thresholds *>(data));
        case APPLE80211_IOC_AWDL_PRESENCE_MODE:
            return storeRequested(requested_AWDL_PRESENCE_MODE, static_cast<apple80211_awdl_presence_mode *>(data),
                                  "AWDL_PRESENCE_MODE");
        case APPLE80211_IOC_AWDL_ELECTION_PARAMS:
            if (!nativeState.accept)
                return unsupported("setAWDL_ELECTION_PARAMS");
            ++itlAWDLMacChoiceParams;
            if (ItlAWDL::parseMacOSElectionParams(static_cast<const uint8_t *>(data), ItlAWDL::kMacOSElectionParamsLength,
                                                  &itlLegacyMacChoiceWork, itlLegacyUptimeUS()))
                itlLegacyMacChoicePublish();
            else
                ++itlAWDLMacChoiceRejected;
            return kIOReturnSuccess;
        case APPLE80211_IOC_AWDL_AWDL_ADVERTISERS:
            if (!nativeState.accept)
                return unsupported("setAWDL_AWDL_ADVERTISERS");
            ++itlAWDLMacChoiceAdvertisers;
            if (ItlAWDL::parseMacOSAdvertisers(static_cast<const uint8_t *>(data), ItlAWDL::kMacOSAdvertisersLength,
                                               &itlLegacyMacChoiceWork, itlLegacyUptimeUS()))
                itlLegacyMacChoicePublish();
            else
                ++itlAWDLMacChoiceRejected;
            return kIOReturnSuccess;
        case APPLE80211_IOC_AWDL_PEER_TRAFFIC_REGISTRATION:
            // Acknowledged only; its embedded pointer is neither read nor kept.
            return nativeState.accept ? kIOReturnSuccess : unsupported("setAWDL_PEER_TRAFFIC_REGISTRATION");
        case APPLE80211_IOC_AWDL_AF_TX_MODE:
            if (!nativeState.accept)
                return unsupported("setAWDL_AF_TX_MODE");
            memcpy(&afTxModeValue, static_cast<const uint8_t *>(data) + 4, sizeof(afTxModeValue));
            setProperty("ItlwmAWDLAfTxMode", afTxModeValue, 32);
            return kIOReturnSuccess;
        case APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST:
            return setOobAutoRequest(static_cast<apple80211_awdl_oob_request *>(data));
        case APPLE80211_IOC_AWDL_OOB_REQUEST:
            return setOobRequest(static_cast<apple80211_awdl_oob_request *>(data));
        case APPLE80211_IOC_PEER_CACHE_CONTROL:
            return setPeerCacheControl(data);
        case APPLE80211_IOC_AWDL_MIN_RATE:
        case APPLE80211_IOC_AWDL_ENCRYPTION_KEYS:
        case APPLE80211_IOC_AWDL_ENCRYPTION_TYPE:
        case APPLE80211_IOC_AWDL_TXCAL_PERIOD:
        case APPLE80211_IOC_AWDL_PIGGYBACK_SCAN_REQ:
        case APPLE80211_IOC_AWDL_ENABLE_ROAMING:
        case APPLE80211_IOC_AWDL_FORCED_ROAM_CONFIG:
        case APPLE80211_IOC_AWDL_AES_KEY:
            // Acknowledged while AWDL is accepted: nothing here acts on them, as Broadcom's firmware would.
            return nativeState.accept ? kIOReturnSuccess : unsupported("setAWDL (other)");
        default:
            return (IOReturn)-1;
    }
}

IOReturn ItlAWDLLegacyInterface::handleGet(int request, void *data)
{
    if (!data)
        return kIOReturnBadArgument;
    switch (request) {
        case APPLE80211_IOC_AWDL_SYNC_ENABLED:
            return nativeState.getEnabled(static_cast<apple80211_awdl_sync_enabled *>(data));
        case APPLE80211_IOC_AWDL_SYNC_STATE:
            return nativeState.getState(static_cast<apple80211_awdl_sync_state *>(data));
        case APPLE80211_IOC_AWDL_SYNC_PARAMS:
            return readRequested(requested_AWDL_SYNC_PARAMS, static_cast<apple80211_awdl_sync_params *>(data));
        case APPLE80211_IOC_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS:
            return readRequested(requested_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS,
                                 static_cast<apple80211_awdl_extension_state_machine_parameter *>(data));
        case APPLE80211_IOC_AWDL_ELECTION_ID:
            return readRequested(requested_AWDL_ELECTION_ID, static_cast<apple80211_awdl_election_id *>(data));
        case APPLE80211_IOC_AWDL_ELECTION_METRIC:
            return readRequested(requested_AWDL_ELECTION_METRIC, static_cast<apple80211_awdl_election_metric *>(data));
        case APPLE80211_IOC_AWDL_BSSID:
            return readRequested(requestedBSSID, static_cast<apple80211_awdl_bssid *>(data));
        case APPLE80211_IOC_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE:
            return readRequested(requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE,
                                 static_cast<apple80211_awdl_sync_channel_sequence *>(data));
        case APPLE80211_IOC_AWDL_MASTER_CHANNEL:
            return readRequested(requested_AWDL_MASTER_CHANNEL, static_cast<apple80211_awdl_master_channel *>(data));
        case APPLE80211_IOC_AWDL_SECONDARY_MASTER_CHANNEL:
            return readRequested(requested_AWDL_SECONDARY_MASTER_CHANNEL,
                                 static_cast<apple80211_awdl_secondary_master_channel *>(data));
        case APPLE80211_IOC_AWDL_ELECTION_RSSI_THRESHOLDS:
            return readRequested(requested_AWDL_ELECTION_RSSI_THRESHOLDS,
                                 static_cast<apple80211_awdl_election_rssi_thresholds *>(data));
        case APPLE80211_IOC_AWDL_PRESENCE_MODE:
            return readRequested(requested_AWDL_PRESENCE_MODE, static_cast<apple80211_awdl_presence_mode *>(data));
        case APPLE80211_IOC_AWDL_AF_TX_MODE: {
            if (!nativeState.accept)
                return unsupported("getAWDL_AF_TX_MODE");
            auto *bytes = static_cast<uint8_t *>(data);
            const uint32_t version = APPLE80211_VERSION;
            memcpy(bytes, &version, sizeof(version));
            memcpy(bytes + 4, &afTxModeValue, sizeof(afTxModeValue));
            return kIOReturnSuccess;
        }
        // Refused, with -itlpeercache too: IO80211's default (8) then applies. An answer of 4 would make 13.7.8 drop
        // every packet to a peer it hasn't cached (IO80211AWDLPeerManager::configure, preQueuePacket).
        case APPLE80211_IOC_PEER_CACHE_MAXIMUM_SIZE:
            return unsupported("getPEER_CACHE_MAXIMUM_SIZE");
        case APPLE80211_IOC_HT_CAPABILITY:
            // IO80211AWDLPeerManager::configure asks at each AWDL enable and builds TLV 7 from the answer
            // (AWDLCapabilities.hpp): always answered, since the controller's answer made peers refuse our frames.
            ItlAWDL::fillHtCapability(static_cast<uint8_t *>(data), APPLE80211_VERSION, itlLegacyTwoStreams());
            return kIOReturnSuccess;
        case APPLE80211_IOC_VHT_CAPABILITY:
            if (!itlLegacyCaps())
                return (IOReturn)-1;   // the controller's answer
            ItlAWDL::fillVhtCapability(static_cast<uint8_t *>(data), APPLE80211_VERSION, gLegacyCardStreams != 1);
            return kIOReturnSuccess;
        default:
            return (IOReturn)-1;
    }
}

// ---- The peer cache (-itlpeercache): Sonoma's answers (AirportItlwmV2.cpp, AWDLPeerCache.hpp), with what 13.7.8 does.
//
// 13.7.8 (22H730) asks the chip to cache an AWDL peer on every unicast packet to or from one it hasn't cached:
// IO80211PeerManager::inputPacket and preQueuePacket call IO80211P2PDataPathManager::addPeerToFWCache, as do the
// action-frame, UMI and traffic-registration paths. Its sendIoctlToCachePeer sends APPLE80211_IOC_PEER_CACHE_CONTROL,
// a 464-byte buffer with the version at +0, the opcode at +4 (0 add, 6 update, 2 delete) and the peer at +8. When the
// driver accepts an add, IO80211 counts the peer as cached (_currentPeerCacheSize) and "being cached" (+1251) until the
// chip's indication. When the driver refuses, addPeerToFWCache logs "Cache Peer … ioctl failed!" and gives up until
// the next packet. That is what an X1C8 logged for every packet from an iPhone, about 40 a millisecond (2026-12-06).
// IO80211AWDLPeerManager::handleUmiTimer also sends no unicast MI to a peer that isn't cached ("Not sending UMI because
// peer … is not cached"). Packets still flowed: preQueuePacket drops them for an uncached peer only when the card's
// cache holds 4 peers (IO80211AWDLPeerManager::configure), and awdl0 leaves IO80211's default of 8.
//
// The chip answers each request with event 51 (APPLE80211_M_PEER_CACHE_CONTROL) on awdl0: opcode 1 after an add or
// update, 3 after a delete. 13.7.8's IO80211AWDLPeerManager::reportDataPathEvents passes event 51 on to
// IO80211PeerManager's, and so to handleCacheControlMessages, while AWDL is on (+34088 bit 1); otherwise it logs
// "Ignoring cache operation". handlePeerAddIndication ends "being cached", and handlePeerDeleteIndication lowers the
// count. (An earlier note here said 13.7.8 wouldn't take event 51 on awdl0. 22H730's jump table says it does.)
// Intel firmware has no peer cache, so the driver acknowledges each request and queues its indication, and
// runPeerCache posts it later from the driver's timers. IO80211's own data path asks on 13.7.8, so unlike Sonoma's the
// driver asks for nothing itself and gives IO80211 no activity times.
IOReturn ItlAWDLLegacyInterface::setPeerCacheControl(const void *data)
{
    if (!nativeState.accept || !peerCacheAccept || !configurationLock)
        return unsupported("setPEER_CACHE_CONTROL");
    const uint8_t *raw = static_cast<const uint8_t *>(data);
    uint32_t version, opcode;
    memcpy(&version, raw, sizeof(version));
    memcpy(&opcode, raw + 4, sizeof(opcode));
    IOReturn result = kIOReturnSuccess;
    if (opcode != ItlAWDL::PeerCacheRequests::kOpAdd && opcode != ItlAWDL::PeerCacheRequests::kOpUpdate &&
        opcode != ItlAWDL::PeerCacheRequests::kOpDelete) {
        ++peerCacheOther;   // 1 and 3 are the chip's indications, which go the other way
        result = kIOReturnUnsupported;
    } else {
        IOLockLock(configurationLock);
        const bool queued = peerCache.requested(opcode, version, raw + 8);
        IOLockUnlock(configurationLock);
        if (!queued) {
            // No room for the indication: refused, so IO80211 doesn't count an add that would never be confirmed.
            ++peerCacheRefused;
            result = kIOReturnNoResources;
        } else if (opcode == ItlAWDL::PeerCacheRequests::kOpAdd) {
            ++peerCacheAdds;
        } else if (opcode == ItlAWDL::PeerCacheRequests::kOpUpdate) {
            ++peerCacheUpdates;
        } else {
            ++peerCacheDeletes;
        }
    }
    // The stations follow macOS's cache (AWDLCacheStations.hpp), for each request accepted, as on Sonoma.
    if (result == kIOReturnSuccess)
        itlAWDLPeerCacheChanged(opcode, raw + 8);
    peerCacheLastOp = opcode;
    peerCacheLastVersion = version;
    peerCacheLastPeer[0] = raw[12];
    peerCacheLastPeer[1] = raw[13];
    publishPeerCache();
    return result;
}

void ItlAWDLLegacyInterface::runPeerCache()
{
    if (!isSetUp || !nativeState.accept || !peerCacheAccept || !configurationLock)
        return;
    constexpr unsigned kPeerCacheControlEvent = 51;   // APPLE80211_M_PEER_CACHE_CONTROL, not named in our headers
    bool posted = false;
    // At most a queue's worth per tick: IO80211 may send a request from inside an indication's handler
    // (handlePeerDeleteIndication caches a peer that was waiting), and that one's indication can wait for the next.
    for (unsigned i = 0; i < ItlAWDL::PeerCacheRequests::kIndications; ++i) {
        ItlAWDL::PeerCacheRequests::Indication in;
        IOLockLock(configurationLock);
        const bool more = peerCache.next(&in);
        IOLockUnlock(configurationLock);
        if (!more)
            break;
        uint8_t control[ItlAWDL::PeerCacheRequests::kControlBytes];
        ItlAWDL::PeerCacheRequests::control(in, control);
        // Without the lock, for that request.
        reportDataPathEvents(kPeerCacheControlEvent, control, sizeof(control));
        posted = true;
    }
    if (posted)
        publishPeerCache();
}

// ITLAWDLPeerCache: IO80211's requests and the indications posted.
void ItlAWDLLegacyInterface::publishPeerCache()
{
    uint32_t posted = 0, lost = 0;
    if (configurationLock) {
        IOLockLock(configurationLock);
        posted = peerCache.posted;
        lost = peerCache.dropped;
        IOLockUnlock(configurationLock);
    }
    char text[192];
    snprintf(text, sizeof(text), "adds %u updates %u deletes %u other %u refused %u; last op %u ver %u peer ..:%02x:%02x; "
             "indications posted %u lost %u", peerCacheAdds, peerCacheUpdates, peerCacheDeletes, peerCacheOther,
             peerCacheRefused, peerCacheLastOp, peerCacheLastVersion, peerCacheLastPeer[0], peerCacheLastPeer[1], posted,
             lost);
    setProperty("ITLAWDLPeerCache", text);
}

IOReturn ItlAWDLLegacyInterface::setSyncEnabled(const apple80211_awdl_sync_enabled *data)
{
    const IOReturn result = nativeState.setEnabled(data);
    if (result == kIOReturnUnsupported)
        return unsupported("setAWDL_SYNC_ENABLED");
    if (result == kIOReturnSuccess) {
        setProperty("ItlwmAWDLSyncEnabledRequested", data->enabled, 32);
        itlAWDLSyncOn = data->enabled ? 1 : 0;
    }
    return result;
}

// 13.7.8's layout is the header's: version +0, payload_len +4, payload pointer +8 (AppleBCMWLAN copies payload_len
// bytes from the pointer). The pointer comes from the peer manager's own buffer; anything else is refused.
IOReturn ItlAWDLLegacyInterface::setSyncFrameTemplate(const apple80211_awdl_sync_frame_template *data)
{
    if (!data || data->version > APPLE80211_VERSION)
        return kIOReturnBadArgument;
    if (data->payload_len && !itlKernelPointer(data->payload))
        return kIOReturnBadArgument;
    if (!configurationLock)
        return kIOReturnNotReady;
    IOLockLock(configurationLock);
    const IOReturn result = frameTemplate.set(data->payload, data->payload_len);
    IOLockUnlock(configurationLock);
    if (result == kIOReturnSuccess) {
        setProperty("ItlwmAWDLTemplateStored", data->payload_len != 0);
        setProperty("ItlwmAWDLLastStoredRequest", "AWDL_SYNC_FRAME_TEMPLATE");
    }
    return result;
}

IOReturn ItlAWDLLegacyInterface::setChannelSequence(const apple80211_awdl_sync_channel_sequence *data)
{
    const IOReturn result = storeRequested(requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, data,
                                           "AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE");
    if (result == kIOReturnSuccess)
        publishRequestedSequence();
    return result;
}

// As Sonoma's publishRequestedSequence: 12-byte entries {channel, flags, a third word}; 16 entries with step
// count 3 are macOS's plan, handed to the HAL's follower.
void ItlAWDLLegacyInterface::publishRequestedSequence()
{
    apple80211_awdl_sync_channel_sequence copy {};
    if (readRequested(requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, &copy) != kIOReturnSuccess)
        return;
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&copy);
    const unsigned maxEntries = unsigned((sizeof(copy) - 16) / 12);
    const unsigned entries = copy.length < maxEntries ? copy.length : maxEntries;
    uint8_t channels[(sizeof(copy) - 16) / 12] = {};
    for (unsigned i = 0; i < entries; ++i) {
        uint32_t channel;
        memcpy(&channel, bytes + 16 + 12 * i, sizeof(channel));
        channels[i] = channel > 0xff ? 0xff : uint8_t(channel);
    }
    char header[96];
    snprintf(header, sizeof(header), "len=%u enc=%u step=%u dup=%u fill=%u", copy.length, copy.encoding,
             copy.step_count, copy.duplicate_count, copy.fill_channel);
    setProperty("ItlwmAWDLReqSeqHeader", header);
    if (auto *list = OSData::withBytes(channels, entries)) {
        setProperty("ItlwmAWDLReqSeqChannels", list);
        list->release();
    }
    setProperty("ItlwmAWDLReqSeqSets", ++requestedSequenceSets, 32);
    if (entries == 16 && copy.step_count == 3) {
        ++itlAWDLPlanVersion;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        memcpy(itlAWDLPlanChannels, channels, 16);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        ++itlAWDLPlanVersion;
    }
}

// The threshold sits at +0x10 of the request (our header's struct stops at 16), as on Tahoe.
IOReturn ItlAWDLLegacyInterface::setElectionRssiThresholds(const apple80211_awdl_election_rssi_thresholds *data)
{
    const IOReturn result = storeRequested(requested_AWDL_ELECTION_RSSI_THRESHOLDS, data, "AWDL_ELECTION_RSSI_THRESHOLDS");
    if (result == kIOReturnSuccess) {
        int32_t threshold;
        memcpy(&threshold, reinterpret_cast<const uint8_t *>(data) + 0x10, sizeof(threshold));
        if (threshold >= -100 && threshold <= -30) {
            itlAWDLElectionRssiFromMacOS = threshold;
            setProperty("ItlwmAWDLElectionRssiThreshold", uint64_t(uint32_t(threshold)), 32);
        }
    }
    return result;
}

IOReturn ItlAWDLLegacyInterface::setOobAutoRequest(const apple80211_awdl_oob_request *data)
{
    if (!nativeState.accept)
        return unsupported("setAWDL_OOB_AUTO_REQUEST");
    ++oobRequests;
    if (masterIndicationEnabled) {
        const auto *raw = reinterpret_cast<const uint8_t *>(data);
        uint32_t offset, bitmap;
        memcpy(&offset, raw + 0x0c, sizeof(offset));
        memcpy(&bitmap, raw + 0x10, sizeof(bitmap));
        itlAWDLMiBitmap = bitmap;
        itlAWDLMiOffsetUS = offset;
        storeMasterIndication(data);
    }
    return kIOReturnSuccess;
}

IOReturn ItlAWDLLegacyInterface::setOobRequest(const apple80211_awdl_oob_request *data)
{
    if (!nativeState.accept)
        return unsupported("setAWDL_OOB_REQUEST");
    ++oobRequests;
    if (unicastMIEnabled)
        storeUnicastMI(data);
    return kIOReturnSuccess;
}

void ItlAWDLLegacyInterface::storeMasterIndication(const apple80211_awdl_oob_request *data)
{
    const auto *raw = reinterpret_cast<const uint8_t *>(data);
    uint16_t length;
    const uint8_t *source;
    memcpy(&length, raw + 0x28, sizeof(length));
    memcpy(&source, raw + 0x30, sizeof(source));
    if (!itlKernelPointer(source) || !length || length > sizeof(masterIndication) || !configurationLock) {
        setProperty("ItlwmAWDLMiRejected", ++masterIndicationRejected, 32);
        return;
    }
    // Read the peer manager's buffer once, into our own copy, and check and keep only that copy.
    auto *local = static_cast<uint8_t *>(IOMalloc(length));
    if (!local)
        return;
    memcpy(local, source, length);
    if (!ItlAWDL::masterIndicationWellFormed(local, length)) {
        IOFree(local, length);
        setProperty("ItlwmAWDLMiRejected", ++masterIndicationRejected, 32);
        return;
    }
    IOLockLock(configurationLock);
    memcpy(masterIndication, local, length);
    masterIndicationLength = length;
    IOLockUnlock(configurationLock);
    const uint32_t h = itlLegacyMiContentHashOf(local, length);
    if (h != itlLegacyMiContentHash) {
        itlLegacyMiContentHash = h;
        itlAWDLTemplateChangeUS = itlLegacyUptimeUS();
        ++itlAWDLTemplateChanges;
    }
    if (rawSamples) {
        if (auto *sample = OSData::withBytes(local, length)) {
            setProperty("ItlwmAWDLMiSample", sample);
            sample->release();
        }
    }
    IOFree(local, length);
    if (++masterIndicationUpdates == 1 || !(masterIndicationUpdates % 64))
        setProperty("ItlwmAWDLMiUpdates", masterIndicationUpdates, 32);
    setProperty("ItlwmAWDLMiLength", length, 32);
}

// IO80211AWDLPeerManager::sendUnicastMI on 13.7.8: request 149 with the peer at +0x04, options 6 at +0x14, the
// body's length at +0x28 and its pointer at +0x30, as on Tahoe.
void ItlAWDLLegacyInterface::storeUnicastMI(const apple80211_awdl_oob_request *data)
{
    const auto *raw = reinterpret_cast<const uint8_t *>(data);
    uint16_t length;
    const uint8_t *source;
    uint8_t peer[6];
    memcpy(peer, raw + 0x04, sizeof(peer));
    memcpy(&length, raw + 0x28, sizeof(length));
    memcpy(&source, raw + 0x30, sizeof(source));
    ++umiRequests;
    if (!itlKernelPointer(source) || !length || length > sizeof(umiBody) || (peer[0] & 1) || !configurationLock) {
        ++umiRejected;
        return;
    }
    auto *local = static_cast<uint8_t *>(IOMalloc(length));
    if (!local)
        return;
    memcpy(local, source, length);
    if (!ItlAWDL::masterIndicationWellFormed(local, length)) {
        IOFree(local, length);
        ++umiRejected;
        return;
    }
    IOLockLock(configurationLock);
    memcpy(umiBody, local, length);
    umiLength = length;
    memcpy(umiPeer, peer, sizeof(umiPeer));
    umiAtUS = itlLegacyUptimeUS();
    itlAWDLUmiAtUS = umiAtUS;
    IOLockUnlock(configurationLock);
    IOFree(local, length);
    __atomic_store_n(&itlAWDLUmiPending, 1U, __ATOMIC_SEQ_CST);
}

bool ItlAWDLLegacyInterface::takeUnicastMI(uint8_t *output, size_t capacity, size_t *written, uint8_t peer[6],
                                           uint64_t nowUS, const uint8_t *execSlots)
{
    if (!configurationLock || !output || !written || !peer)
        return false;
    auto *mi = static_cast<uint8_t *>(IOMalloc(sizeof(umiBody)));
    if (!mi)
        return false;
    IOLockLock(configurationLock);
    const size_t length = umiLength;
    const uint64_t atUS = umiAtUS;
    if (length) {
        memcpy(mi, umiBody, length);
        memcpy(peer, umiPeer, 6);
    }
    umiLength = 0;
    IOLockUnlock(configurationLock);
    __atomic_store_n(&itlAWDLUmiPending, 0U, __ATOMIC_SEQ_CST);
    bool built = false;
    if (length && nowUS > atUS && nowUS - atUS > 2200000ULL)
        ++umiStale;   // the peer's window it was meant for has gone
    else if (length)
        built = buildMITLVs(mi, length, output, capacity, written, execSlots);
    IOFree(mi, sizeof(umiBody));
    return built;
}

bool ItlAWDLLegacyInterface::copyMasterIndication(uint8_t *output, size_t capacity, size_t *written,
                                                  const uint8_t *execSlots)
{
    if (!masterIndicationLength || !output || !written || !capacity || !configurationLock)
        return false;
    auto *mi = static_cast<uint8_t *>(IOMalloc(sizeof(masterIndication)));
    if (!mi)
        return false;
    IOLockLock(configurationLock);
    const size_t miLength = masterIndicationLength;
    memcpy(mi, masterIndication, miLength);
    IOLockUnlock(configurationLock);
    const bool ok = buildMITLVs(mi, miLength, output, capacity, written, execSlots);
    IOFree(mi, sizeof(masterIndication));
    return ok;
}

// As Sonoma's buildMITLVs: built in scratch, copied only on success.
bool ItlAWDLLegacyInterface::buildMITLVs(const uint8_t *mi, size_t miLength, uint8_t *output, size_t capacity,
                                         size_t *written, const uint8_t *execSlots)
{
    if (!mi || !miLength || !output || !written || !capacity)
        return false;
    auto *scratch = static_cast<uint8_t *>(IOMalloc(capacity));
    if (!scratch)
        return false;
    size_t length = 0;
    ItlAWDL::ElectionAdvert electAdvert{};
    ItlAWDL::Clock electClock = ItlAWDL::ownClock();
    const bool elect = itlAWDLClockState(&electAdvert, &electClock);
    bool built = ItlAWDL::buildMasterIndicationTLVs(mi, miLength, localFrameAddress, scratch, capacity, &length,
                                                    uint8_t(itlAWDLFixedChannel()), uint8_t(itlAWDLChannelClass()),
                                                    itlLegacyTwoStreams(), execSlots, elect ? &electAdvert : nullptr);
    if (!built && (execSlots || elect)) {
        length = 0;
        built = ItlAWDL::buildMasterIndicationTLVs(mi, miLength, localFrameAddress, scratch, capacity, &length,
                                                   uint8_t(itlAWDLFixedChannel()), uint8_t(itlAWDLChannelClass()),
                                                   itlLegacyTwoStreams());
    }
    if (built && length <= capacity) {
        memcpy(output, scratch, length);
        *written = length;
    }
    IOFree(scratch, capacity);
    return built && length <= capacity;
}

// ---- Frames.

// A received AWDL action frame (802.11 header, body, then four FCS bytes past `length`) to the peer manager, the
// way AppleBCMWLAN hands one up on 13.7.8: the body from the category byte in an mbuf, and the 72-byte header
// (peer, apple80211_channel at +12, RSSI at +44) to bpfTapInput with DLT 12, which calls the peer manager's
// actionFrameInput and then the BPF tap. Neither keeps the mbuf.
IOReturn ItlAWDLLegacyInterface::receiveManagementFrame(const uint8_t *frame, size_t length, uint32_t channel,
                                                        int32_t rssi)
{
    if (!ready() || !workLoop->inGate())
        return kIOReturnNotReady;
    struct Sink {
        ItlAWDLLegacyInterface *interface;
        mbuf_t acquire() {
            mbuf_t m = nullptr;
            return mbuf_getpacket(MBUF_DONTWAIT, &m) == 0 ? m : nullptr;
        }
        void *bytes(mbuf_t m) { return mbuf_data(m); }
        size_t capacity(mbuf_t m) { return mbuf_maxlen(m); }
        void giveBack(mbuf_t m) { mbuf_freem(m); }
        void setLength(mbuf_t m, size_t n) { mbuf_setlen(m, n); mbuf_pkthdr_setlen(m, n); }
        void submit(mbuf_t m, ItlAWDL::ManagementMetadata *metadata) {
            interface->bpfTapInput(m, 12, metadata, sizeof(*metadata));
            mbuf_freem(m);
        }
    } sink = {this};
    const uint32_t band = channel <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ;
    const IOReturn result = ItlAWDL::copyManagementFrame(sink, frame, length, channel, band, rssi);
    if (result == kIOReturnSuccess)
        ++managementSubmissions;
    else
        ++managementFailures;
    return result;
}

// AWDL data the listener heard (802.11 data frame, four FCS bytes after it): an 802.3 frame to inputPacket, which
// sets the receiving interface, passes it through the peer manager and up the stack, and always keeps the mbuf.
void ItlAWDLLegacyInterface::observeDataFrame(const uint8_t *frame, size_t length)
{
    if (!dataDeliverEnabled || !ready() || !workLoop->inGate()) {
        ++itlAWDLRxDisabled;
        return;
    }
    ++rxHanded;
    if ((++rxSincePublish & 15) == 1)
        publishCounters();   // the first frame and every 16th after it, as transmit pops publish too
    ItlAWDL::DataFrameView view;
    if (ItlAWDL::parseDataFrame(frame, length, true, &view) != ItlAWDL::ParseResult::Valid) {
        ++itlAWDLRxParseBad;
        return;
    }
    if (!(*view.destination & 1) && memcmp(view.destination, localFrameAddress, 6)) {
        ++itlAWDLRxNotOurs;
        memcpy(rxNotOursLast, view.destination, sizeof(rxNotOursLast));
        return;
    }
    if (!memcmp(view.source, localFrameAddress, 6)) {
        ++itlAWDLRxSelf;
        return;
    }
    if (view.ip.minExtension != 3 || view.ip.presence != 4) {
        ++itlAWDLRxMetaOther;
        itlAWDLRxMetaLast = uint32_t(view.ip.minExtension) << 8 | view.ip.presence;
    }
    const size_t wanted = 14 + view.ip.length;
    mbuf_t m = nullptr;
    if (mbuf_getpacket(MBUF_DONTWAIT, &m) || !m) {
        ++itlAWDLRxAllocFail;
        return;
    }
    if (wanted > mbuf_maxlen(m)) {
        mbuf_freem(m);
        ++itlAWDLRxPrepFail;
        return;
    }
    size_t written = 0;
    auto *bytes = static_cast<uint8_t *>(mbuf_data(m));
    if (ItlAWDL::copyDataEthernet(view, bytes, wanted, &written) != ItlAWDL::BuildResult::Ready || written != wanted) {
        mbuf_freem(m);
        ++itlAWDLRxCopyFail;
        return;
    }
    mbuf_setlen(m, wanted);
    mbuf_pkthdr_setlen(m, wanted);
    inputPacket(m, nullptr);
    ++dataDelivered;
    ++itlAWDLRxDelivered;
}

// awdl0's output (IO80211VirtualInterface::_outputStartGated calls this for each packet). The default puts the
// packet in IO80211's flow queues for a chip that pulls them; here a copy goes to the transmit queue the HAL pops,
// and the mbuf is freed either way, as the default does (0 sent, 1 dropped).
UInt32 ItlAWDLLegacyInterface::outputPacket(mbuf_t m, void *)
{
    if (!m)
        return 1;
    ++outputOffered;
    if (!dataTransmitEnabled || !workLoop) {
        mbuf_freem(m);
        ++transmitDropped;
        return 1;
    }
    if (workLoop->inGate())
        return queueOutput(m);
    ++outputOutsideGate;
    UInt32 result = 1;
    workLoop->runAction([](OSObject *owner, void *packet, void *out, void *, void *) -> IOReturn {
        *static_cast<UInt32 *>(out) = static_cast<ItlAWDLLegacyInterface *>(owner)->queueOutput(static_cast<mbuf_t>(packet));
        return kIOReturnSuccess;
    }, this, m, &result);
    return result;
}

UInt32 ItlAWDLLegacyInterface::queueOutput(mbuf_t m)
{
    const size_t length = mbuf_pkthdr_len(m);
    bool queued = false;
    if (transmitFrames && length >= 14 && length <= sizeof(transmitFrames->bytes) && transmitQueued < transmitFrameCount) {
        auto &frame = transmitFrames[(transmitHead + transmitQueued) % transmitFrameCount];
        if (mbuf_copydata(m, 0, length, frame.bytes) == 0) {
            size_t kept = length;
            if (itlLegacyStripAwdlHeader(frame.bytes, &kept))
                ++outputHeadersStripped;
            frame.length = uint16_t(kept);
            ++transmitQueued;
            ++transmitAccepted;
            queued = true;
            checkOutput(frame.bytes, kept);
        }
    }
    if (!queued)
        ++transmitDropped;
    mbuf_freem(m);
    return queued ? 0 : 1;
}

// The same code as ItlAWDLInterface::popTransmit (AirportItlwmV2.cpp); tests/awdl_legacy.py keeps them equal.
bool ItlAWDLLegacyInterface::popTransmit(uint8_t *output, size_t available, size_t *written,
                                   const uint8_t *holdPayloadFor, bool holdEverySize, const ItlAWDL::TxPassList *pass,
                                   const ItlAWDL::TxPassList *holdList)
{
    ++transmitDepthBins[ItlAWDL::depthBin(transmitQueued + parkedQueued)];
    // Whether a peer's unicast data waits now: the one peer the radio holds (holdPayloadFor), a further slot's
    // peer that can't take frames now (holdList, -itlawdlmultipeer), or, while the listener is on a second channel
    // (-itlschedsecond), every peer that isn't on that channel (pass).
    auto listHeld = [&](const uint8_t *addr) { return holdList && holdList->contains(addr); };
    auto peerHeld = [&](const uint8_t *addr) {
        return (holdPayloadFor && ItlAWDL::sameAddress(addr, holdPayloadFor)) || listHeld(addr) ||
            (pass && pass->holds(addr));
    };
    auto findParked = [&](const uint8_t *addr) -> int {
        for (unsigned i = 0; i < parkedPeerCount; ++i)
            if (ItlAWDL::sameAddress(parkedPeerTable[i].addr, addr))
                return int(i);
        return -1;
    };
    // parkedPeer names the peer whose parked frame is oldest, as it named the one parked peer before.
    auto notePeer = [&]() {
        uint32_t oldest = 0;
        for (unsigned i = 0; i < parkedPeerCount; ++i) {
            const uint32_t order = parkedFrames[parkedPeerTable[i].first].order;
            if (!i || int32_t(order - oldest) < 0) {
                oldest = order;
                memcpy(parkedPeer, parkedPeerTable[i].addr, sizeof(parkedPeer));
            }
        }
    };
    // The parked frames first: of the peers no longer held, the one whose frame was parked first, its oldest frame.
    while (parkedQueued) {
        int pick = -1;
        uint32_t oldest = 0;
        for (unsigned i = 0; i < parkedPeerCount; ++i) {
            const uint32_t order = parkedFrames[parkedPeerTable[i].first].order;
            if (!peerHeld(parkedPeerTable[i].addr) && (pick < 0 || int32_t(order - oldest) < 0)) {
                pick = int(i);
                oldest = order;
            }
        }
        if (pick < 0)
            break;
        auto &peer = parkedPeerTable[pick];
        const unsigned index = peer.first;
        auto &frame = parkedFrames[index];
        const auto result = ItlAWDL::buildDataFrameFromEthernet(frame.bytes, frame.length, localFrameAddress,
                                                                transmitSequence, output, available, written);
        peer.first = frame.next;
        if (!--peer.count) {
            parkedPeerTable[pick] = parkedPeerTable[--parkedPeerCount];
        }
        frame.length = 0;   // an empty slot until the ring's head passes it
        --parkedQueued;
        while (parkedUsed && !parkedFrames[parkedHead].length) {
            parkedHead = (parkedHead + 1) % parkedFrameCount;
            --parkedUsed;
        }
        notePeer();
        ++transmitPopped;
        if (result == ItlAWDL::BuildResult::Ready) {
            ++transmitSequence;
            return true;
        }
        ++transmitDropped;
    }
    while (transmitQueued) {
        const auto &frame = transmitFrames[transmitHead];
        const auto result = ItlAWDL::buildDataFrameFromEthernet(frame.bytes, frame.length, localFrameAddress,
                                                                transmitSequence, output, available, written);
        // Hold what is for the capped peer. With holdEverySize (iface160) that is every unicast data frame for
        // it: a short frame let past would overtake the held packets of the same QUIC connection on the
        // listener's unpaused queue, and QUIC counts overtaken packets as lost. Without it, only payload-sized
        // frames, as on iface157 to iface159. Held frames are parked, in order, so the frames behind them for
        // other peers still go; once some of its frames are parked, all of that peer's later ones join them.
        // A peer held by the pass list (another channel) waits with every size: it isn't there to hear any. Group
        // frames wait under their group address while the list is active, as the peers on the home channel would
        // miss them; they're only ever parked then, so without a list they go as before.
        const bool dataFrame = result == ItlAWDL::BuildResult::Ready && output[0] == 0x08;
        const bool unicastData = dataFrame && !(output[4] & 1);
        const bool held = (unicastData && holdPayloadFor && (holdEverySize || *written >= 1200) &&
                           ItlAWDL::sameAddress(output + 4, holdPayloadFor)) ||
            (unicastData && listHeld(output + 4)) || (dataFrame && pass && pass->holds(output + 4));
        const int parkedAt = dataFrame && parkedQueued ? findParked(output + 4) : -1;
        const bool behindParked = parkedAt >= 0;
        if (held || behindParked) {
            const bool shortFrame = *written < 1200;
            // A frame held only by the pass list (another channel) may use half the ring: the rest stays for the
            // home channel's own holds, so a visit can't fill it and stop awdl0 behind a held frame once home.
            const bool passOnly = !(unicastData && holdPayloadFor && ItlAWDL::sameAddress(output + 4, holdPayloadFor)) &&
                !(unicastData && listHeld(output + 4)) && pass && pass->holds(output + 4);
            const bool roomForPass = !passOnly || parkedUsed < parkedFrameCount / 2;
            if (parkedFrames && parkedUsed < parkedFrameCount && roomForPass &&
                (behindParked || parkedPeerCount < parkedPeerMax)) {
                const unsigned index = (parkedHead + parkedUsed) % parkedFrameCount;
                auto &slot = parkedFrames[index];
                slot.length = frame.length;
                slot.next = 0xffff;
                slot.order = ++parkedSerial;
                memcpy(slot.bytes, frame.bytes, frame.length);
                if (behindParked) {
                    auto &peer = parkedPeerTable[parkedAt];
                    parkedFrames[peer.last].next = uint16_t(index);
                    peer.last = uint16_t(index);
                    ++peer.count;
                } else {
                    auto &peer = parkedPeerTable[parkedPeerCount++];
                    memcpy(peer.addr, output + 4, sizeof(peer.addr));
                    peer.first = peer.last = uint16_t(index);
                    peer.count = 1;
                }
                ++parkedUsed;
                ++parkedQueued;
                parkedPeak = max(parkedPeak, parkedQueued);
                notePeer();
                ++transmitParked;
                if (shortFrame)
                    ++transmitHeldShort;
                transmitHead = (transmitHead + 1) % transmitFrameCount;
                --transmitQueued;
                continue;
            }
            if (parkedFrames && parkedUsed < parkedFrameCount)
                ++parkedTableFull;   // room in the ring, but every peer entry is taken
            // No room to park it: it waits at the head, and what is behind it waits too, as before.
            // Once per frame, not once per attempt: the pump asks again every millisecond.
            if (shortFrame && transmitHeldMark != transmitPopped + 1) {
                transmitHeldMark = transmitPopped + 1;
                ++transmitHeldShort;
            }
            return false;
        }
        transmitHead = (transmitHead + 1) % transmitFrameCount;
        --transmitQueued;
        ++transmitPopped;
        if (result == ItlAWDL::BuildResult::Ready) {
            if (parkedQueued)
                ++transmitPassed;   // Went ahead of the held peer's frames.
            ++transmitSequence;
            return true;
        }
        ++transmitDropped;
    }
    return false;
}

bool ItlAWDLLegacyInterface::popTransmitFor(uint8_t *output, size_t available, size_t *written, const uint8_t *destination,
                                      size_t maxLength)
{
    if (!output || !written || !destination || parkedQueued || !transmitQueued)
        return false;
    const auto &frame = transmitFrames[transmitHead];
    if (frame.length < 14 || !ItlAWDL::sameAddress(frame.bytes, destination))
        return false;
    size_t length = 0;
    const auto result = ItlAWDL::buildDataFrameFromEthernet(frame.bytes, frame.length, localFrameAddress,
                                                            transmitSequence, output, available, &length);
    if (result != ItlAWDL::BuildResult::Ready || length > maxLength || output[0] != 0x08 || (output[4] & 1) ||
        !ItlAWDL::sameAddress(output + 4, destination))
        return false;   // left for popTransmit, which handles it as before (a bad one is dropped there)
    transmitHead = (transmitHead + 1) % transmitFrameCount;
    --transmitQueued;
    ++transmitPopped;
    ++transmitSequence;
    *written = length;
    return true;
}

// Every packet was copied and freed when it arrived, so there is nothing to complete: only the address to
// follow and the counters to publish.
bool ItlAWDLLegacyInterface::serviceTransmit()
{
    uint8_t address[6];
    currentAddress(address);
    if (transmitPopped != transmitLastPublished) {
        transmitLastPublished = transmitPopped;
        publishCounters();
    }
    return transmitQueued || parkedQueued;
}

void ItlAWDLLegacyInterface::publishCounters()
{
    char text[320];
    snprintf(text, sizeof(text),
             "tx offered %u accepted %u popped %u dropped %u parked %u (peak %u, table full %u) passed %u; "
             "outside gate %u; rx frames to peer manager %u (failed %u), data delivered %u; "
             "sync built %u (MI %u, PSF %u) failed %u; MI updates %u rejected %u; UMI %u sent %u stale %u rejected %u",
             outputOffered, transmitAccepted, transmitPopped, transmitDropped, transmitParked, parkedPeak,
             parkedTableFull, transmitPassed, outputOutsideGate, managementSubmissions, managementFailures,
             dataDelivered, syncBuilt, syncMIBuilt, syncPSFBuilt, syncFailed, masterIndicationUpdates,
             masterIndicationRejected, umiRequests, umiSent, umiStale, umiRejected);
    setProperty("ItlwmAWDLLegacyCounters", text);
    snprintf(text, sizeof(text),
             "AWDL header taken off %u; will refuse: short %u, not IPv6 %u (last type 0x%04x), no destination %u, "
             "bad IPv6 length %u; address from macOS's frames %s (taken %u times)",
             outputHeadersStripped, refusedShort, refusedNotIPv6, refusedLastType, refusedNoDestination,
             refusedPayload, addressFromOutput ? "yes" : "no", outputAddressChanges);
    setProperty("ItlwmAWDLTxCheck", text);
    // Received data the HAL handed to awdl0: passed up, or why not. "not ours" frames went to another unicast
    // address than this interface's (shown as their last three bytes, beside ours).
    snprintf(text, sizeof(text),
             "handed %u: delivered %u; not ours %u (last to ..:%02x:%02x:%02x, ours ..:%02x:%02x:%02x); self %u; "
             "unparsed %u; buffer failures %u; disabled %u; other ext/presence %u (last %u/%u)",
             rxHanded, dataDelivered, itlAWDLRxNotOurs, rxNotOursLast[3], rxNotOursLast[4], rxNotOursLast[5],
             localFrameAddress[3], localFrameAddress[4], localFrameAddress[5], itlAWDLRxSelf, itlAWDLRxParseBad,
             itlAWDLRxAllocFail + itlAWDLRxPrepFail + itlAWDLRxCopyFail, itlAWDLRxDisabled, itlAWDLRxMetaOther,
             itlAWDLRxMetaLast >> 8, itlAWDLRxMetaLast & 255);
    setProperty("ItlwmAWDLRxCheck", text);
}

// The sync frame (PSF or MIF) the HAL sends, built as AirportItlwm::buildAWDLSyncProbe (AirportItlwmV2.cpp) builds
// it: macOS's template, its MI (or a unicast MI), the HAL's schedule and election.
IOReturn ItlAWDLLegacyInterface::buildSyncProbe(mbuf_t *packet, uint64_t nowUS)
{
    if (!packet || *packet)
        return kIOReturnBadArgument;
    if (!ready() || !workLoop->inGate() || !configurationLock)
        return kIOReturnNotReady;
    struct Snapshot {
        apple80211_awdl_sync_params parameters;
        uint8_t address[6];
        size_t templateLength;
        uint8_t staticTLVs[ItlAWDLFrameTemplate::capacity];
    };
    auto *snapshot = IONew(Snapshot, 1);
    if (!snapshot)
        return kIOReturnNoMemory;
    currentAddress(snapshot->address);
    IOLockLock(configurationLock);
    apple80211_awdl_sync_params parameters = {};
    const IOReturn status = requested_AWDL_SYNC_PARAMS.get(&parameters);
    snapshot->templateLength = frameTemplate.size();
    const IOReturn copied = snapshot->templateLength ?
        frameTemplate.copy(snapshot->staticTLVs, sizeof(snapshot->staticTLVs)) : kIOReturnNotReady;
    IOLockUnlock(configurationLock);
    if ((status != kIOReturnSuccess && status != kIOReturnNotReady) || copied != kIOReturnSuccess) {
        IODelete(snapshot, Snapshot, 1);
        return kIOReturnNotReady;
    }
    snapshot->parameters = parameters;
    uint8_t execSlots[16];
    bool exec = itlAWDLExecPlan(execSlots);
    if (exec && !ItlAWDL::encodableSchedule(execSlots))
        exec = false;
    const uint8_t *execPlan = exec ? execSlots : nullptr;
    uint8_t umiTo[6] = {};
    size_t umiBytes = 0;
    const bool isUMI = itlAWDLUmiPending && itlAWDLUmiGo &&
        takeUnicastMI(snapshot->staticTLVs, sizeof(snapshot->staticTLVs), &umiBytes, umiTo, nowUS, execPlan);
    const bool wantMI = !isUMI && (itlAWDLForceMI || (probeSequence & 1));
    size_t miLength = isUMI ? umiBytes : 0;
    const bool isMI = isUMI || (wantMI &&
        copyMasterIndication(snapshot->staticTLVs, sizeof(snapshot->staticTLVs), &miLength, execPlan));
    const bool isPSF = !isMI && !wantMI && masterIndicationLength != 0;
    if (isMI)
        snapshot->templateLength = miLength;
    // Refuse TLVs that run past the end, and a channel sequence (18) in an ordinary frame: the HAL's schedule is
    // the one that goes out.
    bool valid = true;
    for (size_t off = 0; off < snapshot->templateLength;) {
        if (snapshot->templateLength - off < 3) { valid = false; break; }
        const size_t count = ItlAWDL::read16(snapshot->staticTLVs + off + 1);
        if (count > snapshot->templateLength - off - 3 || (!isMI && snapshot->staticTLVs[off] == 18)) {
            valid = false;
            break;
        }
        off += 3 + count;
    }
    if (valid) {
        uint32_t selfMetric = 0, selfCounter = 0, electionId = 0;
        if (ItlAWDL::templateSelfElection(snapshot->staticTLVs, snapshot->templateLength, &selfMetric, &selfCounter)) {
            itlAWDLSelfMetric = selfMetric;
            itlAWDLSelfCounter = selfCounter;
            itlAWDLSelfKnown = 1;
        }
        if (ItlAWDL::templateSelfElectionId(snapshot->staticTLVs, snapshot->templateLength, &electionId)) {
            itlAWDLSelfElectionId = electionId;
            itlAWDLSelfElectionIdKnown = 1;
        }
    }
    ItlAWDL::ElectionAdvert electAdvert{};
    ItlAWDL::Clock electClock = ItlAWDL::ownClock();
    const bool elect = itlAWDLClockState(&electAdvert, &electClock);
    if (valid && !isMI && extendFrames)
        ItlAWDL::extendWithPeerTLVs(snapshot->staticTLVs, &snapshot->templateLength, sizeof(snapshot->staticTLVs),
                                    snapshot->address, uint8_t(itlAWDLFixedChannel()), uint8_t(itlAWDLChannelClass()),
                                    itlLegacyTwoStreams(), execPlan, elect ? &electAdvert : nullptr);
    uint8_t sync[73];
    size_t syncLength = 0;
    const uint8_t fixedChannel = uint8_t(itlAWDLFixedChannel());
    constexpr uint16_t kSyncFlags = 0x1800;   // as every Apple device sends (AirportItlwmV2.cpp)
    ItlAWDL::SyncPrefix settings = {fixedChannel, fixedChannel, 0, 0, 16, 110, kSyncFlags, 16, 16, 0, 3, 3, 3, 3, {}};
    memcpy(settings.master, elect ? electAdvert.master : snapshot->address, 6);
    uint64_t clockEpochUS = 0;
    uint16_t clockInitialAW = 0;
    if (elect)
        ItlAWDL::clockEpoch(electClock, nowUS, &clockEpochUS, &clockInitialAW);
    const auto schedule = ItlAWDL::buildLocalFixedSchedule(settings, clockEpochUS, nowUS, clockInitialAW, sync,
                                                           sizeof(sync), &syncLength, execPlan);
    IOReturn error = valid ? kIOReturnUnsupported : kIOReturnBadArgument;
    mbuf_t result = nullptr;
    if (valid && schedule == ItlAWDL::BuildResult::Ready) {
        if (mbuf_getpacket(MBUF_DONTWAIT, &result) || !result) {
            error = kIOReturnNoMemory;
        } else {
            error = kIOReturnError;
            ItlAWDL::LocalFrame frame = {{}, {255, 255, 255, 255, 255, 255}, uint8_t(isPSF ? 0 : 3),
                uint16_t(probeSequence & 4095), uint32_t(nowUS), uint32_t(nowUS), sync, syncLength,
                snapshot->staticTLVs, snapshot->templateLength};
            memcpy(frame.source, snapshot->address, 6);
            if (isUMI)
                memcpy(frame.receiver, umiTo, 6);
            size_t length = 0;
            if (ItlAWDL::buildLocalFrame(frame, static_cast<uint8_t *>(mbuf_data(result)), mbuf_maxlen(result),
                                         &length) == ItlAWDL::BuildResult::Ready) {
                mbuf_setlen(result, length);
                mbuf_pkthdr_setlen(result, length);
                *packet = result;
                error = kIOReturnSuccess;
                itlAWDLFrameDumpTx(static_cast<const uint8_t *>(mbuf_data(result)), length, nowUS);
                probeSequence = uint16_t((probeSequence + (isUMI ? 2 : 1)) & 4095);
                if (isUMI)
                    ++umiSent;
            } else {
                mbuf_freem(result);
            }
        }
    }
    IODelete(snapshot, Snapshot, 1);
    if (error != kIOReturnSuccess)
        probeSequence = uint16_t((probeSequence + 1) & 4095);
    itlAWDLLastBuildMI = error == kIOReturnSuccess && isMI && !isUMI;
    if (error == kIOReturnSuccess) {
        ++syncBuilt;
        if (isMI)
            ++syncMIBuilt;
        else if (isPSF)
            ++syncPSFBuilt;
    } else {
        ++syncFailed;
    }
    return error;
}

// ---- The glue the HAL calls (ItlIwx.cpp, ITL_AWDL_GLUE). `owner` is the controller; everything runs under its
// work loop's gate, which IO80211 shares.

static ItlAWDLLegacyInterface *itlLegacyInterface(IOEthernetController *owner)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    if (!controller || !controller->fAWDLInterface)
        return nullptr;
    auto *interface = OSDynamicCast(ItlAWDLLegacyInterface, controller->fAWDLInterface);
    return interface && interface->ready() && interface->sharedWorkLoop()->inGate() ? interface : nullptr;
}

IOReturn itlAWDLReceiveAction(IOEthernetController *owner, mbuf_t packet, size_t frameLength, uint32_t channel,
                              int32_t rssi)
{
    auto *interface = itlLegacyInterface(owner);
    // The HAL's span excludes four FCS bytes the packet itself still has (as on Sonoma).
    if (!interface || !packet || mbuf_next(packet) || frameLength > mbuf_len(packet) ||
        mbuf_len(packet) - frameLength != 4)
        return kIOReturnNotReady;
    return interface->receiveManagementFrame(static_cast<const uint8_t *>(mbuf_data(packet)), frameLength, channel,
                                             rssi);
}

void itlAWDLObserveData(IOEthernetController *owner, const uint8_t *frame, size_t length)
{
    if (auto *interface = itlLegacyInterface(owner))
        interface->observeDataFrame(frame, length);
    else
        ++itlAWDLRxDisabled;
}

IOReturn itlAWDLBuildSyncProbe(IOEthernetController *owner, mbuf_t *packet, uint64_t nowUS)
{
    auto *interface = itlLegacyInterface(owner);
    return interface ? interface->buildSyncProbe(packet, nowUS) : kIOReturnNotReady;
}

static IOReturn itlLegacyPop(IOEthernetController *owner, mbuf_t *packet, const uint8_t *holdPayloadFor,
                             bool holdEverySize, const ItlAWDL::TxPassList *pass, const ItlAWDL::TxPassList *holdList)
{
    auto *interface = itlLegacyInterface(owner);
    if (!packet || *packet || !interface)
        return kIOReturnNotReady;
    mbuf_t result = nullptr;
    if (mbuf_getpacket(MBUF_DONTWAIT, &result) || !result)
        return kIOReturnNoMemory;
    size_t length = 0;
    if (!interface->popTransmit(static_cast<uint8_t *>(mbuf_data(result)), mbuf_maxlen(result), &length,
                                holdPayloadFor, holdEverySize, pass, holdList)) {
        mbuf_freem(result);
        return kIOReturnNotFound;
    }
    mbuf_setlen(result, length);
    mbuf_pkthdr_setlen(result, length);
    *packet = result;
    return kIOReturnSuccess;
}

IOReturn itlAWDLBuildTransmit(IOEthernetController *owner, mbuf_t *packet)
{
    return itlLegacyPop(owner, packet, nullptr, false, nullptr, nullptr);
}

IOReturn itlAWDLBuildTransmit(IOEthernetController *owner, mbuf_t *packet, const uint8_t *holdPayloadFor)
{
    return itlLegacyPop(owner, packet, holdPayloadFor, false, nullptr, nullptr);
}

IOReturn itlAWDLBuildTransmit(IOEthernetController *owner, mbuf_t *packet, const uint8_t *holdPayloadFor,
                              bool holdEverySize)
{
    return itlLegacyPop(owner, packet, holdPayloadFor, holdEverySize, nullptr, nullptr);
}

IOReturn itlAWDLBuildTransmit(IOEthernetController *owner, mbuf_t *packet, const uint8_t *holdPayloadFor,
                              bool holdEverySize, const ItlAWDL::TxPassList *pass)
{
    return itlLegacyPop(owner, packet, holdPayloadFor, holdEverySize, pass, nullptr);
}

IOReturn itlAWDLBuildTransmit(IOEthernetController *owner, mbuf_t *packet, const uint8_t *holdPayloadFor,
                              bool holdEverySize, const ItlAWDL::TxPassList *pass, const ItlAWDL::TxPassList *holdList)
{
    return itlLegacyPop(owner, packet, holdPayloadFor, holdEverySize, pass, holdList);
}

IOReturn itlAWDLBuildTransmitFor(IOEthernetController *owner, mbuf_t *packet, const uint8_t *destination,
                                 size_t maxLength)
{
    auto *interface = itlLegacyInterface(owner);
    if (!packet || *packet || !destination || !interface)
        return kIOReturnNotReady;
    mbuf_t result = nullptr;
    if (mbuf_getpacket(MBUF_DONTWAIT, &result) || !result)
        return kIOReturnNoMemory;
    size_t length = 0;
    if (!interface->popTransmitFor(static_cast<uint8_t *>(mbuf_data(result)), mbuf_maxlen(result), &length,
                                   destination, maxLength)) {
        mbuf_freem(result);
        return kIOReturnNotFound;
    }
    mbuf_setlen(result, length);
    mbuf_pkthdr_setlen(result, length);
    *packet = result;
    return kIOReturnSuccess;
}

unsigned itlAWDLTransmitHeldShort(IOEthernetController *owner)
{
    auto *interface = itlLegacyInterface(owner);
    return interface ? interface->heldShortTransmit() : 0;
}

unsigned itlAWDLTransmitQueued(IOEthernetController *owner)
{
    auto *interface = itlLegacyInterface(owner);
    return interface ? interface->queuedTransmit() : 0;
}

bool itlAWDLServiceTransmit(IOEthernetController *owner)
{
    auto *interface = itlLegacyInterface(owner);
    return interface && interface->serviceTransmit();
}

// ---- The controller's side.

bool itlAWDLLegacyEnabled()
{
    static int cached = -1;
    if (cached < 0)
        cached = itlAWDLBuildAllowed() && itlAWDLFlag("-itlawdliface") ? 1 : 0;
    return cached == 1;
}

// The AW-start timer's state (below): 0 not read yet, 1 off, 2 on, 3 stopped by itlAWDLLegacyStop. Read and changed
// only under the shared work loop's gate, except by itlAWDLLegacyStart, which runs before anything else can touch it.
static int gLegacyAwState;

IO80211VirtualInterface *itlAWDLLegacyCreate(AirportItlwm *controller, ether_addr *address, UInt role)
{
    if (!controller || !address || role != APPLE80211_VIF_AWDL || !itlAWDLLegacyEnabled() || !_fWorkloop)
        return nullptr;
    if (controller->fHalService) {
        const auto *ic = controller->fHalService->get80211Controller();
        if (ic && ic->ic_sup_mcs[0])
            gLegacyCardStreams = ic->ic_sup_mcs[1] ? 2 : 1;
    }
    auto *interface = new ItlAWDLLegacyInterface;
    if (!interface)
        return nullptr;
    // init() is IO80211VirtualInterface's: it attaches awdl0's ifnet and, for role 6, creates IO80211AWDLPeerManager.
    if (!interface->init(controller, address, role, "awdl") || !interface->setup(_fWorkloop, *address)) {
        controller->setProperty("ItlwmAWDLFactoryStage", "initialization-failed");
        interface->release();
        return nullptr;
    }
    controller->setProperty("ItlwmAWDLFactoryStage", "initialized");
    return interface;
}

// -itlawstart: APPLE80211_M_AWDL_AVAILABILITY_WINDOW_END (43, 40 bytes) then _START (41, 36 bytes) on awdl0 at
// each extended AW of the HAL's clock, as the chip's events. 13.7.8's AppleBCMWLAN posts both on awdl0 with
// Sonoma's layouts. The timer runs on the shared work loop, so the interface can't go away under it.
//
// The start's +4 is the sync role, 1 master or 2 slave (event 46's numbering, ItlInfraReport.hpp). Sonoma's
// layout leaves it 0, but 13.7.8's peer manager takes it as its sync state: IO80211AWDLPeerManager::
// reportDataPathEvents (event 41) stores it at +0xcd4, and actionFrameInput's handler returns before parsing, with
// no log, while that is 0. With 0 there, no received action frame added a peer, and awdl0 logged "Peer not found"
// for every peer's data (seen on an AX201, 2026-12-05). Read from 22H730's kernel collection.
static IOTimerEventSource *gLegacyAwTimer;
static uint32_t gLegacyAwPosted, gLegacyAwIdle, gLegacyWatchTicks, gLegacyAwRole;
static uint32_t itlAWDLLegacyAwRole()
{
    return itlAWDLAwStartFollowing ? 2 : 1;
}

static void itlLegacyAwFire(OSObject *owner, IOTimerEventSource *sender)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    if (!controller || !sender)
        return;
    uint64_t next = 100000;
    auto *interface = controller->fAWDLInterface ? OSDynamicCast(ItlAWDLLegacyInterface, controller->fAWDLInterface)
                                                 : nullptr;
    if (interface && !interface->ready())
        interface = nullptr;
    if (interface)
        interface->runPeerCache();   // the cache indications first, as Sonoma's timer posts them
    uint8_t end[40], start[36];
    if (interface && itlAWDLAwEnd(end, sizeof(end)))
        interface->postMessage(APPLE80211_M_AWDL_AVAILABILITY_WINDOW_END, end, sizeof(end));
    if (interface && itlAWDLAwStart(start, &next)) {
        gLegacyAwRole = itlAWDLLegacyAwRole();   // the role of this start: itlAWDLAwStart just set it
        memcpy(start + 4, &gLegacyAwRole, sizeof(gLegacyAwRole));
        interface->postMessage(APPLE80211_M_AWDL_AVAILABILITY_WINDOW_START, start, sizeof(start));
        ++gLegacyAwPosted;
    } else {
        ++gLegacyAwIdle;
    }
    if (next < 2000)
        next = 2000;
    if (next > 200000)
        next = 200000;
    sender->setTimeoutUS(uint32_t(next));
}

// The timer's state is shared by three threads: the watchdog (its own work loop), stop() and releaseAll() (the
// termination thread) and the timer itself (the shared work loop, under its gate). The watchdog and the stop path
// change it under that gate too, so a tick can't start the timer while stop() takes it away, or after
// (tests/awdl_legacy_sim.py checks every change to the timer is gated). The watchdog waits for this gate while it holds
// its own loop's; nothing holds this gate while waiting for the watchdog loop's (only start() and releaseAll(), with
// no gate held, add or remove the watchdog's timer), so the two can't deadlock.
static IOReturn itlLegacyWatchdogGated(OSObject *owner, void *, void *, void *, void *)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    if (!controller)
        return kIOReturnBadArgument;
    if (!gLegacyAwState) {
        gLegacyAwState = itlAWDLLegacyEnabled() && itlResFlag("-itlawstart", 0x1) ? 2 : 1;
        controller->setProperty("ItlwmAWDLBuildCheck", itlAWDLBuildStatus());
        if (gLegacyAwState == 2) {
            gLegacyAwTimer = IOTimerEventSource::timerEventSource(controller, itlLegacyAwFire);
            if (gLegacyAwTimer && _fWorkloop->addEventSource(gLegacyAwTimer) == kIOReturnSuccess)
                gLegacyAwTimer->setTimeoutMS(100);
            else
                OSSafeReleaseNULL(gLegacyAwTimer);
        }
    }
    // The cache indications, each second, for when the AW-start timer is off (it posts them sooner when it runs). Not
    // once the controller has stopped.
    auto *interface = gLegacyAwState != 3 && controller->fAWDLInterface
                          ? OSDynamicCast(ItlAWDLLegacyInterface, controller->fAWDLInterface) : nullptr;
    if (interface && interface->ready())
        interface->runPeerCache();
    if (++gLegacyWatchTicks % 5)
        return kIOReturnSuccess;
    if (gLegacyAwTimer) {
        char text[96];
        snprintf(text, sizeof(text), "posted %u idle %u; sync role %u (1 master, 2 slave)", gLegacyAwPosted,
                 gLegacyAwIdle, gLegacyAwRole);
        controller->setProperty("ITLAWDLAwStartPosts", text);
    }
    return kIOReturnSuccess;
}

void itlAWDLLegacyWatchdog(AirportItlwm *controller)
{
    if (controller && _fWorkloop)
        _fWorkloop->runAction(itlLegacyWatchdogGated, controller);
}

static IOReturn itlLegacyStopGated(OSObject *, void *, void *, void *, void *)
{
    if (gLegacyAwTimer) {
        gLegacyAwTimer->cancelTimeout();
        if (_fWorkloop)
            _fWorkloop->removeEventSource(gLegacyAwTimer);
        OSSafeReleaseNULL(gLegacyAwTimer);
    }
    // Stopped, not "not read yet": the watchdog runs on its own work loop until releaseAll cancels it, after stop()
    // and releaseAll have called this, and a tick in between would otherwise start the timer again, to read the
    // HAL after it's released and fire on a controller that's gone (tests/awdl_legacy_sim.py, awstart).
    gLegacyAwState = 3;
    return kIOReturnSuccess;
}

void itlAWDLLegacyStop(AirportItlwm *controller)
{
    // Without the shared work loop (a start() that failed early) there is no timer, and no watchdog that could start one.
    if (_fWorkloop)
        _fWorkloop->runAction(itlLegacyStopGated, controller);
    else
        itlLegacyStopGated(controller, nullptr, nullptr, nullptr, nullptr);
}

void itlAWDLLegacyStart(AirportItlwm *)
{
    // Called by start() before this controller's watchdog exists, and after an earlier controller's stop() and
    // releaseAll() took that one's watchdog and timer away, so nothing else can touch the state now: the first
    // watchdog tick reads the flags again.
    gLegacyAwState = 0;
}
#endif
