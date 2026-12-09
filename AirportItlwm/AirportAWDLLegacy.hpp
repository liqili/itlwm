// AirDrop (AWDL) interface for Ventura 13.x (IO80211FamilyLegacy). Built only for the `ventura` target
// (ITL_AWDL_LEGACY), behind the build guard and -itlawdliface, as on Sonoma and later.
//
// Ventura has no IO80211AWDLProtocol, so Sonoma's ItlAWDLInterface (AirportAWDLInterface.hpp) can't be reused:
// awdl0 is an IO80211P2PInterface (role 6) whose init() creates IO80211AWDLPeerManager itself. What macOS asks
// of the chip arrives as apple80211VirtualRequest calls on the controller; this class answers them with the same
// rules as the Sonoma class (requested values, the sync frame template, the master indication and unicast MI,
// the election choice), and moves frames between the HAL and IO80211:
//   received action frames -> bpfTapInput(m, 12, metadata, 72) -> IO80211AWDLPeerManager::actionFrameInput
//   received AWDL data     -> 802.3 frame -> inputPacket(m, nullptr)
//   awdl0 output           -> outputPacket(m) override -> the transmit queue the HAL pops (802.3 -> AWDL data)
// Every layout was read from 13.7.8's (22H730) IO80211FamilyLegacy and AppleBCMWLAN (Broadcom's awdl0), not
// tested on hardware yet.
#pragma once
#include <ItlAWDLTargets.hpp>
#if defined(ITL_AWDL_LEGACY)
#include <Airport/IO80211P2PInterface.h>
#include "AWDLRequestedValue.hpp"
#include "AWDLInactiveProtocol.hpp"
#include <AWDLTxPass.hpp>
#include <AWDLPeerCache.hpp>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>

class ItlAWDLLegacyInterface : public IO80211P2PInterface {
    OSDeclareDefaultStructors(ItlAWDLLegacyInterface)
public:
    // After init(): the address macOS gave awdl0 and the work loop the HAL and IO80211 share.
    bool setup(IOWorkLoop *workLoop, const ether_addr &address);
    // From the controller's apple80211VirtualRequest for this interface. False: not an AWDL request this class
    // answers, and the controller's own handling applies.
    bool handleRequest(UInt type, int request, void *data, IOReturn *result);
    void free() override;
    // awdl0's output: macOS's 802.3 frames, queued for the HAL (only with -itlawdldatatx or -itlawdlcoexdata).
    UInt32 outputPacket(mbuf_t m, void *param) override;

    // The HAL's side, all under the shared work loop's gate.
    IOReturn receiveManagementFrame(const uint8_t *frame, size_t length, uint32_t channel, int32_t rssi);
    void observeDataFrame(const uint8_t *frame, size_t length);
    IOReturn buildSyncProbe(mbuf_t *packet, uint64_t nowUS);
    bool popTransmit(uint8_t *, size_t, size_t *, const uint8_t *holdPayloadFor, bool holdEverySize = false,
                     const ItlAWDL::TxPassList *pass = nullptr, const ItlAWDL::TxPassList *holdList = nullptr);
    bool popTransmitFor(uint8_t *, size_t, size_t *, const uint8_t *destination, size_t maxLength);
    bool serviceTransmit();
    unsigned queuedTransmit() const { return transmitQueued + parkedQueued; }
    unsigned heldShortTransmit() const { return transmitHeldShort; }
    bool ready() const { return isSetUp && workLoop; }
    IOWorkLoop *sharedWorkLoop() const { return workLoop; }
    // -itlpeercache: posts the chip's indications for the peer-cache requests awdl0 accepted (event 51), from the
    // driver's timers under the shared work loop's gate, never from inside IO80211's request.
    void runPeerCache();

private:
    IOReturn handleSet(int request, void *data);
    IOReturn handleGet(int request, void *data);
    UInt32 queueOutput(mbuf_t m);
    IOReturn setSyncEnabled(const apple80211_awdl_sync_enabled *);
    IOReturn setSyncFrameTemplate(const apple80211_awdl_sync_frame_template *);
    IOReturn setChannelSequence(const apple80211_awdl_sync_channel_sequence *);
    IOReturn setElectionRssiThresholds(const apple80211_awdl_election_rssi_thresholds *);
    IOReturn setOobAutoRequest(const apple80211_awdl_oob_request *);
    IOReturn setOobRequest(const apple80211_awdl_oob_request *);
    void storeMasterIndication(const apple80211_awdl_oob_request *);
    void storeUnicastMI(const apple80211_awdl_oob_request *);
    bool copyMasterIndication(uint8_t *, size_t, size_t *, const uint8_t *execSlots);
    bool takeUnicastMI(uint8_t *, size_t, size_t *, uint8_t peer[6], uint64_t nowUS, const uint8_t *execSlots);
    bool buildMITLVs(const uint8_t *mi, size_t miLength, uint8_t *output, size_t capacity, size_t *written,
                     const uint8_t *execSlots);
    void publishRequestedSequence();
    void publishCounters();
    IOReturn setPeerCacheControl(const void *);
    void publishPeerCache();
    void currentAddress(uint8_t out[6]);
    IOReturn unsupported(const char *name) {
        setProperty("ItlwmAWDLLastUnsupported", name);
        return kIOReturnUnsupported;
    }
    template <typename T> IOReturn storeRequested(ItlAWDLRequestedValue<T> &slot, const T *data, const char *name) {
        if (!configurationLock)
            return kIOReturnNotReady;
        IOLockLock(configurationLock);
        const IOReturn result = slot.set(data);
        IOLockUnlock(configurationLock);
        if (result == kIOReturnSuccess)
            setProperty("ItlwmAWDLLastStoredRequest", name);
        return result;
    }
    template <typename T> IOReturn readRequested(const ItlAWDLRequestedValue<T> &slot, T *data) {
        if (!configurationLock)
            return kIOReturnNotReady;
        IOLockLock(configurationLock);
        const IOReturn result = slot.get(data);
        IOLockUnlock(configurationLock);
        return result;
    }

    void checkOutput(const uint8_t *eth, size_t length);

    IOWorkLoop *workLoop = nullptr;
    bool isSetUp = false;
    IOLock *configurationLock = nullptr;
    ItlAWDLNativeState nativeState;
    ItlAWDLFrameTemplate frameTemplate;
    uint8_t localFrameAddress[6] = {};
    // The address IO80211 reported last (getInterfaceAddress), and whether localFrameAddress is instead the one
    // macOS's own frames on awdl0 come from (checkOutput), which holds until IO80211's address changes.
    uint8_t interfaceAddressSeen[6] = {};
    bool addressFromOutput = false;
    unsigned outputAddressChanges = 0;
    // Queued frames popTransmit will refuse (buildDataFrameFromEthernet's checks), counted as they arrive.
    unsigned outputHeadersStripped = 0;   // packets IO80211 handed over with its AWDL header on (13.7.8)
    unsigned refusedShort = 0, refusedNotIPv6 = 0, refusedNoDestination = 0, refusedPayload = 0;
    uint16_t refusedLastType = 0;
    bool dataDeliverEnabled = false, dataTransmitEnabled = false, masterIndicationEnabled = false;
    bool unicastMIEnabled = false, extendFrames = false, rawSamples = false;
    uint16_t probeSequence = 0;
    uint32_t afTxModeValue = 0;
    unsigned requestedSequenceSets = 0, oobRequests = 0;
    unsigned managementSubmissions = 0, managementFailures = 0, dataDelivered = 0;
    // ItlwmAWDLRxCheck: what became of the data the HAL handed over, and where the last frame for another
    // address was going.
    unsigned rxHanded = 0, rxSincePublish = 0;
    uint8_t rxNotOursLast[6] = {};
    unsigned outputOffered = 0, outputOutsideGate = 0;
    unsigned syncBuilt = 0, syncMIBuilt = 0, syncPSFBuilt = 0, syncFailed = 0;
    // Master indication (setAWDL_OOB_AUTO_REQUEST) and unicast MI (setAWDL_OOB_REQUEST, -itlawdlumi): the peer
    // manager's template, copied once and checked. 13.7.8's layout is Sonoma's: peer +0x04, offset +0x0c, bitmap
    // +0x10, length +0x28 (at most 1781), body pointer +0x30 (AppleBCMWLAN's setAWDL_OOB_AUTO_REQUEST,
    // IO80211AWDLPeerManager::sendUnicastMI).
    uint8_t masterIndication[0x4b0] = {};
    size_t masterIndicationLength = 0;
    unsigned masterIndicationUpdates = 0, masterIndicationRejected = 0;
    uint8_t umiBody[0x4b0] = {};
    size_t umiLength = 0;
    uint8_t umiPeer[6] = {};
    uint64_t umiAtUS = 0;
    unsigned umiRequests = 0, umiRejected = 0, umiSent = 0, umiStale = 0;
    // -itlpeercache (setPeerCacheControl): the indications owed for the requests accepted, under configurationLock,
    // and what IO80211 asked, for ITLAWDLPeerCache (only the last two address bytes are kept).
    bool peerCacheAccept = false;
    ItlAWDL::PeerCacheRequests peerCache{};
    unsigned peerCacheAdds = 0, peerCacheUpdates = 0, peerCacheDeletes = 0, peerCacheOther = 0, peerCacheRefused = 0;
    uint32_t peerCacheLastOp = 0, peerCacheLastVersion = 0;
    uint8_t peerCacheLastPeer[2] = {};
    ItlAWDLRequestedValue<apple80211_awdl_bssid> requestedBSSID;
    ItlAWDLRequestedValue<apple80211_awdl_sync_params> requested_AWDL_SYNC_PARAMS;
    ItlAWDLRequestedValue<apple80211_awdl_extension_state_machine_parameter> requested_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS;
    ItlAWDLRequestedValue<apple80211_awdl_election_id> requested_AWDL_ELECTION_ID;
    ItlAWDLRequestedValue<apple80211_awdl_election_metric> requested_AWDL_ELECTION_METRIC;
    ItlAWDLRequestedValue<apple80211_awdl_sync_channel_sequence> requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE;
    ItlAWDLRequestedValue<apple80211_awdl_master_channel> requested_AWDL_MASTER_CHANNEL;
    ItlAWDLRequestedValue<apple80211_awdl_secondary_master_channel> requested_AWDL_SECONDARY_MASTER_CHANNEL;
    ItlAWDLRequestedValue<apple80211_awdl_election_rssi_thresholds> requested_AWDL_ELECTION_RSSI_THRESHOLDS;
    ItlAWDLRequestedValue<apple80211_awdl_presence_mode> requested_AWDL_PRESENCE_MODE;

    // The transmit queue, as Sonoma's: popTransmit and popTransmitFor are the same code (tests/awdl_legacy.py
    // checks they stay the same), so the HAL's holds, parking and pass lists behave alike on both.
    struct TransmitFrame { uint16_t length; uint16_t next; uint32_t order; uint8_t bytes[1514]; };
    static constexpr unsigned transmitFrameCapacity = 4096, transmitFrameDefault = 128;
    unsigned transmitFrameCount = transmitFrameDefault;
    TransmitFrame *transmitFrames = nullptr;
    size_t transmitFramesBytes = 0;
    unsigned transmitHead = 0, transmitQueued = 0, transmitDropped = 0, transmitAccepted = 0;
    unsigned transmitHeldShort = 0;
    unsigned transmitPopped = 0, transmitHeldMark = 0, transmitLastPublished = 0;
    uint32_t transmitDepthBins[9] = {};
    uint16_t transmitSequence = 0;
    static constexpr unsigned parkedFrameMax = 2048;
    unsigned parkedFrameCount = 0;
    TransmitFrame *parkedFrames = nullptr;
    unsigned parkedHead = 0, parkedQueued = 0, parkedPeak = 0, transmitParked = 0, transmitPassed = 0;
    uint8_t parkedPeer[6] = {};
    static constexpr unsigned parkedPeerMax = 12;
    struct ParkedPeer { uint8_t addr[6]; uint16_t first, last; uint32_t count; };
    ParkedPeer parkedPeerTable[parkedPeerMax] = {};
    unsigned parkedPeerCount = 0, parkedUsed = 0, parkedTableFull = 0;
    uint32_t parkedSerial = 0;
};

// 13.7.8 allocates IO80211P2PInterface with 544 bytes; the header's own layout must not be smaller, or this
// subclass's members would overlap the family's.
static_assert(sizeof(IO80211P2PInterface) >= 544, "IO80211P2PInterface is 544 bytes on 13.7.8");

// The controller's side (AirportItlwm.cpp), all on the controller.
class AirportItlwm;
// -itlawdliface on a build the guard allows: whether awdl0 is ours on this boot.
bool itlAWDLLegacyEnabled();
// IO80211Controller::createVirtualInterface for role 6 (AWDL): the subclass, or nullptr for the family's own.
IO80211VirtualInterface *itlAWDLLegacyCreate(AirportItlwm *controller, ether_addr *address, UInt role);
// The controller's start(), before its watchdog exists: the AW-start timer's state is read again.
void itlAWDLLegacyStart(AirportItlwm *controller);
// The watchdog's second: starts the AW-start timer once (-itlawstart) and publishes counters, under the shared work
// loop's gate.
void itlAWDLLegacyWatchdog(AirportItlwm *controller);
// Before the controller's work loops go: stops the timer for good, under the shared work loop's gate.
void itlAWDLLegacyStop(AirportItlwm *controller);
#endif
