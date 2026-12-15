// Host-only dependencies for extracted, unmodified driver methods.
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <algorithm>
#include <libkern/OSByteOrder.h>
#include "AWDLPeerHandoff.hpp"
#include "AWDLCacheStations.hpp"
#include "ItlNativeScan.hpp"
// PEER_SLOT
static void awdlPeerHoldFree(unsigned) {}   // held further-slot frames (none in these tests)
#define htole32 OSSwapHostToLittleInt32
#define htole16 OSSwapHostToLittleInt16
#define IEEE80211_ADDR_COPY(dst, src) memcpy(dst, src, 6)
static uint8_t etheranyaddr[6] = {};

enum ieee80211_state { IEEE80211_S_INIT, IEEE80211_S_SCAN, IEEE80211_S_AUTH,
    IEEE80211_S_ASSOC, IEEE80211_S_RUN };
enum { IWX_FLAG_SHUTDOWN = 1, IWX_FLAG_SCANNING = 2, IWX_FW_CTXT_ACTION_ADD = 1,
    IWX_FW_CTXT_ACTION_MODIFY, IWX_FW_CTXT_ACTION_REMOVE, IWX_FW_CTXT_INVALID = 255,
    IWX_MAX_MACS_IN_BINDING = 4, IWX_LMAC_24G_INDEX = 0, IWX_LMAC_5G_INDEX = 1,
    IWX_PHY_VHT_CHANNEL_MODE20 = 0, IWX_PHY_VHT_CHANNEL_MODE80 = 2,
    IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA = 0, IWX_UCODE_TLV_CAPA_CDB_SUPPORT = 1,
    IWX_BINDING_CONTEXT_CMD = 10, IWX_REMOVE_STA = 11, IWX_MONITOR_STA_ID = 12,
    IWX_MAC_CONF_GROUP = 1, IWX_FW_CMD_VER_UNKNOWN = 255, kIwxLowLatencyCmd = 3,
    kAwdlCoexPhyId = 1, kAwdlCoexMacId = 2, kCoexBaTxOff = 0,
    THREAD_UNINT = 0, THREAD_AWAKENED = 0, kSecondScale = 1, kIOReturnSuccess = 0,
    IWX_STA_GENERAL_PURPOSE = 1, IWX_STA_FLG_FAT_EN_20MHZ = 0, IWX_STA_FLG_MIMO_EN_SISO = 0,
    IWX_STA_FLG_FAT_EN_MSK = 1, IWX_STA_FLG_MIMO_EN_MSK = 2, IWX_ADD_STA_SUCCESS = 1,
    IWX_ADD_STA_STATUS_MASK = 255, IWX_ADD_STA = 13, IWX_MGMT_TID = 15, IWX_DEFAULT_QUEUE_SIZE = 256 };
#define IWX_FW_CMD_ID_AND_COLOR(id, color) ((id) | ((color) << 8))
#define IEEE80211_IS_CHAN_2GHZ(c) (true)
#define XYLog(...) ((void)0)
#define DEVNAME(sc) "host"
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
// As the driver's (itl80211/linux/kernel.h): ItlIwx's native-scan fields come before com, so the member's offset
// matters. Treating com as the start wrote that->nativeDeferredState into com on x86_64 and past the object on arm64.
#define container_of(p, type, member) \
    (reinterpret_cast<type *>(reinterpret_cast<char *>(p) - offsetof(type, member)))
using IOReturn = int;
using OSObject = void;
using AbsoluteTime = uint64_t;
struct Pending { void clear() {} };
struct ieee80211_channel {};
struct iwx_phy_ctxt { int id = 0, color = 0; ieee80211_channel *channel = nullptr; };
struct ieee80211_node {};
struct iwx_node : ieee80211_node { iwx_phy_ctxt *in_phyctxt = nullptr; int in_id = 0, in_color = 0; };
struct ieee80211com { ieee80211_state ic_state = IEEE80211_S_RUN;
    ieee80211_node *ic_bss = nullptr; ieee80211_channel ic_channels[256]; };
struct Ring {};
struct iwx_softc { ieee80211com sc_ic; int sc_generation = 7, sc_flags = 0;
    ieee80211_state ns_nstate = IEEE80211_S_AUTH; int ns_arg = 0, init_task = 0;
    int sc_enabled_capa[2] = {}; iwx_phy_ctxt sc_phyctxt[2]; Ring txq[4];
    std::function<void(ieee80211com *, ieee80211_state, int)> sc_newstate; };
struct iwx_binding_cmd { uint32_t id_and_color, action, phy, macs[4], lmac_id; };
struct iwx_mac_low_latency_cmd { uint32_t mac_id, low_latency_rx, low_latency_tx; };
struct iwx_rm_sta_cmd { int sta_id; };
struct iwx_add_sta_cmd { int sta_id, station_type; uint32_t mac_id_n_color;
    uint8_t addr[6]; uint16_t tid_disable_tx; uint32_t station_flags, station_flags_msk; };
static int awdlCoexSetupAttempts, awdlCoexSetupAborts, awdlCoexQueueAssigned, awdlCoexSetupGen,
    awdlCoexStuckStreak;
static uint32_t awdlCoexQueueWritePointer, awdlCoexStaResult, awdlCoexQueueResult, awdlCoexSetupToken;
static int awdlCoexTxSettingUpGen = -1;
static uint32_t awdlCoexTxSettingUpOwner, awdlCoexTxSettingUpNext;
static void *awdlMcastHold[16];   // held multicast frames (none in these tests)
static void mbuf_freem(void *) {}
static unsigned awdlMcastHeld;
static int awdlCoexStationTransitionGen = -1, awdlCoexStationReadyGen = 7;
static uint32_t awdlCoexStationTransitionOwner, awdlCoexStationTransitionNext;
static bool awdlCoexProbe = true, awdlCoexWant = true;
// -itlawdlnostation: the same rules as ItlIwx.cpp's (awdlCoexStandaloneOn, awdlCoexStateOk).
static int awdlCoexStandaloneGen = -1;
static bool awdlCoexStandaloneLive;
static uint32_t awdlCoexStandaloneAdds, awdlCoexStandaloneRemoves;
static bool awdlCoexStandaloneOn(const iwx_softc *sc) { return awdlCoexStandaloneGen == sc->sc_generation; }
static bool awdlCoexStateOk(iwx_softc *sc) {
    return awdlCoexStandaloneOn(sc) ? sc->sc_ic.ic_state <= IEEE80211_S_SCAN : sc->sc_ic.ic_state == IEEE80211_S_RUN;
}
static bool standaloneCase();
// The coex task's standalone block (awdlCoexTxTask, cut by the test) and what it reads.
static bool awdlCoexNoStation = true, awdlCoexMultiActiveSeen;
static volatile uint32_t itlAWDLSyncOn = 1;
static uint32_t awdlCoexStandaloneTries, awdlCoexStandaloneFails;
static uint64_t awdlCoexStandaloneRetryUS;
static int awdlCoexStandaloneLastErr;
static const char *awdlCoexStandaloneState = "on: no listener yet";
static constexpr uint64_t kAwdlCoexStandaloneRetryUS = 5000000ULL;
static unsigned standalonePublishes;
static void awdlCoexStandalonePublish() { ++standalonePublishes; }
enum { kStandaloneWaitListener, kStandaloneWaitJoining, kStandaloneWaitBroken, kStandaloneWaitAwdlOff,
       kStandaloneWaitScan, kStandaloneWaitBusy, kStandaloneWaitRetry, kStandaloneWaitDown, kStandaloneWaitCount };
static uint32_t awdlCoexStandaloneWaits[kStandaloneWaitCount];
static uint64_t awdlCoexStandalonePublishedUS;
static bool ownChannelNone, failNextMacAdd;
enum { IWX_FLAG_BGSCAN = 64 };
static uint64_t awdlCoexLastCompletionUS, awdlCoexTxPauseUntilUS;
static const char *awdlCoexQueueStage;
static bool awdlCoexAdded, awdlCoexTxStaAdded, awdlCoexInFlight, awdlCoexAddrApplied,
    awdlCoexMulti, awdlCoexMultiActive, awdlCoexMovePending, awdlCoexPromiscLive,
    awdlCoexPromiscUncertain,
    awdlCoexBaFilterOff, awdlCoexRemoveRequested, awdlStopping, awdlCoexLowLatency,
    awdlCoexAddrKnown, awdlCoexTx, awdlCoexTxHalted;
// PR #47's same-channel window, which the listener teardown resets (merged after this harness was written).
static struct {
    bool applied, restorePending;
    void noteApplied(bool on, uint64_t) { applied = on; }
} awdlCoexSameChannelProbe;
static int awdlCoexGeneration = 7, awdlCoexAddingGen = -1, awdlCoexRemovingGen = -1,
    awdlCoexBrokenGeneration = -1, awdlCoexPhyUncertainGen = -1,
    awdlCoexWide80FailedGen = -1, awdlCoexPendingSlot = -1, awdlCoexBaGen,
    awdlCoexQueue = -1,
    awdlCoexTxSetupTried, awdlCoexPhyWidth, awdlCoexOwnWidth,
    awdlCoexPhyResult, awdlCoexMultiBindResult, awdlCoexMacResult, awdlCoexBindStatus,
    awdlCoexBindResult, awdlCoexLowLatencyResult, awdlCoexTeardownErrors,
    awdlCoexAdds, awdlCoexRemoves, awdlCoexChannel, awdlFixedChannel,
    awdlCoexOrphanQueue = -1;
static uint32_t awdlCoexToken, awdlCoexAddingNext, awdlCoexAddingOwner;
static uint32_t awdlCoexAddsAfterRemove, awdlCoexAddsAfterRestart;
static bool awdlCoexLostToRestart;
static uint64_t awdlCoexLastMoveUS;
static ieee80211_channel *awdlCoexOwnChan;
static bool awdlSchedSecondSwitching, awdlSchedSecondDraining;
static ieee80211_channel *awdlSchedSecondTuned;   // -itlschedsecond: reset by the listener add and removal
static const char *awdlCoexMultiState;
static ItlAWDL::PeerHandoff awdlCoexPeerHandoff;
static ItlAWDL::CacheStations awdlCacheStations;
static ItlAWDL::BaFilterState awdlCoexBaFilter;
static uint8_t awdlCoexAddr[6], awdlCoexAddrInFirmware[6];
static std::vector<std::string> events;
static std::mutex mutex;
static std::condition_variable cv;
static thread_local std::unique_lock<std::mutex> *held;
static bool firmwareWaiting, releaseFirmware;
static std::string scenario;
static bool setupCase() { return scenario.find("setup-") == 0; }
static bool standaloneCase() { return scenario.find("standalone-") == 0; }
static bool transitionCase() { return scenario.find("transition-") == 0; }
static bool transitionPauseUsed;
static bool suffix(const char *s) { return scenario.find(s) != std::string::npos; }
static void pauseFirmware() {
    firmwareWaiting = true; cv.notify_all();
    cv.wait(*held, [] { return releaseFirmware; });
}
static int systq, restarts;
static void task_add(int, int *) { ++restarts; events.push_back("restart"); }
static void itlFwNoteRestart(unsigned) {}   // crash counter, off in the driver unless -itlfwcrashrec
static void ieee80211_fr_trace(ieee80211com *, int, int, int) {}   // fast-roaming trail (ieee80211_fastroam.c)
static void ieee80211_fr_note(ieee80211com *, int) {}
// handle, off in the driver unless -itlschedhandle: never added here, so never removed.
static bool awdlSchedHandleAdded = false, awdlSchedHandleOff = false; static int awdlSchedHandleGen = -1;
static uint32_t awdlSchedHandleRemoves, awdlSchedHandleErr;
static int splnet() { return 0; }
static void splx(int) {}
static bool isset(int *a, int n) { return a[n]; }
static int ieee80211_chan2ieee(ieee80211com *, ieee80211_channel *) { return 6; }
static uint64_t simNowUS = 1;   // the standalone timeline moves it
static uint64_t awdlUptimeUS() { return simNowUS; }
static int iwx_cmd_id(int, int, int) { return 0; }
static void clock_interval_to_deadline(int, int, uint64_t *d) { *d = 1; }
struct Loop { bool inGate() { return true; } };
struct Gate {
    int runAction(IOReturn (*action)(OSObject *, void *, void *, void *, void *), void *p) {
        return action(nullptr, p, nullptr, nullptr, nullptr);
    }
    int commandSleep(void *, AbsoluteTime, int) {
        events.push_back("wait");
        if (scenario == "restart" || scenario == "add-restart" || (setupCase() && suffix("restart"))) {
            // Restart and a newer listener may appear while the old waiter sleeps.
            // The old task must not operate on that station.
            return restartWhileWaiting();
        }
        if (scenario == "timeout" || scenario == "add-timeout" || (setupCase() && suffix("timeout"))) return 1;
        if (setupCase() && suffix("shutdown")) return shutdownWhileWaiting();
        releaseFirmware = true;
        cv.notify_all();
        return cv.wait_for(*held, std::chrono::seconds(1)) == std::cv_status::timeout ? 1 : THREAD_AWAKENED;
    }
    int restartWhileWaiting();
    int shutdownWhileWaiting();
    void commandWakeup(void *) { events.push_back("wake"); cv.notify_all(); }
};
class ItlIwx {
public:
    ItlNativeScan::State nativeScan = {};
    bool nativeDeferredState = false;
    enum ieee80211_state nativeNextState = IEEE80211_S_INIT;
    int nativeNextArg = 0;
    int pollNativeScan(bool) { nativeScan.cancel(1); return 0; }

    iwx_softc com; Loop loop; Gate gate;
    Loop *getMainWorkLoop() { return &loop; }
    Gate *getMainCommandGate() { return &gate; }
    int awdlCoexListener(iwx_softc *, bool);
    int awdlCoexTxTeardown(iwx_softc *);
    int awdlCoexTxSetup(iwx_softc *);
    static void iwx_newstate_task(void *);
    void standaloneTick(iwx_softc *, bool up);   // the cut block of awdlCoexTxTask
    static void awdlCoexPublish() {}
    // A standalone case's listener gets its own channel (149), except where none is usable.
    int awdlCoexPickOwn(iwx_softc *, uint8_t *) {
        return standaloneCase() && scenario != "standalone-no-own-channel" && !ownChannelNone ? 149 : 0;
    }
    int iwx_phy_ctxt_cmd(iwx_softc *, iwx_phy_ctxt *, int, int, int, int) { return 0; }
    uint8_t iwx_lookup_cmd_ver(iwx_softc *, int, int) { return 1; }
    int awdlSchedHandleMac(iwx_softc *, uint32_t) { return 0; }   // unreachable here
    void awdlSchedCh6Remove(iwx_softc *) {}   // channel 6's handle, never added here
    int awdlSchedSpCancel(iwx_softc *) { return 0; }   // the follower never runs here
    int awdlCoexMacSend(iwx_softc *, int action) {
        events.push_back(action == IWX_FW_CTXT_ACTION_ADD ? "mac-add" : "mac-remove");
        if (action == IWX_FW_CTXT_ACTION_ADD &&
            (scenario == "add-wait" || scenario == "add-rollback-failure" ||
             scenario == "add-timeout" || scenario == "add-restart" || scenario == "standalone-add-join")) {
            firmwareWaiting = true; cv.notify_all();
            cv.wait(*held, [] { return releaseFirmware; });
        }
        if (action == IWX_FW_CTXT_ACTION_ADD && failNextMacAdd) {
            failNextMacAdd = false;
            return EIO;
        }
        return action == IWX_FW_CTXT_ACTION_REMOVE &&
            (scenario == "rollback-failure" || scenario == "add-rollback-failure") ? EIO : 0;
    }
    int iwx_send_cmd_pdu_status(iwx_softc *, int cmd, size_t, void *, uint32_t *status) {
        if (cmd == IWX_ADD_STA) {
            events.push_back("sta-add");
            if (scenario.find("setup-sta") == 0) pauseFirmware();
            *status = IWX_ADD_STA_SUCCESS; return 0;
        }
        events.push_back("binding"); *status = 0; return 0;
    }
    int iwx_tvqm_enable_txq(iwx_softc *, int tid, int, uint32_t size, int sta) {
        assert(tid == IWX_MGMT_TID && size == IWX_DEFAULT_QUEUE_SIZE && sta == IWX_MONITOR_STA_ID);
        events.push_back("queue");
        if (scenario.find("setup-queue") == 0) pauseFirmware();
        return suffix("negative") ? -ECANCELED : 1;
    }
    int awdlCoexBaRemoveAllPeers(iwx_softc *) { events.push_back("peer-remove"); return 0; }
    int iwx_flush_sta_tids(iwx_softc *sc, int sta, int tids) {
        assert(sta == IWX_MONITOR_STA_ID && tids == 0xffff);
        events.push_back("flush");
        if (scenario == "remove-wait") {
            firmwareWaiting = true; cv.notify_all();
            cv.wait(*held, [] { return releaseFirmware; });
        }
        if (scenario == "remove-restart") { ++sc->sc_generation; awdlCoexTxStaAdded = true; }
        return scenario == "tx-failure" ? EIO : 0;
    }
    int iwx_send_cmd_pdu(iwx_softc *, int cmd, int, size_t, void *data) {
        assert(cmd == IWX_REMOVE_STA);
        assert(static_cast<iwx_rm_sta_cmd *>(data)->sta_id == IWX_MONITOR_STA_ID);
        events.push_back("sta-remove"); return setupCase() && suffix("failure") ? EIO : 0;
    }
    void iwx_reset_tx_ring(iwx_softc *, Ring *) { events.push_back("ring-reset"); }
    int stationStep(const char *name) {
        events.push_back(name);
        const bool selected = transitionCase() && (scenario == std::string("transition-") + name ||
            scenario.find(std::string("transition-") + name + "-") == 0);
        if (selected && !transitionPauseUsed) {
            transitionPauseUsed = true;
            pauseFirmware();
        }
        return selected && suffix("failure") ? EIO : 0;
    }
    int iwx_run_stop(iwx_softc *) { return stationStep("run-stop"); }
    int iwx_deauth(iwx_softc *) { return stationStep("deauth"); }
    int iwx_scan(iwx_softc *) { events.push_back("scan"); return 0; }
    int iwx_auth(iwx_softc *) { return stationStep("auth"); }
    int iwx_rs_init(iwx_softc *, iwx_node *, bool) { return 0; }
    int iwx_run(iwx_softc *) { return stationStep("run"); }
};
static ItlIwx *driver;
int Gate::shutdownWhileWaiting() {
    driver->com.sc_flags |= IWX_FLAG_SHUTDOWN;
    awdlStopping = true;
    return THREAD_AWAKENED;
}
int Gate::restartWhileWaiting() {
    ++driver->com.sc_generation;
    awdlCoexGeneration = driver->com.sc_generation;
    awdlCoexAddingGen = driver->com.sc_generation;
    awdlCoexAdded = awdlCoexTxStaAdded = true;
    ++awdlCoexAddingOwner;
    // New-generation receive work may arrive while an old task sleeps.
    ItlAWDL::AddbaRequest challenger{};
    challenger.immediate = true;
    challenger.peer[0] = 2;
    assert(awdlCoexPeerHandoff.note(challenger, awdlUptimeUS(),
                                   driver->com.sc_generation, awdlCoexToken, 9));
    if (setupCase()) {
        awdlCoexTxSettingUpGen = driver->com.sc_generation;
        awdlCoexTxSettingUpOwner = ++awdlCoexTxSettingUpNext;
        awdlCoexQueue = 2;
    }
    return THREAD_AWAKENED;
}

// DRIVER_IMPLEMENTATIONS

static bool saw(const char *event) {
    return std::find(events.begin(), events.end(), event) != events.end();
}
static void before(const char *first, const char *second) {
    assert(saw(first) && saw(second));
    assert(std::find(events.begin(), events.end(), first) < std::find(events.begin(), events.end(), second));
}
int main(int argc, char **argv) {
    assert(argc == 2); scenario = argv[1];
    ItlIwx instance; driver = &instance;
    assert(container_of(&instance.com, ItlIwx, com) == &instance);   // the tasks find the driver from its softc
    auto &sc = driver->com;
    iwx_node node; node.in_phyctxt = &sc.sc_phyctxt[0]; sc.sc_ic.ic_bss = &node;
    sc.sc_newstate = [](ieee80211com *ic, ieee80211_state state, int) {
        driver->stationStep("commit"); ic->ic_state = state;
    };
    std::unique_lock<std::mutex> lock(mutex); held = &lock;
    awdlCoexAdded = scenario != "tx-only" && scenario != "no-owner";
    awdlCoexTxStaAdded = scenario == "tx-only" || scenario == "tx-failure" || scenario == "normal" || scenario == "remove-restart";
    awdlCoexQueue = awdlCoexTxStaAdded ? 1 : -1;
    if (scenario == "handoff-generation-reset" || scenario == "handoff-current-generation") {
        ItlAWDL::AddbaRequest challenger{};
        challenger.immediate = true;
        challenger.peer[0] = 2;
        const int oldGeneration = sc.sc_generation;
        const uint32_t oldToken = awdlCoexToken;
        assert(awdlCoexPeerHandoff.note(challenger, awdlUptimeUS(), oldGeneration, oldToken, 9));
        if (scenario == "handoff-generation-reset") {
            ++sc.sc_generation;
            assert(driver->awdlCoexListener(&sc, false) == 0);
            assert(!awdlCoexPeerHandoff.valid);
            assert(awdlCoexGeneration == sc.sc_generation && awdlCoexToken != oldToken);
        } else {
            assert(driver->awdlCoexListener(&sc, true) == 0);
            assert(awdlCoexPeerHandoff.current(awdlUptimeUS(), oldGeneration, oldToken, 9));
        }
        assert(events.empty());
        return 0;
    }
    if (scenario == "exit-listener-failure" || scenario == "transition-guard") {
        if (scenario == "exit-listener-failure")
            awdlCoexBrokenGeneration = sc.sc_generation;
        else {
            awdlCoexStationTransitionGen = sc.sc_generation;
            awdlCoexStationTransitionOwner = ++awdlCoexStationTransitionNext;
        }
        ItlIwx::iwx_newstate_task(&sc);
        assert(saw("run-stop") && saw("deauth") && saw("commit"));
        assert(sc.sc_ic.ic_state == IEEE80211_S_AUTH && restarts == 0);
        if (scenario == "exit-listener-failure") {
            assert(awdlCoexBrokenGeneration == sc.sc_generation);
            assert(driver->awdlCoexListener(&sc, true) == EIO);
        }
        return 0;
    }
    if (standaloneCase()) {
        // -itlawdlnostation: no association (net80211 scanning, the station's eligibility withdrawn), and no BSS node's
        // PHY context to lean on: the listener must use only its own.
        sc.sc_ic.ic_state = IEEE80211_S_SCAN;
        awdlCoexStationReadyGen = -1;
        node.in_phyctxt = nullptr;
        sc.sc_enabled_capa[IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA] = 1;
        awdlCoexMulti = true;   // -itlawdlnostation needs own-channel mode
        awdlCoexAdded = awdlCoexTxStaAdded = false;
        awdlCoexQueue = -1;
        awdlCoexStandaloneGen = sc.sc_generation;
        if (scenario == "standalone-no-own-channel") {
            assert(driver->awdlCoexListener(&sc, true) == EAGAIN);
            assert(!saw("mac-add") && !saw("binding") && !awdlCoexAdded && !awdlCoexStandaloneLive);
            return 0;
        }
        if (scenario == "standalone-associated") {
            // Once the station runs, the standalone rules refuse: that listener is the station's.
            sc.sc_ic.ic_state = IEEE80211_S_RUN;
            awdlCoexStationReadyGen = sc.sc_generation;
            assert(driver->awdlCoexListener(&sc, true) == ECANCELED && !saw("mac-add"));
            return 0;
        }
        if (scenario == "standalone-timeline") {
            auto count = [](const char *e) { return std::count(events.begin(), events.end(), e); };
            auto tick = [&](uint64_t atUS) { simNowUS = atUS; driver->standaloneTick(&sc, true); };
            // Booted, not joined, macOS has AWDL off: nothing.
            itlAWDLSyncOn = 0;
            tick(1000000);
            assert(!saw("mac-add") && !std::strcmp(awdlCoexStandaloneState, "waiting: macOS has AWDL off"));
            // AWDL on while a scan runs: still nothing.
            itlAWDLSyncOn = 1;
            sc.sc_flags |= IWX_FLAG_SCANNING;
            tick(1100000);
            assert(!saw("mac-add") && !std::strcmp(awdlCoexStandaloneState, "waiting: a scan is running"));
            // The scan ends: the listener comes up at the next tick, and stays up across ticks.
            sc.sc_flags &= ~IWX_FLAG_SCANNING;
            tick(1200000);
            assert(count("mac-add") == 1 && awdlCoexAdded && awdlCoexStandaloneLive && awdlCoexStandaloneOn(&sc));
            assert(!std::strcmp(awdlCoexStandaloneState, "on: listener up without a network"));
            assert(driver->awdlCoexTxSetup(&sc) == 0);
            tick(1300000); tick(1400000);
            assert(count("mac-add") == 1 && awdlCoexStandaloneTries == 1);
            // A scan while it is up keeps it.
            sc.ns_nstate = IEEE80211_S_SCAN;
            ItlIwx::iwx_newstate_task(&sc);
            assert(awdlCoexAdded && !saw("mac-remove"));
            // The Mac joins a network: the listener goes before authentication; no tick adds it during the join.
            sc.ns_nstate = IEEE80211_S_AUTH;
            ItlIwx::iwx_newstate_task(&sc);
            before("mac-remove", "auth");
            assert(!awdlCoexAdded && !awdlCoexStandaloneLive && awdlCoexStandaloneGen == -1);
            tick(1500000);   // in AUTH: the block doesn't run
            assert(count("mac-add") == 1);
            // Associated: the station's own listener, not a standalone one. (iwx_auth gave the node its PHY context.)
            node.in_phyctxt = &sc.sc_phyctxt[0];
            sc.ns_nstate = IEEE80211_S_RUN;
            ItlIwx::iwx_newstate_task(&sc);
            assert(sc.sc_ic.ic_state == IEEE80211_S_RUN && awdlCoexAdded && count("mac-add") == 2);
            assert(!awdlCoexStandaloneOn(&sc) && !awdlCoexStandaloneLive);
            // The Mac leaves the network: the station's listener goes with the association, then (net80211 back in
            // SCAN, the BSS node's PHY context still the old network's) a standalone one comes up.
            sc.ns_nstate = IEEE80211_S_SCAN;
            ItlIwx::iwx_newstate_task(&sc);
            assert(!awdlCoexAdded && saw("run-stop"));
            sc.sc_ic.ic_state = IEEE80211_S_SCAN;
            node.in_phyctxt = &sc.sc_phyctxt[0];
            tick(2000000);
            assert(count("mac-add") == 3 && awdlCoexAdded && awdlCoexStandaloneLive);
            // A firmware restart: everything is gone; the next tick adds it again in the new generation.
            ++sc.sc_generation;
            tick(2100000);
            assert(count("mac-add") == 4 && awdlCoexAdded && awdlCoexGeneration == sc.sc_generation &&
                   awdlCoexStandaloneOn(&sc) && awdlCoexStandaloneLive);
            // Another restart, and now no own channel is usable: refused, retried only after 5 s.
            ++sc.sc_generation;
            ownChannelNone = true;
            tick(3000000);
            assert(count("mac-add") == 4 && !awdlCoexAdded && awdlCoexStandaloneFails == 1);
            assert(awdlCoexStandaloneLastErr == EAGAIN && awdlCoexStandaloneGen == -1 && !awdlCoexStandaloneLive);
            const unsigned triesBefore = awdlCoexStandaloneTries;
            tick(4000000); tick(7900000);
            assert(awdlCoexStandaloneTries == triesBefore &&
                   !std::strcmp(awdlCoexStandaloneState, "waiting: retrying after a failed add"));
            ownChannelNone = false;
            tick(8100000);
            assert(count("mac-add") == 5 && awdlCoexAdded && awdlCoexStandaloneTries == triesBefore + 1);
            // A restart, then the firmware fails the MAC command: quarantined until the next restart.
            ++sc.sc_generation;
            failNextMacAdd = true;
            tick(9000000);
            assert(!awdlCoexAdded && awdlCoexBrokenGeneration == sc.sc_generation);
            tick(20000000);
            assert(count("mac-add") == 6 &&
                   !std::strcmp(awdlCoexStandaloneState, "off until the firmware restarts: a listener command failed"));
            ++sc.sc_generation;
            tick(21000000);
            assert(count("mac-add") == 7 && awdlCoexAdded && awdlCoexStandaloneLive);
            // Wi-Fi goes down: the listener goes first.
            sc.ns_nstate = IEEE80211_S_INIT;
            ItlIwx::iwx_newstate_task(&sc);
            assert(!awdlCoexAdded && !awdlCoexStandaloneLive && awdlCoexStandaloneGen == -1 && restarts == 0);
            for (const auto &event : events) std::printf("%s ", event.c_str());
            std::puts("");
            return 0;
        }
        if (scenario == "standalone-add-join") {
            // A join starts while the add waits on the firmware: the add rolls back, the join removes nothing more,
            // and authentication comes after the listener is gone.
            std::thread adder([&] {
                std::unique_lock<std::mutex> addLock(mutex); held = &addLock;
                assert(driver->awdlCoexListener(&sc, true) == ECANCELED);
                events.push_back("add-finished");
            });
            cv.wait(lock, [] { return firmwareWaiting; });
            sc.ns_nstate = IEEE80211_S_AUTH;
            ItlIwx::iwx_newstate_task(&sc);
            releaseFirmware = true; cv.notify_all(); lock.unlock(); adder.join(); lock.lock();
            for (const auto &event : events) std::printf("%s ", event.c_str());
            std::puts(""); std::fflush(stdout);
            before("mac-add", "mac-remove"); before("mac-remove", "auth"); before("add-finished", "auth");
            assert(!awdlCoexAdded && !awdlCoexStandaloneLive && awdlCoexStandaloneGen == -1);
            assert(sc.sc_ic.ic_state == IEEE80211_S_AUTH && restarts == 0);
            return 0;
        }
        assert(driver->awdlCoexListener(&sc, true) == 0);
        before("mac-add", "binding");
        assert(awdlCoexAdded && awdlCoexMultiActive && awdlCoexStandaloneLive && awdlCoexStandaloneAdds == 1);
        assert(driver->awdlCoexTxSetup(&sc) == 0 && awdlCoexTxStaAdded);
        before("binding", "sta-add");
        if (scenario == "standalone-add")
            return 0;
        if (scenario == "standalone-scan") {
            // Another scan keeps it.
            sc.ns_nstate = IEEE80211_S_SCAN;
            ItlIwx::iwx_newstate_task(&sc);
            assert(saw("scan") && !saw("mac-remove") && awdlCoexAdded && awdlCoexStandaloneOn(&sc));
            return 0;
        }
        if (scenario == "standalone-join" || scenario == "standalone-down") {
            // A join (AUTH) or Wi-Fi going down (INIT): the listener, its station and binding go first.
            sc.ns_nstate = scenario == "standalone-join" ? IEEE80211_S_AUTH : IEEE80211_S_INIT;
            ItlIwx::iwx_newstate_task(&sc);
            for (const auto &event : events) std::printf("%s ", event.c_str());
            std::puts(""); std::fflush(stdout);
            assert(!awdlCoexAdded && !awdlCoexTxStaAdded && !awdlCoexStandaloneLive);
            assert(awdlCoexStandaloneGen == -1 && awdlCoexStandaloneRemoves == 1 && restarts == 0);
            if (scenario == "standalone-join") {
                before("sta-remove", "mac-remove"); before("mac-remove", "auth");
                assert(sc.sc_ic.ic_state == IEEE80211_S_AUTH);
                // Not standalone any more: the station's listener comes once it runs, not before.
                assert(driver->awdlCoexListener(&sc, true) == ECANCELED);
            }
            return 0;
        }
        assert(false && "unknown standalone case");
    }
    std::thread add;
    if (transitionCase()) {
        if (scenario == "transition-run") sc.ns_nstate = IEEE80211_S_RUN;
        add = std::thread([&] {
            std::unique_lock<std::mutex> stateLock(mutex); held = &stateLock;
            ItlIwx::iwx_newstate_task(&sc);
        });
        cv.wait(lock, [] { return firmwareWaiting; });
        const auto commandsBefore = events.size();
        const int addResult = driver->awdlCoexListener(&sc, true);
        const int setupResult = driver->awdlCoexTxSetup(&sc);
        const bool quiet = events.size() == commandsBefore;
        if (suffix("restart")) {
            ++sc.sc_generation;
            sc.sc_ic.ic_state = IEEE80211_S_AUTH;
            sc.ns_nstate = IEEE80211_S_RUN;
            ItlIwx::iwx_newstate_task(&sc);
        } else if (suffix("owner")) {
            ++sc.sc_generation;
            awdlCoexStationTransitionGen = sc.sc_generation;
            awdlCoexStationTransitionOwner = ++awdlCoexStationTransitionNext;
        } else if (suffix("shutdown")) {
            sc.sc_flags |= IWX_FLAG_SHUTDOWN;
        }
        releaseFirmware = true; cv.notify_all(); lock.unlock(); add.join(); lock.lock();
        for (const auto &event : events) std::printf("%s ", event.c_str());
        std::puts(""); std::fflush(stdout);
        assert(addResult != 0 && setupResult != 0 && quiet);
        if (suffix("failure")) {
            assert(restarts == 1 && !saw("commit"));
            assert(driver->awdlCoexListener(&sc, true) != 0);
            assert(driver->awdlCoexTxSetup(&sc) != 0);
            assert(!saw("mac-add") && !saw("sta-add"));
        } else if (suffix("restart")) {
            assert(restarts == 0 && awdlCoexAdded && sc.sc_ic.ic_state == IEEE80211_S_RUN);
            assert(std::count(events.begin(), events.end(), "commit") == 1);
            if (scenario == "transition-run-stop-restart") assert(!saw("deauth"));
            assert(awdlCoexStationReadyGen == sc.sc_generation && awdlCoexStationTransitionGen == -1);
        } else if (suffix("owner")) {
            assert(!saw("deauth") && !saw("commit") && restarts == 0);
            assert(awdlCoexStationTransitionGen == sc.sc_generation && awdlCoexStationTransitionOwner != 0);
            assert(driver->awdlCoexListener(&sc, true) == EBUSY);
            assert(driver->awdlCoexTxSetup(&sc) == EBUSY);
        } else if (suffix("shutdown")) {
            assert(restarts == 0 && !saw("commit") && !saw("mac-add"));
            if (scenario == "transition-run-stop-shutdown") assert(!saw("deauth"));
        } else {
            assert(restarts == 0 && awdlCoexStationTransitionGen == -1);
            if (scenario != "transition-run") {
                assert(!awdlCoexAdded && sc.sc_ic.ic_state == IEEE80211_S_AUTH);
                assert(driver->awdlCoexListener(&sc, true) != 0);
                sc.ns_nstate = IEEE80211_S_RUN;
                ItlIwx::iwx_newstate_task(&sc);
            }
            before("run", "mac-add"); before("commit", "mac-add");
            assert(awdlCoexAdded && sc.sc_ic.ic_state == IEEE80211_S_RUN && restarts == 0);
            assert(driver->awdlCoexTxSetup(&sc) == 0);
        }
        return 0;
    }
    if (setupCase()) {
        add = std::thread([&] {
            std::unique_lock<std::mutex> setupLock(mutex); held = &setupLock;
            assert(driver->awdlCoexTxSetup(&sc) == ECANCELED);
            events.push_back("setup-finished");
        });
        cv.wait(lock, [] { return firmwareWaiting; });
    }
    if (scenario == "add-wait" || scenario == "add-rollback-failure" ||
        scenario == "add-timeout" || scenario == "add-restart") {
        awdlCoexAdded = false;
        add = std::thread([&] {
            std::unique_lock<std::mutex> addLock(mutex); held = &addLock;
            assert(driver->awdlCoexListener(&sc, true) == ECANCELED);
            events.push_back("add-finished");
        });
        cv.wait(lock, [] { return firmwareWaiting; });
    }
    if (scenario == "remove-wait") {
        awdlCoexAdded = awdlCoexTxStaAdded = true; awdlCoexQueue = 1;
        add = std::thread([&] {
            std::unique_lock<std::mutex> removeLock(mutex); held = &removeLock;
            assert(driver->awdlCoexListener(&sc, false) == 0);
        });
        cv.wait(lock, [] { return firmwareWaiting; });
    }
    if (scenario == "timeout" || scenario == "restart") {
        awdlCoexAdded = false; awdlCoexAddingGen = sc.sc_generation;
    }
    if (scenario == "equal-run") sc.ns_nstate = IEEE80211_S_RUN;
    ItlIwx::iwx_newstate_task(&sc);
    if (add.joinable()) {
        releaseFirmware = true; cv.notify_all(); lock.unlock(); add.join(); lock.lock();
    }
    for (const auto &event : events) std::printf("%s ", event.c_str());
    std::puts(""); std::fflush(stdout);
    if (setupCase()) {
        if (suffix("restart")) {
            assert(!saw("sta-remove") && !saw("mac-remove") && !saw("run-stop") && !saw("commit"));
            assert(awdlCoexAdded && awdlCoexTxStaAdded && restarts == 0);
            assert(awdlCoexTxSettingUpGen == sc.sc_generation && awdlCoexTxSettingUpOwner != 0);
            assert(awdlCoexQueue == 2 && !saw("ring-reset"));
            assert(awdlCoexPeerHandoff.current(awdlUptimeUS(), sc.sc_generation, awdlCoexToken, 9));
        } else if (suffix("shutdown")) {
            assert(!saw("mac-remove") && !saw("run-stop") && !saw("commit") && restarts == 0);
        } else if (suffix("failure") || suffix("timeout")) {
            assert(!saw("mac-remove") && saw("run-stop") && saw("commit") && restarts == 0);
            assert(awdlCoexBrokenGeneration == sc.sc_generation);
            if (scenario == "setup-queue-failure") assert(awdlCoexOrphanQueue == 1 && !saw("ring-reset"));
        } else {
            before("sta-remove", "binding"); before("binding", "mac-remove"); before("mac-remove", "run-stop");
            assert(saw("wait") && saw("wake") && !awdlCoexTxStaAdded && !awdlCoexAdded && restarts == 0);
            if (scenario == "setup-queue") before("ring-reset", "mac-remove");
        }
    } else if (scenario == "tx-only") {
        before("sta-remove", "run-stop"); assert(!awdlCoexTxStaAdded && awdlCoexQueue == -1);
        assert(!saw("binding") && !saw("mac-remove"));
    } else if (scenario == "add-wait") {
        before("mac-remove", "run-stop"); assert(saw("wait") && saw("wake"));
        assert(!awdlCoexAdded && awdlCoexAddingGen == -1 && restarts == 0);
    } else if (scenario == "timeout" || scenario == "rollback-failure" || scenario == "tx-failure" ||
               scenario == "add-rollback-failure" || scenario == "add-timeout") {
        assert(saw("run-stop") && saw("commit") && restarts == 0);
        assert(awdlCoexBrokenGeneration == sc.sc_generation);
        if (scenario == "add-timeout" || scenario == "add-rollback-failure") {
            assert(driver->awdlCoexListener(&sc, true) == EIO);
            assert(std::count(events.begin(), events.end(), "mac-add") == 1);
        }
        if (scenario == "tx-failure") {
            assert(awdlCoexOrphanQueue == 1 && awdlCoexQueue == -1 && !awdlCoexTxStaAdded);
            assert(!saw("ring-reset"));
        }
    } else if (scenario == "restart" || scenario == "remove-restart" || scenario == "add-restart") {
        assert(!saw("run-stop") && !saw("deauth") && !saw("commit") && restarts == 0);
        assert(awdlCoexTxStaAdded);
        if (scenario == "restart" || scenario == "add-restart") {
            assert(awdlCoexAdded && !saw("mac-remove"));
            assert(awdlCoexAddingGen == sc.sc_generation && awdlCoexAddingOwner != 0);
            assert(awdlCoexPeerHandoff.current(awdlUptimeUS(), sc.sc_generation, awdlCoexToken, 9));
        }
        else assert(!saw("sta-remove"));
    } else if (scenario == "normal" || scenario == "remove-wait") {
        before("sta-remove", "binding"); before("binding", "mac-remove"); before("mac-remove", "run-stop");
        assert(!awdlCoexAdded && !awdlCoexTxStaAdded && restarts == 0);
    } else if (scenario == "equal-run") {
        before("mac-remove", "run-stop"); before("run-stop", "run"); assert(saw("commit"));
    } else if (scenario == "no-owner") {
        assert(!saw("mac-remove") && !saw("flush") && !saw("binding") && restarts == 0);
        before("run-stop", "auth");
    }
}
