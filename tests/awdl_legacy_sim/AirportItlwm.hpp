// The controller as AirportAWDLLegacy.cpp sees it, for tests/awdl_legacy_sim.py. The members are the real ones'
// names and types (AirportItlwm/AirportItlwm.hpp); the methods are compiled from the real sources by the test
// (setVIRTUAL_IF_CREATE and setVIRTUAL_IF_DELETE from AirportSTAIOCTL.cpp, createVirtualInterface from
// AirportItlwm.cpp, the start of apple80211VirtualRequest and the HT and VHT capability answers from
// AirportVirtualIOCTL.cpp).
#pragma once
#include <kernel_model.hpp>
#include <ItlAWDLTargets.hpp>

class AirportItlwm : public IO80211Controller {
    typedef IO80211Controller super;
public:
    ItlHalService *fHalService = nullptr;
    IO80211P2PInterface *fP2PDISCInterface = nullptr;
    IO80211P2PInterface *fP2PGOInterface = nullptr;
    IO80211P2PInterface *fAWDLInterface = nullptr;
    IOReturn setVIRTUAL_IF_CREATE(OSObject *object, struct apple80211_virt_if_create_data *data);
    IOReturn setVIRTUAL_IF_DELETE(OSObject *object, struct apple80211_virt_if_delete_data *data);
    IO80211VirtualInterface *createVirtualInterface(ether_addr *ether, UInt role) override;
    SInt32 apple80211VirtualRequest(UInt request_type, int request_number, IO80211VirtualInterface *interface,
                                    void *data);
    IOReturn getAWDL_HT_CAPABILITY(OSObject *object, struct apple80211_ht_capability *data);
    IOReturn getAWDL_VHT_CAPABILITY(OSObject *object, struct apple80211_vht_capability *data);
};
// What the controller's own request handling returns in this model: a request awdl0 didn't answer.
constexpr SInt32 kItlModelControllerAnswered = 0x7a7a;
