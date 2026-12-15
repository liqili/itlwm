// ItlDmaArena (itl80211/ItlDma.cpp, AIRPORT_VTD) through the X1C8's TX queue failures of 2026-12-15:
// one failed SCD_QUEUE_CFG must retire only the queue the firmware may still point at. Before, it
// retired every later free until the card stopped, so each reconnect leaked a whole TX queue and the
// 32 MiB pool ran out ("could not allocate TX ring DMA memory", "Failed allocating TXQ ... -12").
#define private public
#include "ItlDma.hpp"
#undef private
#include <cassert>
#include <vector>

#include "arena_functions.inc"

static IOPCIDevice gDevice;
static IOSimpleLock gLock;

static ItlDmaArena *makeArena()
{
    auto *a = static_cast<ItlDmaArena *>(calloc(1, sizeof(ItlDmaArena)));
    a->lock = &gLock;
    a->device = &gDevice;
    for (uint32_t b = 0; b < ItlDmaArena::BlockCount; b++) {
        a->blocks[b].vaddr = aligned_alloc(ItlDmaArena::PageSize, ItlDmaArena::BlockSize);
        a->blocks[b].address = 0x40000000ull + uint64_t(b) * ItlDmaArena::BlockSize;
    }
    return a;
}
static void freeArena(ItlDmaArena *a)
{
    for (auto &b : a->blocks) free(b.vaddr);
    free(a);
}

// One iwx TX queue as iwx_alloc_tx_ring makes it: the descriptor ring, the command buffers, and one
// 4 KiB bus_dmamap per slot (256 slots on the AX201): about 1.1 MiB.
struct TxRing { std::vector<ItlDmaBuffer> bufs; };
static bool allocRing(ItlDmaArena *a, TxRing &r)
{
    r.bufs.assign(258, ItlDmaBuffer{});
    if (!a->allocate(256 * 64, 256, r.bufs[0])) return false;        // TFD ring
    if (!a->allocate(256 * 320, 4, r.bufs[1])) return false;         // device commands
    for (int i = 2; i < 258; i++)
        if (!a->allocate(4096, 1, r.bufs[i])) return false;          // slot maps
    return true;
}
static void freeRing(ItlDmaArena *a, TxRing &r)
{
    for (auto &b : r.bufs) a->deallocate(b);
    r.bufs.clear();
}
static uint32_t ringPages()
{
    return 4 + 20 + 256;
}

// A reconnect: the station's TX queues (the AX201 uses one data queue plus aggregation queues; two here).
static bool reconnect(ItlDmaArena *a)
{
    TxRing q[2];
    const bool ok = allocRing(a, q[0]) && allocRing(a, q[1]);
    freeRing(a, q[0]);
    freeRing(a, q[1]);
    return ok;
}

// iwx_tvqm_enable_txq's failure path after the firmware saw the command (submitted).
static void failedQueueNew(ItlDmaArena *a)
{
    TxRing r;
    assert(allocRing(a, r));
    a->retireFrees(true);
    freeRing(a, r);
    a->retireFrees(false);
}
static void failedQueueOld(ItlDmaArena *a)
{
    TxRing r;
    assert(allocRing(a, r));
    a->deferRecycling();
    freeRing(a, r);
}

int main()
{
    printf("itl_dma_arena: ItlDmaArena through failed TX queue configurations\n");
    gDevice.command = kIOPCICommandBusMaster;

    // Plain reconnects free everything.
    ItlDmaArena *a = makeArena();
    for (int i = 0; i < 200; i++) assert(reconnect(a));
    assert(a->usedPages == 0 && a->failures == 0);
    printf("  200 reconnects                          used=%u pages failures=%u\n", a->usedPages, a->failures);
    freeArena(a);

    // One failed queue: only that queue stays retired, the next 200 reconnects don't grow the pool.
    a = makeArena();
    failedQueueNew(a);
    assert(a->usedPages == ringPages());
    for (int i = 0; i < 200; i++) assert(reconnect(a));
    assert(a->usedPages == ringPages() && a->failures == 0);
    // Several failures: each retires one queue, nothing else.
    for (int i = 0; i < 5; i++) failedQueueNew(a);
    for (int i = 0; i < 200; i++) assert(reconnect(a));
    assert(a->usedPages == 6 * ringPages() && a->failures == 0);
    printf("  6 failed queues + 400 reconnects        used=%u pages (6 queues retired) failures=%u\n",
           a->usedPages, a->failures);
    // The card stops (bus mastering off): reclaim returns the retired queues.
    a->reclaim();
    assert(a->usedPages == 6 * ringPages());                          // bus master still on: kept
    gDevice.command = 0;
    a->reclaim();
    assert(a->usedPages == 0);
    gDevice.command = kIOPCICommandBusMaster;
    assert(reconnect(a));
    printf("  card stopped, reclaim                   used=%u pages\n", a->usedPages);
    freeArena(a);

    // The old path (deferRecycling until the card stops): each reconnect leaks, the pool runs out.
    a = makeArena();
    failedQueueOld(a);
    int reconnects = 0;
    while (reconnect(a) && reconnects < 200) reconnects++;
    assert(reconnects < 20 && a->failures > 0);
    printf("  old deferRecycling: pool exhausted after %d reconnects (failures=%u)\n", reconnects, a->failures);
    freeArena(a);

    printf("itl_dma_arena: ok\n");
    return 0;
}
