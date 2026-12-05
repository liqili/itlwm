#include <ItlNativeScan.hpp>
#include <cassert>
#include <cstdio>
#include <vector>
using namespace ItlNativeScan;
static void put(std::vector<uint8_t> &b, size_t at, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) b[at + i] = uint8_t(value >> (8 * i));
}
int main() {
    Request request = {};
    assert(!decode(nullptr, NativeSize, request));
    std::vector<uint8_t> raw(NativeSize);
    put(raw, 0, 1); put(raw, 0x34, 9); put(raw, ListCountOffset, 10);
    for (unsigned i = 0; i < 10; ++i) {
        put(raw, ListOffset + i * ListStride, 1);
        put(raw, ListOffset + i * ListStride + 4, 32);
        for (unsigned j = 0; j < 32; ++j) raw[ListOffset + i * ListStride + 8 + j] = uint8_t(i + j);
    }
    assert(decode(raw.data(), raw.size(), request));
    assert(request.count == 10 && ssidMask(request) == 1023);
    for (unsigned i = 0; i < 10; ++i) {
        assert(request.ssids[i].length == 32);
        for (unsigned j = 0; j < 32; ++j) assert(request.ssids[i].bytes[j] == i + j);
    }
    for (size_t length = 0; length < NativeSize; ++length)
        assert(!decode(raw.data(), length, request));
    put(raw, ListCountOffset, 11); assert(!decode(raw.data(), raw.size(), request));
    put(raw, ListCountOffset, 1);
    put(raw, ListOffset + 4, 33); assert(!decode(raw.data(), raw.size(), request));
    put(raw, ListOffset + 4, 1); put(raw, ListOffset, 2); assert(!decode(raw.data(), raw.size(), request));
    put(raw, ListOffset, 1); put(raw, 0x44, 1); put(raw, 0x4c, 149); put(raw, 0x50, 16);
    assert(decode(raw.data(), raw.size(), request));
    assert(selected(request, 149) && !selected(request, 44));
    put(raw, 0x50, 0x2000); assert(decode(raw.data(), raw.size(), request));
    assert(!selected(request, 149)); // do not alias 6 GHz to 5 GHz
    put(raw, 0x34, 1); put(raw, 0x44, 0); put(raw, 0x10, 3);
    raw[0x14] = 'a'; raw[0x15] = 0; raw[0x16] = 'b';
    assert(decode(raw.data(), 0x48, request) && request.count == 1);
    assert(request.ssids[0].bytes[1] == 0 && request.ssids[0].bytes[2] == 'b');
    put(raw, 0x34, 2); assert(decode(raw.data(), 0x48, request) && !ssidMask(request));
    put(raw, 0x34, 1); put(raw, 0x10, 0);
    assert(decode(raw.data(), 0x48, request) && ssidMask(request) == 1); // wildcard probe
    // The inherited declaration holds 128 channels; the native allocation holds 400.
    put(raw, 0x44, 400);
    put(raw, 0x48 + 399 * 12 + 4, 149);
    put(raw, 0x48 + 399 * 12 + 8, 16);
    assert(decode(raw.data(), raw.size(), request) && selected(request, 149));
    assert(!decode(raw.data(), 0x648, request));
    put(raw, 0x44, 401); assert(!decode(raw.data(), raw.size(), request));
    State state = {};
    const uint32_t first = state.begin(request);
    assert(state.busy() && state.owns(first) && !state.owns(0));
    state.submitted = true;
    state.cancel(1);
    assert(!state.pending && state.completed && state.draining && state.busy() && state.owns(first));
    state.reset(2); assert(!state.busy() && !state.owns(first));
    const uint32_t second = state.begin(request);
    assert(second != first && !state.owns(first));
    state.finish(0); state.submitted = false;
    assert(!state.busy() && state.completed && !state.result);
    state.sequence = 0xffffff;
    assert(state.begin(request) == 256);
    state.reset(3); assert(state.completed && state.result == 3 && !state.busy());
    std::puts("native Sonoma scan list, bounds, binary SSIDs, channel mask, timeout/reset UID ownership: passed");
}
