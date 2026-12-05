#!/bin/bash
# AirDrop transfer speed and connect times, from macOS's own AirDrop log (sharingd). Read-only: it
# changes nothing, needs no sudo and no sysdiagnose, and sends nothing anywhere.
#
#   bash airdrop_measure.sh            watch live; send or receive files, press Ctrl-C to stop
#   bash airdrop_measure.sh --last 2h  transfers from the last 2 hours (any log show time: 30m, 1d, ...)
#   bash airdrop_measure.sh --csv FILE also append one line per transfer to FILE
#
# For each transfer it prints the direction, the size, the speed macOS measured, and the connect phases:
# - Hackintosh -> device: macOS's own send timings (HELLO and ASK phases, the ASK includes the time the device
#   takes to accept), and the total from the start of the send to the end. The device shows as its model code
#   (iPhone12,1, iPad13,4, Mac14,2, ...) when macOS logs it, which it does for devices on your own Apple
#   Account; otherwise as the kind macOS names (iPhone, iPad, Mac). The device's own name is never printed.
# - device -> Hackintosh: from the first connection the device opens to its ASK, and from the ASK to the end of
#   the data. The moment you tap this Mac on the device isn't visible here, so the time before the
#   first connection isn't included. macOS doesn't log which device sent, so it shows as "device" until a
#   send from this Mac in the same run has gone to the same driver slot.
# Transfers can overlap (one with each of two devices); each is matched to its own driver slot.
# With the AirDrop build running, the device's driver slot follows its name, e.g. "iPhone (slot 0)".
# When ForbiddenItlwm's AirDrop build is running (live mode only), it also shows after each transfer:
# the driver slot the device used, the channel and width its frames came in on, the Wi-Fi network's
# channel and width, macOS's AirDrop schedule (16 slots, 0 = AirDrop off) and the listener's state.

set -u
# Byte-wise text handling: under a Japanese or Chinese locale awk printed "towc: multibyte conversion
# failure" for some log lines (#21). The other compat scripts do the same.
export LC_ALL=C
MODE=stream
LAST=""
CSV=""
while [ $# -gt 0 ]; do
    case "$1" in
        --last) MODE=show; LAST="${2:-1h}"; shift 2 ;;
        --csv) CSV="${2:-}"; shift 2 ;;
        -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
        *) echo "Unknown option: $1 (try --help)"; exit 1 ;;
    esac
done

# Also the connection sharingd opens for a send, which names the device's model (and its name, which is never printed).
PRED='process == "sharingd" AND (category == "AirDropNW" OR category == "Metrics" OR (category == "connection" AND eventMessage CONTAINS "app_svc: com.apple.sharingd.AirDrop" AND eventMessage ENDSWITH "] start"))'

driver_state() {
    # One line of the listener's state, or nothing when the AirDrop build isn't running.
    { ioreg -l -w0 -d 1 -k ITLAWDLCoexChannel; ioreg -l -w0 -r -c ItlAWDLInterface -d 1; } 2>/dev/null | awk -F' = ' '
        /"ITLAWDLCoexChannel"/ {ch=$2} /"ITLAWDLCoexOwnWidth"/ {w=$2} /"ITLAWDLCoexBaPeerWidth"/ {pw=$2}
        /"ITLAWDLCoexMultiState"/ {ms=$2; gsub(/"/,"",ms)}
        /"ITLAWDLCoexBaTxStateName"/ {gsub(/"/,"",$2); ba=$2}
        /"ITLAWDLCoexPeerPresentEntries"/ {pe=$2}
        /"ItlwmAWDLTxDropped"/ {dr=$2}
        /"ITLAWDLSchedStatus"/ {ss=$2; gsub(/"/,"",ss)}
        /"ITLAWDLCoexPeers"/ {cp=$2}
        END { # Block Ack held by a later peer slot (-itlawdlmultipeer) shows as "agreed (slot N)".
              if (ba != "agreed" && match(cp, /[0-9]+:[0-9]+ up [0-9a-f]+ A/)) {
                  slot = substr(cp, RSTART, RLENGTH); sub(/:.*/, "", slot); ba = "agreed (slot " slot ")" }
              # The scheduler, and loudly when it has fallen back to the firmware timing.
              sched = (ss == "") ? "" : (ss ~ /^on/ ? ", scheduler on" : (ss ~ /^off/ ? ", scheduler off" : ", SCHEDULER " ss))
              # Sharing the Wi-Fi channel (no -itlawdlcoexmulti, or its fallback), the listener has no width
              # of its own (OwnWidth reads -1); the width of the peer station is the one that counts there.
              shared = (ms == "off" || ms == "fallback-same" || w + 0 < 0 || w + 0 > 1000)
              if (shared) w = (pw == "" || pw + 0 == 0) ? "?" : pw
              if (ch != "") printf "listener %s/%s MHz%s, block ack %s, peer on our channel %s/16 slots, TX dropped %s%s\n", ch, w, (shared ? " (shared with Wi-Fi)" : ""), (ba==""?"-":ba), (pe==""?"-":pe), (dr==""?"-":dr), sched }'
}
export -f driver_state 2>/dev/null

peer_traffic() {
    # ITLAWDLPeerTraffic: "wifi CH/W; slot N: tx X rx Y, rx on CH/W, station W; ...", or nothing.
    ioreg -l -w0 -d 1 -k ITLAWDLPeerTraffic 2>/dev/null | awk -F'" = "' '/"ITLAWDLPeerTraffic"/ {sub(/"$/, "", $2); print $2; exit}'
}
export -f peer_traffic 2>/dev/null

mac_schedule() {
    # macOS's AirDrop plan and its own channel and role, from the scheduler (ITLAWDLSchedPlan, ITLAWDLSchedMacChan).
    ioreg -l -w0 -d 1 2>/dev/null | awk -F' = ' '
        /"ITLAWDLSchedPlan"/ {pl=$2; gsub(/"/, "", pl); sub(/.*; /, "", pl)}
        /"ITLAWDLSchedMacChan"/ {mc=$2; gsub(/"/, "", mc); sub(/;.*/, "", mc); sub(/, listener.*/, "", mc); sub(/^macOS /, "", mc)}
        END { if (pl != "") printf "macOS schedule: %s; its channel %s\n", pl, (mc == "" ? "?" : mc) }'
}
export -f mac_schedule 2>/dev/null

if [ -n "$CSV" ] && [ ! -s "$CSV" ]; then
    echo "time,direction,bytes,MBps,connect_ms,ask_ms,data_s,total_s,transport,device,slot,rx_on,wifi" > "$CSV"
fi

echo "AirDrop transfer measurements (Ctrl-C to stop)"
[ "$MODE" = show ] && echo "Reading the log from the last $LAST ..."
state="$(driver_state)"
[ -n "$state" ] && echo "Driver now: $state"
echo

if [ "$MODE" = show ]; then
    SRC=(/usr/bin/log show --last "$LAST" --style compact --predicate "$PRED")
else
    SRC=(/usr/bin/log stream --style compact --level default --predicate "$PRED")
fi

"${SRC[@]}" 2>/dev/null | awk -v csv="$CSV" -v live="$([ "$MODE" = stream ] && echo 1 || echo 0)" '
function ms(ts,   p, h, m, s) {   # "2026-11-12 17:43:56.519" -> milliseconds of the day
    split(ts, p, " "); split(p[2], h, ":")
    return ((h[1] * 60 + h[2]) * 60 + h[3]) * 1000
}
function field(name,   r) {       # a numeric or string field of a MetricEvent line
    if (match($0, "\"" name "\" : \"?[^,\"}]*")) {
        r = substr($0, RSTART, RLENGTH); sub(/.*: "?/, "", r); return r
    }
    return ""
}
function mb(bps) { return sprintf("%.1f", bps / 1000000) }
function run(name,   cmd, line) {
    if (!live) return ""
    cmd = "bash -c " name; line = ""; cmd | getline line; close(cmd); return line
}
function state() { return run("driver_state") }
# ITLAWDLPeerTraffic into arrays by slot; returns the Wi-Fi part ("36/80" or "-").
function parse(str, tx, rx, on, sta,   n, part, i, k, w) {
    split("", tx); split("", rx); split("", on); split("", sta); w = ""
    n = split(str, part, "; ")
    for (i = 1; i <= n; i++) {
        if (part[i] ~ /^wifi /) { w = substr(part[i], 6); continue }
        if (!match(part[i], /^slot [0-9]+:/)) continue
        k = substr(part[i], 6, RLENGTH - 6) + 0
        if (match(part[i], /tx [0-9]+/)) tx[k] = substr(part[i], RSTART + 3, RLENGTH - 3) + 0
        if (match(part[i], /rx [0-9]+/)) rx[k] = substr(part[i], RSTART + 3, RLENGTH - 3) + 0
        if (match(part[i], /rx on [0-9]+\/[0-9]+/)) on[k] = substr(part[i], RSTART + 6, RLENGTH - 6)
        if (match(part[i], /station [0-9]+/)) sta[k] = substr(part[i], RSTART + 8, RLENGTH - 8)
    }
    return w
}
# The slot whose count (tx for a send, rx for a receive) grew most between two readings; -1 when none
# grew by at least 20 bulk frames. A count that went down was reset when the slot was added again.
# Slots in `excl` (" 0 1 ") belong to transfers that ended in between and are skipped, unless no other slot grew.
# With `kind` given, a slot an earlier send showed to hold another device is skipped first: a model code is only
# logged for devices on the same Apple Account, so a slot seen with one model code holds that device.
function ismodel(k) { return k ~ /[0-9],[0-9]/ }
function fits(k, kind) {
    if (kind == "" || !(k in slot_kind)) return 1
    return ismodel(kind) ? slot_kind[k] == kind : !ismodel(slot_kind[k])
}
function busiest(before, after, dir, excl, kind,   bt, br, bo, bs, at, ar, ao, as, k, d, best, bestd, pass) {
    have_traffic = (after != ""); if (!have_traffic) return -1
    wifi_now = parse(after, at, ar, ao, as)
    if (before == "") return -1
    parse(before, bt, br, bo, bs)
    best = -1
    # Pass 1 skips excluded slots and slots of another device, pass 2 only excluded ones, pass 3 none.
    for (pass = 1; pass <= 3 && best < 0; pass++) {
        bestd = 19
        if (dir == "tx") {
            for (k in at) { if ((pass < 3 && index(excl, " " k " ")) || (pass == 1 && !fits(k, kind))) continue
                d = (k in bt && at[k] >= bt[k]) ? at[k] - bt[k] : at[k]; if (d > bestd) { bestd = d; best = k } }
        } else {
            for (k in ar) { if ((pass < 3 && index(excl, " " k " ")) || (pass == 1 && !fits(k, kind))) continue
                d = (k in br && ar[k] >= br[k]) ? ar[k] - br[k] : ar[k]; if (d > bestd) { bestd = d; best = k } }
        }
    }
    if (best >= 0) { slot_on = (best in ao) ? ao[best] : "?"; slot_sta = (best in as) ? as[best] : "?" }
    return best
}
function slotline(slot,   t) {
    if (!live || !have_traffic) return ""
    t = (slot < 0) ? "slot unknown" : sprintf("its frames on %s MHz, its station %s MHz", (slot_on == "0/0" ? "-" : slot_on), slot_sta)
    return t sprintf("; Wi-Fi %s%s", (wifi_now == "" || wifi_now == "-") ? "not joined" : wifi_now, (wifi_now == "" || wifi_now == "-") ? "" : " MHz")
}
# The driver counts when the script starts, for a transfer that began before it.
NR == 1 { start_reading = run("peer_traffic") }
{
    ts = $1 " " $2; t = ms(ts)
}
# device -> Hackintosh milestones
/Found BLE device/                 { if (!rx_conn) rx_ble = t }
# The driver reading for a receive is taken at its first connection. A receive that overlapped one that just ended
# has no connection of its own after that end, so it keeps the earlier reading and skips the slot of the ended one.
/AirDrop connection preparing/     { if (!rx_conn) { rx_conn = t; if (rx_new || rx_before == "") { rx_before = run("peer_traffic"); rx_excl = ""; rx_new = 0 } } }
/Received ASK request/             { if (!rx_ask) rx_ask = t }
/AirDrop receive performance/      { rx_end = t }
# Hackintosh -> device. Sends can overlap (one to each of two devices), so each keeps its own start time and
# driver reading under the transferID macOS logs (#103). A send TransferResult comes right after the
# send-finish of the same send, which picks the send.
/MetricEvent .com\.apple\.sharing\.airdrop\.send-start/ { id = field("transferID"); send_start[id] = t; send_before[id] = run("peer_traffic"); last_send = id; last_send_t = t }
# The connection a send opens (within milliseconds of its start) carries the model of a device on the
# same Apple Account; a send to anyone else connects without one. Only the model code is kept.
/\] start$/ && /app_svc: com\.apple\.sharingd\.AirDrop/ {
    if (last_send != "" && !(last_send in send_model) && t >= last_send_t && t - last_send_t < 1000 && match($0, /model:[A-Za-z]+[0-9]+,[0-9]+/))
        send_model[last_send] = substr($0, RSTART + 6, RLENGTH - 6)
    next
}
/MetricEvent .com\.apple\.sharing\.airdrop\.send-finish/ {
    id = field("transferID")
    tx_start = (id in send_start) ? send_start[id] : 0; tx_before = (id in send_before) ? send_before[id] : start_reading
    tx_excl = (id in send_excl) ? send_excl[id] : ""; tx_model = (id in send_model) ? send_model[id] : ""
    delete send_start[id]; delete send_before[id]; delete send_excl[id]; delete send_model[id]
    tx_end = t; tx_size = field("size"); tx_transport = field("transport"); tx_kind = field("receiverDeviceType")
    tx_hello = field("helloFinishedMS"); tx_ask = field("askFinishedMS"); tx_result = field("result")
}
/MetricEvent .com\.apple\.sharing\.AirDrop\.SessionInfo/ {
    d = field("firstDiscoveryMs")
    if (d != "") printf "%s  share sheet found the first device after %d ms\n", ts, d
}
/MetricEvent .com\.apple\.sharing\.AirDrop\.TransferResult/ {
    bps = field("bytesPerSec"); ok = field("success"); sender = field("sender")
    st = state(); after = run("peer_traffic"); sched = run("mac_schedule")
    slot_on = slot_sta = ""; wifi_now = ""
    if (sender == "1") {
        kind = (tx_model != "") ? tx_model : ((tx_kind == "") ? "device" : tx_kind)
        slot = busiest(tx_before, after, "tx", tx_excl, kind); if (slot >= 0) slot_kind[slot] = kind
        total = (tx_start && tx_end >= tx_start) ? (tx_end - tx_start) / 1000 : -1
        data = (bps > 0 && tx_size > 0) ? tx_size / bps : 0
        printf "%s  Hackintosh -> %s  %s  %.1f MB at %s MB/s via %s\n", ts, kind (slot >= 0 ? " (slot " slot ")" : ""), (ok == "true" ? "OK    " : "FAILED"), tx_size / 1000000, mb(bps), (tx_transport == "" ? "?" : tx_transport)
        printf "                         connect: HELLO %s ms, ASK %s ms (includes the %s accepting); data about %.1f s; total %s\n", (tx_hello == "" ? "?" : tx_hello), (tx_ask == "" ? "?" : tx_ask), kind, data, (total < 0 ? "? (started before this script)" : sprintf("%.1f s", total))
        sl = slotline(slot)
        # The device column is quoted: model codes have a comma (iPhone12,1).
        if (csv != "") printf "%s,hackintosh_to_device,%s,%s,%s,%s,%.1f,%.1f,%s,\"%s\",%s,%s,%s\n", ts, tx_size, mb(bps), tx_hello, tx_ask, data, (total < 0 ? 0 : total), tx_transport, kind, (slot < 0 ? "" : slot), slot_on, wifi_now >> csv
        tx_start = tx_end = 0; tx_size = ""; tx_kind = ""; tx_before = ""; tx_model = ""; tx_excl = ""
        # A send still running keeps its own reading, and skips the slot of the send that just ended.
        if (slot >= 0) for (id in send_before) send_excl[id] = (id in send_excl ? send_excl[id] : " ") slot " "
    } else {
        # A receive already running when the script started has no connection of its own here.
        slot = busiest((rx_before == "" ? start_reading : rx_before), after, "rx", rx_excl, "")
        kind = (slot >= 0 && (slot in slot_kind)) ? slot_kind[slot] : "device"
        bucket = field("totalBytesBucket")
        conn = (rx_conn && rx_ask >= rx_conn) ? rx_ask - rx_conn : -1
        data = (rx_ask && rx_end >= rx_ask) ? (rx_end - rx_ask) / 1000 : 0
        printf "%s  %s -> Hackintosh  %s  up to %s at %s MB/s\n", ts, kind (slot >= 0 ? " (slot " slot ")" : ""), (ok == "true" ? "OK    " : "FAILED"), bucket, mb(bps)
        printf "                         connect: first connection to ASK %s ms; ASK to end of data %s\n", (conn < 0 ? "?" : conn), (rx_ask ? sprintf("%.1f s", data) : "?")
        sl = slotline(slot)
        if (csv != "") printf "%s,device_to_hackintosh,%s,%s,%s,,%.1f,,awdl,\"%s\",%s,%s,%s\n", ts, bucket, mb(bps), (conn < 0 ? "" : conn), data, kind, (slot < 0 ? "" : slot), slot_on, wifi_now >> csv
        rx_ble = rx_conn = rx_ask = rx_end = 0; rx_new = 1
        if (slot >= 0) rx_excl = (rx_excl == "" ? " " : rx_excl) slot " "
    }
    if (sl != "") printf "                         %s\n", sl
    if (sched != "") printf "                         %s\n", sched
    if (st != "") printf "                         %s\n", st
    print ""
    fflush()
}'
