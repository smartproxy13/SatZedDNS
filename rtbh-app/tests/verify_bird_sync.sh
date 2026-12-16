#!/bin/bash
# Verifikasi sinkronisasi RTBH → config BIRD (dijalankan di host RTBH).
# Aman: memakai peer uji TEST-NET (198.51.100.9) lalu menghapusnya lagi.
set -uo pipefail
set -a; . /etc/default/rtbh-app; set +a
API=http://127.0.0.1:5000/api/v1
CONF=/etc/bird/rtbh/peers.conf
TESTIP=198.51.100.9
TOK="X-RTBH-Token: $RTBH_API_TOKEN"
JSON="Content-Type: application/json"

post() { curl -s -X POST -H "$TOK" -H "$JSON" -d "$2" "$API/$1"; echo; }
snap() { cp "$CONF" "/tmp/peers.$1"; echo "    [$1] $(grep -c '^protocol bgp' "$CONF") protokol di file"; }
show_test() { awk '/^protocol bgp UJISYNC/,/^}$/' "$CONF"; }
bird_state() { birdc -s /run/bird/bird.ctl show protocols | grep BGP || echo "    (tidak ada protokol BGP)"; }
bird_ok() { birdc -s /run/bird/bird.ctl configure >/tmp/birdconf.out 2>&1; echo "    birdc configure: $(grep -c . /tmp/birdconf.out) baris keluaran"; grep -i 'error\|syntax' /tmp/birdconf.out || echo "    tanpa error"; }

echo "== 0. Kondisi awal =="
snap 0
echo "    prefix4: $(wc -l < /etc/bird/rtbh/prefix4.conf) | prefix6: $(wc -l < /etc/bird/rtbh/prefix6.conf)"
bird_state

echo
echo "== 1. Tambah peer uji: filter_in KOSONG, filter_out=all =="
post peers/add "{\"name\":\"UJI-SYNC\",\"neighbor_ip\":\"$TESTIP\",\"remote_as\":65001,\"filter_in\":\"\",\"filter_out\":\"all\",\"communities\":\"65535:666\",\"multihop\":2}"
snap 1
show_test
bird_ok

echo
echo "== 2. Ubah policy: filter_out KOSONG (harus jadi reject semua) =="
PID=$(curl -s -H "$TOK" "$API/peers" | python3 -c "import sys,json;d=json.load(sys.stdin);print([p['id'] for p in d['items'] if p['neighbor_ip']=='$TESTIP'][0])")
echo "    peer id uji: $PID"
post peers/policy "{\"id\":$PID,\"filter_in\":\"10.0.0.0/8+\",\"filter_out\":\"\",\"communities\":\"none\",\"multihop\":2}"
snap 2
show_test
bird_ok

echo
echo "== 3. Hapus peer uji (blok harus hilang dari config) =="
post peers/delete "{\"neighbor_ip\":\"$TESTIP\"}"
snap 3
show_test || echo "    (blok uji sudah tidak ada)"
bird_ok

echo
echo "== 4. Bandingkan DB dengan config untuk peer produksi =="
PIDS=$(curl -s -H "$TOK" "$API/peers" | python3 -c "
import sys,json,re
d=json.load(sys.stdin)
for p in d['items']:
    print(p['neighbor_ip'], p['remote_as'], p.get('multihop') or 0, p.get('communities') or 'default')
")
echo "$PIDS" | while read -r ip as mh comm; do
    if grep -q "neighbor $ip as $as" "$CONF"; then
        echo "    OK   $ip AS$as (multihop $mh, community $comm)"
    else
        echo "    BEDA $ip AS$as tidak ada di $CONF"
    fi
done
echo "    local as di file: $(grep -m1 'local as' "$CONF" | tr -s ' ')"
echo "    bgp_local_as di DB: $(curl -s -H "$TOK" "$API/settings" | python3 -c 'import sys,json;print(json.load(sys.stdin)["bgp_local_as"])')"

echo
echo "== 5. Route DB vs BIRD =="
echo "    blackholes DB : $(curl -s -H "$TOK" "$API/health" | python3 -c 'import sys,json;print(json.load(sys.stdin)["db"]["blackholes"])')"
echo "    prefix file    : $(( $(wc -l < /etc/bird/rtbh/prefix4.conf) + $(wc -l < /etc/bird/rtbh/prefix6.conf) ))"
birdc -s /run/bird/bird.ctl show route count | tail -1

echo
echo "== 6. Diff config sebelum vs sesudah (peer uji) =="
diff "/tmp/peers.0" "/tmp/peers.3" >/tmp/peers.diff && echo "    tidak ada diff (peer uji bersih)" || { echo "    selisih tersisa:"; grep -E '^[<>]' /tmp/peers.diff | head -8; }

echo
echo "== 7. Guard DNS =="
systemctl is-active dnstrust-unbound
unbound-control -c /etc/unbound/unbound.conf stats_noreset | grep '^time\.up'
