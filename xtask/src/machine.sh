#!/bin/sh
# The machine's side of `just lab test`: COMMAND ARGS... All its files are in the lock directory.
D=/tmp/ermine-lab.lock
ERMINE=/opt/sbin/ermine
INIT=/opt/etc/init.d/S99ermine
CONF=/opt/etc/ermine.conf
PATH=/opt/sbin:/opt/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH TMPDIR=/tmp

die() {
    echo "$1" >&2
    exit 1
}

has() { command -v "$1" >/dev/null 2>&1; }

now() { cut -d. -f1 /proc/uptime; }

# Runs a KeeneticOS CLI command. The CLI reports errors only as text.
ndm() {
    out=$(ndmc -c "$1" 2>&1 </dev/null)
    case "$out" in *rror*) die "ndmc '$1': $out" ;; esac
}

# Records how to undo the next change; the last record runs first.
undo() { echo "$1" >>$D/undo; }
undo_ndm() { undo "ndmc -c '$1' </dev/null >/dev/null"; }

# One part of the machine's state. The configuration holds keys, so only its hash is kept.
state() {
    case $1 in
        interfaces) ls /sys/class/net ;;
        # ndm adds rules with this mark for a moment as a probe.
        rules) { ip rule; ip -6 rule; } | grep -v fffaaa ;;
        firewall)
            { iptables-save; ip6tables-save; } | sed 's/ *\[[0-9]*:[0-9]*\] *//' |
                grep -vE '^(#|\*|COMMIT|:[A-Z]+ ACCEPT)' | sort
            # iptables creates empty tables when it only reads them.
            nft list ruleset | sed 's/counter packets [0-9]* bytes [0-9]*/counter/' |
                grep -vE '^(#|table ip6? [a-z]+ )|^[[:space:]]*(chain [A-Z]+ |type .* accept;|\}|$)'
            ;;
        sysctls)
            for f in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding \
                /proc/sys/net/ipv4/conf/*/rp_filter /proc/sys/net/ipv6/conf/*/accept_ra; do
                read -r value <"$f" && echo "$f $value"
            done
            ;;
        files)
            ls -d /opt/etc/ndm/*/* /opt/etc/init.d/* /opt/etc/ermine* $ERMINE /opt/var/lib/ermine /run/ermine \
                /tmp/ermine-ndm /tmp/ermine-0 /tmp/ermine.log /tmp/ermine.pid /tmp/ermine.daemon /tmp/ermine.version /tmp/ermine.removed
            md5sum /etc/resolv.conf
            ;;
        packages) opkg list-installed ;;
        config) ndmc -c 'show running-config' </dev/null | grep -v '^!' | md5sum ;;
    esac 2>/dev/null
}

STATES="interfaces rules firewall sysctls files packages config"

snapshot() {
    for s in $STATES; do state "$s" >"$D/$1.$s"; done
}

changed() {
    snapshot after
    for s in $STATES; do cmp -s "$D/before.$s" "$D/after.$s" || echo "$s"; done
}

show_changes() {
    for s in $1; do
        echo "problem: $s changed"
        [ "$s" = config ] && continue
        grep -vxFf "$D/before.$s" "$D/after.$s" | sed 's/^/  + /' | head -n 20
        grep -vxFf "$D/after.$s" "$D/before.$s" | sed 's/^/  - /' | head -n 20
    done
}

# Waits until ndm finishes its changes: after many, it is busy for minutes.
settle() {
    ndm=$(pidof ndm) || return 0
    ticks() { awk '{ print $14 + $15 }' "/proc/${ndm%% *}/stat"; }
    i=0
    while [ $i -lt 24 ]; do
        was=$(ticks)
        sleep 5
        [ $(($(ticks) - was)) -lt 20 ] && break
        i=$((i + 1))
    done
}

ours() {
    pid=$(cat $D/pid 2>/dev/null) && [ -d "/proc/$pid" ] &&
        tr '\0' ' ' <"/proc/$pid/cmdline" | grep -q "$D/ermine-"
}

# Ermine may need a minute to clean up. Its network helper ends after it.
stop() {
    i=0
    while ours && [ $i -lt 65 ]; do
        kill "$pid"
        sleep 1
        i=$((i + 1))
    done
    if ours; then kill -KILL "$pid"; fi
    i=0
    while [ $i -lt 10 ] && pidof ermine-new ermine-old >/dev/null; do
        sleep 1
        i=$((i + 1))
    done
}

busy() {
    for f in "$D"/busy.*; do [ -d "/proc/${f##*.}" ] && return; done
    return 1
}

clean() {
    trap '' HUP INT TERM PIPE
    [ "$(cat $D/owner 2>/dev/null)" = "$1" ] || die "the lock is not ours any more"
    mkdir $D/cleaning 2>/dev/null || die "the machine is cleaning up by itself"
    i=0
    while busy && [ $i -lt 120 ]; do
        sleep 1
        i=$((i + 1))
    done
    stop
    if [ -e $D/package ]; then
        $INIT stop
        opkg remove ermine
        # Its new dependencies; none if the old list is empty.
        opkg list-installed | awk 'NR == FNR { had[$1]; next } !($1 in had) { print $1 }' $D/before.packages - |
            xargs -r opkg remove
    fi >/dev/null 2>&1
    [ -e $D/undo ] && sed '1!G;h;$!d' $D/undo | sh
    has ndmc && for n in $(state interfaces | sed -n 's/^opkgtun//p'); do
        grep -qx "opkgtun$n" $D/before.interfaces || ndmc -c "no interface OpkgTun$n" </dev/null >/dev/null
    done
    state files | grep ermine | while read -r f; do
        grep -qxF "$f" $D/before.files || rm -rf "$f"
    done
    [ -e $D/made-lib ] && rmdir /opt/var/lib
    while read -r f value; do
        read -r is <"$f" && [ "$is" != "$value" ] && echo "$value" >"$f"
    done <$D/before.sysctls 2>/dev/null
    i=0
    while left=$(changed) && [ -n "$left" ] && [ $i -lt 24 ]; do
        sleep 5
        i=$((i + 1))
    done
    show_changes "$left"
    rm -rf $D
    [ -z "$left" ] && echo "the machine is as it was before"
}

command=$1
[ $# = 0 ] || shift
# A command may outlive its connection, so `clean` waits for it.
case $command in
    probe | lock | beat | clean | settle) ;;
    *)
        : >"$D/busy.$$"
        trap 'rm -f "$D/busy.$$"' EXIT
        [ ! -e $D/cleaning ] || die "the machine is cleaning up"
        ;;
esac
case $command in
    # What the tests need to know, and what speaks against them.
    probe)
        # shellcheck disable=SC2086 # Client, its port, server, its port.
        set -- $SSH_CONNECTION
        echo "client=$1"
        echo "server=$3"
        arch=$(uname -m)
        # Byte 5 of a program is 1 if it is little-endian.
        order=$(dd if=/proc/self/exe bs=1 skip=5 count=1 2>/dev/null | tr '\001' L)
        [ "$arch$order" != mipsL ] || arch=mipsel
        echo "arch=$arch"
        has ndmc && echo "keenetic=1"
        [ "$arch" != x86_64 ] && has opkg && [ -d /opt/etc/init.d ] && echo "entware=1"
        has curl && echo "curl=1"
        [ "$(id -u)" = 0 ] || echo "refuse=the user is not root"
        for p in ermine tailscaled; do
            if pidof $p >/dev/null; then echo "refuse=$p runs"; elif has $p; then echo "refuse=$p is installed"; fi
        done
        [ -e /opt/var/lib/ermine ] && echo "refuse=there is a node in /opt/var/lib/ermine"
        [ -e $CONF ] && echo "refuse=there are settings in $CONF"
        iptables -S 2>/dev/null | grep -q ERMINE && echo "refuse=the firewall has rules of Ermine"
        [ -d $D ] && echo "refuse=locked by $(cat $D/owner 2>/dev/null || echo unknown)"
        exit 0
        ;;
    # OWNER: also undoes everything when the heartbeats stop.
    lock)
        trap '' HUP PIPE
        (umask 077 && mkdir $D) || die "locked by $(cat $D/owner)"
        echo "$*" >$D/owner
        mkdir -m 700 $D/run $D/node
        snapshot before
        now >$D/beat
        while sleep 5; do
            [ "$(cat $D/owner)" = "$*" ] || exit
            [ $(($(now) - $(cat $D/beat))) -lt 150 ] || clean "$*"
        done >/dev/null 2>&1 </dev/null &
        ;;
    beat) now >$D/beat.new && mv $D/beat.new $D/beat ;;
    clean) clean "$*" ;;
    settle) settle ;;
    # new|old OPTIONS...
    start)
        stop
        bin=$D/ermine-$1
        name=lab-$1
        shift
        echo "--- $bin $*" >>$D/log
        (
            trap '' HUP
            export RUNTIME_DIRECTORY=$D/run
            exec "$bin" up --hostname "$name" --server "$(cat $D/server)" --ca-file $D/ca.crt \
                --auth-key-file "$D/key-${name#lab-}" --state "$D/node/$name.json" --socket $D/run/sock --no-port-mapping "$@"
        ) >>$D/log 2>&1 </dev/null &
        echo $! >$D/pid
        ;;
    stop) stop ;;
    kill) ours && kill -KILL "$pid" ;;
    status) "$D/ermine-new" status --socket $D/run/sock "$@" ;;
    log) tail -n 25 $D/log ;;
    # Keeps all traffic but that of the tests off the tunnel, also this connection.
    guard)
        for family in "-4 100.64.0.0/10 198.18.0.0/15" "-6 fd7a:115c:a1e0::/48 2001:db8::/32"; do
            # shellcheck disable=SC2086 # Family, tailnet, internet of the tests.
            set -- $family
            for rule in "pref 90 to $2 goto 92" "pref 91 not to $3 lookup main" "pref 92 nop"; do
                undo "ip $1 rule del $rule"
                # shellcheck disable=SC2086 # Words of the rule.
                ip $1 rule add $rule || [ "$1" = -6 ] || die "no policy routing"
            done
        done
        ;;
    # HOST TUNNEL_ID: a tunnel to HOST in the Home segment; prints a free address there.
    lan)
        gateway=$(ndmc -c 'show interface Bridge0' </dev/null | sed -n 's/^ *address: \([0-9.]*\)$/\1/p' | head -n 1)
        prefix=$(ip -4 -o addr | sed -n "s|.* $gateway/\([0-9]*\) .*|\1|p")
        [ "${prefix:-32}" -le 24 ] || die "the Home segment is smaller than /24"
        n=0
        while ndmc -c 'show running-config' </dev/null | grep -qx "interface EoIP$n"; do n=$((n + 1)); done
        undo_ndm "no interface EoIP$n"
        ndm "interface EoIP$n"
        ndm "interface EoIP$n tunnel destination $1"
        ndm "interface EoIP$n tunnel eoip id $2"
        ndm "interface EoIP$n up"
        undo_ndm "interface Bridge0 no include EoIP$n"
        ndm "interface Bridge0 include EoIP$n"
        for last in 250 249 248 247 246 245 244 243 none; do
            address=${gateway%.*}.$last
            [ "$address" = "$gateway" ] || ping -c 1 -W 1 "$address" >/dev/null 2>&1 || break
        done
        [ "$last" != none ] || die "no free address in the Home segment"
        echo "$gateway $address/$prefix"
        ;;
    # MAC A|B OPKGTUN: a policy with only this connection
    policy)
        if [ "$2" = A ]; then
            undo_ndm "no known host $1"
            ndm "known host ermine-lab $1"
        fi
        undo_ndm "no ip policy ErmineLab$2"
        ndm "ip policy ErmineLab$2"
        ndm "ip policy ErmineLab$2 permit global $3"
        if [ "$2" = A ]; then
            undo_ndm "no ip hotspot host $1 policy"
            ndm "ip hotspot host $1 policy ErmineLabA"
        fi
        ;;
    # MAC A|B
    move) ndm "ip hotspot host $1 policy ErmineLab$2" ;;
    # COUNT: ndm rebuilds its firewall for each change of a policy
    rebuild)
        undo_ndm "no ip policy ErmineLabC"
        i=0
        while [ $i -lt "$1" ]; do
            ndm "ip policy ErmineLabC"
            ndm "no ip policy ErmineLabC"
            i=$((i + 1))
        done
        ;;
    hooked) for t in iptables ip6tables; do $t -S | grep -q -- '-j ERMINE' || exit 1; done ;;
    install)
        if [ ! -e $D/package ]; then
            [ -d /opt/var/lib ] || : >$D/made-lib
            : >$D/package
        fi
        opkg install "$D/$1"
        ;;
    configure)
        cp $D/ca.crt /opt/var/lib/ermine/ca.crt
        sed -i -e "s|^SERVER=.*|SERVER=$(cat $D/server)|" -e 's|^HOSTNAME=.*|HOSTNAME=lab-package|' \
            -e 's|^ERMINE_ARGS=.*|ERMINE_ARGS="--ca-file /opt/var/lib/ermine/ca.crt --no-port-mapping"|' $CONF
        $INIT login --auth-key-file $D/key-package && sed -i 's|^ENABLED=.*|ENABLED=yes|' $CONF && $INIT start
        ;;
    # VERSION: the package runs, in this version, and reaches an exit node
    running) $ERMINE status | grep -qF "$1 " && $ERMINE ping -c 1 exit-a | grep -q '^pong' ;;
    # Its network helper ends after it.
    halt) $INIT stop && ! iptables -S | grep -q ERMINE && ! pidof ermine ;;
    remove) opkg remove ermine && [ ! -e $ERMINE ] && [ ! -e $INIT ] ;;
    version) "$D/ermine-$1" --version ;;
    *) die "no such command: $command" ;;
esac
