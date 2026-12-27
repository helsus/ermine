#!/bin/sh
# shellcheck disable=SC2154 # ndm sets them.
case "$type.$table" in
*.mangle|*.raw) exit 0 ;;
iptables.filter|iptables.nat|ip6tables.filter|ip6tables.nat) n="$type.$table" ;;
*) n=rewrite ;;
esac
[ -O /tmp/ermine-ndm ] && [ ! -h /tmp/ermine-ndm ] || exit 0
true 2>/dev/null >> /tmp/ermine-ndm/"$n"
exit 0
