#!/bin/sh
d=${0%/*}
d=${d##*/}
[ -O /tmp/ermine-ndm ] && [ ! -h /tmp/ermine-ndm ] || exit 0
true 2>/dev/null >> /tmp/ermine-ndm/"${d%.d}"
exit 0
