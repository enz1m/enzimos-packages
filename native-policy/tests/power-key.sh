#!/usr/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail

source "$(dirname "$0")/../root/usr/lib/enzimos/apply-power-key-policy"
: "${TS_ROOT:?Run this test in a private test session}"
directory="$TS_ROOT/logind.conf.d"
file="$directory/20-enzimos-power-key.conf"
reloads=0

busctl() {
    [[ $* == *' CanSuspend' ]]
    printf '%s\n' "$capability"
}
systemctl() {
    [[ $* == 'reload systemd-logind.service' ]]
    ((reloads+=1))
}

capability='s "yes"'
apply_power_key_policy 3 "$directory"
test ! -e "$file"
test "$reloads" = 0

for chassis in 9 31 32; do
    apply_power_key_policy "$chassis" "$directory"
    test "$(stat -c %a "$file")" = 644
    grep -Fxq 'HandlePowerKey=suspend' "$file"
    grep -Fxq 'HandlePowerKeyLongPress=poweroff' "$file"
done
test "$reloads" = 3

for capability in 's "na"' 's "no"' 's "challenge"'; do
    apply_power_key_policy 9 "$directory"
    test ! -e "$file"
done
test "$reloads" = 4

busctl() { return 1; }
apply_power_key_policy 10 "$directory"
test ! -e "$file"
test "$reloads" = 4
