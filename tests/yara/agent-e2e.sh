#!/bin/bash
# jt-yara agent scripts, end to end, inside a throwaway Debian container (run by
# tests/test_pack_yara.py): install, status line, a match, quarantine, the site's own scan
# paths, a file name with a newline, the counters, and an install that must refuse.
# /pack holds packs/jt-yara/agent, /yr the YARA-X CLI. Prints PASS/FAIL lines.
set -u
fail=0
ok()  { echo "PASS $1"; }
bad() { echo "FAIL $1"; fail=1; }
LOG=/var/ossec/logs/active-responses.log

groupadd -r wazuh 2>/dev/null
mkdir -p /var/ossec/active-response/bin /var/ossec/etc /var/ossec/logs /var/ossec/var /var/ossec/tmp /var/ossec/etc/shared /etc/cron.d
touch $LOG
cp /pack/* /var/ossec/etc/shared/
mv /var/ossec/etc/shared/agent.conf /tmp/group-agent.conf     # first as a host outside the group
# a harmless rule standing in for YARA-Forge: it matches only a marker string
cat > /tmp/rules.yar <<'R'
rule JT_E2E_Fake_Webshell {
  strings:
    $m = "JT-E2E-FAKE-WEBSHELL-4c1d"
  condition:
    $m
}
R

# 1. install refuses without yr, then installs
bash /var/ossec/etc/shared/jt-yara-install.sh --rules /tmp/rules.yar >/tmp/o 2>&1 && bad "install without yr must fail" || ok "install without yr refused"
bash /var/ossec/etc/shared/jt-yara-install.sh --yr /yr --rules /tmp/rules.yar --rules-name e2e-rules --scan-path /srv/app/ >/tmp/o 2>&1 \
    && ok "install" || { bad "install"; cat /tmp/o; }
grep -q 'restart the agent' /tmp/o && ok "first install asks for an agent restart" || bad "restart note"
grep -q 'does not read /var/ossec/logs/active-responses.log' /tmp/o && ok "warns when the agent does not read active-responses.log" || bad "collection warning"
[ -x /usr/local/bin/yr ] && [ -r /var/ossec/etc/yara/rules.yarc ] && [ -x /var/ossec/active-response/bin/jt-yara.sh ] \
    && [ -x /var/ossec/active-response/bin/jt-yara-quarantine.sh ] && [ -f /etc/cron.d/jt-yara-status ] && ok "files in place" || bad "files in place"
[ "$(stat -c %G /var/ossec/active-response/bin/jt-yara.sh)" = wazuh ] && ok "scripts owned by group wazuh" || bad "group"
tail -1 $LOG | grep -Eq '^wazuh-yara: STATUS - state=ok yr=1\.[0-9.]+ rules=[0-9a-f]{12} rules_name=e2e-rules rules_age=0 scans=0 errors=0 hits=0 quarantine=yes problem=-$' \
    && ok "status line after install" || { bad "status line after install"; tail -1 $LOG; }

ar() { printf '{"command":"add","parameters":{"alert":{"syscheck":{"path":%s}}}}\n' "$(printf '%s' "$1" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')" | /var/ossec/active-response/bin/jt-yara.sh; idle; }
# the scan runs in the background: wait until the queue is empty and the worker is gone
idle() { for _ in $(seq 120); do sleep 0.3; [ -z "$(ls /var/ossec/var/jt-yara.queue 2>/dev/null)" ] && flock -n /var/run/jt-yara.lock true && return; done; bad "the worker did not finish"; }
fim() { printf '{"command":"add","parameters":{"alert":{"syscheck":{"path":"%s","event":"modified","changed_attributes":[%s]%s}}}}\n' "$1" "$2" "$3" | /var/ossec/active-response/bin/jt-yara.sh; }
qr() { printf '{"command":"add","parameters":{"alert":{"data":{"yara":{"rule":"%s","file":"%s"}}}}}\n' "$1" "$2" | /var/ossec/active-response/bin/jt-yara-quarantine.sh; }

# 2. a match in a built-in path, then quarantine
mkdir -p /var/www/html
echo 'x JT-E2E-FAKE-WEBSHELL-4c1d x' > /var/www/html/up.php
ar /var/www/html/up.php
tail -1 $LOG | grep -qx 'wazuh-yara: INFO - Scan result: JT_E2E_Fake_Webshell /var/www/html/up.php' && ok "match reported" || { bad "match"; tail -2 $LOG; }
qr JT_E2E_Fake_Webshell /var/www/html/up.php
[ ! -e /var/www/html/up.php ] && ls /var/ossec/quarantine/*/file >/dev/null 2>&1 && ok "quarantined" || bad "quarantine"
grep -q '^path=/var/www/html/up.php$' /var/ossec/quarantine/*/meta && ok "meta keeps the path" || bad "meta"

# 3. a clean file: no line; the quarantine refuses a file the rule does not match
echo 'clean' > /var/www/html/ok.php
n=$(wc -l < $LOG); ar /var/www/html/ok.php
[ "$(wc -l < $LOG)" = "$n" ] && ok "clean file: no line" || bad "clean file"
qr JT_E2E_Fake_Webshell /var/www/html/ok.php
[ -e /var/www/html/ok.php ] && tail -1 $LOG | grep -q 'does not match it on a rescan' && ok "forged quarantine request refused" || bad "rescan refusal"

# 4. the site's own path from --scan-path, and a path outside every scope
mkdir -p /srv/app /opt/other
echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > /srv/app/a.php; ar /srv/app/a.php
tail -1 $LOG | grep -q 'Scan result: JT_E2E_Fake_Webshell /srv/app/a.php' && ok "scan-paths.local prefix scanned" || bad "local prefix"
echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > /opt/other/a.php; n=$(wc -l < $LOG); ar /opt/other/a.php
[ "$(wc -l < $LOG)" = "$n" ] && ok "path outside the scope ignored" || bad "out of scope"
qr JT_E2E_Fake_Webshell /opt/other/a.php
[ -e /opt/other/a.php ] && ok "quarantine refuses outside the scope" || bad "quarantine scope"
# a name with ".." inside it is still scanned (only a real ../ component is refused)
echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > '/var/www/html/x..php'; ar '/var/www/html/x..php'
tail -1 $LOG | grep -q 'Scan result: JT_E2E_Fake_Webshell /var/www/html/x..php' && ok "a name containing .. is scanned" || bad "dotdot name"

# 5. a file name with a newline: reported escaped, never a forged result line
d=$'/var/www/html/n\nWebshell /var/www/html/index.php'
mkdir -p "$(dirname "$d")"; echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > "$d"; ar "$d"
grep -q 'file name with control characters' $LOG && ok "control character name reported" || bad "control name"
grep -qx 'wazuh-yara: INFO - Scan result: Webshell /var/www/html/index.php' $LOG && bad "forged result line written" || ok "no forged result line"

# 6. the counters reach the next status line, then reset
/usr/local/sbin/jt-yara-status
tail -1 $LOG | grep -Eq 'scans=5 errors=0 hits=4 quarantine=yes problem=-$' && ok "counters in the status line" || { bad "counters"; tail -1 $LOG; }
/usr/local/sbin/jt-yara-status
tail -1 $LOG | grep -q 'scans=0 errors=0 hits=0' && ok "counters reset" || bad "counter reset"

# 6b. a change of owner or permissions alone is not scanned; a change of contents, or one nobody can judge, is
H=',"sha256_after":"aa"'
echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > /var/www/html/attr.php
n=$(wc -l < $LOG); fim /var/www/html/attr.php '"uid","permission","mtime"' "$H"; idle
[ "$(wc -l < $LOG)" = "$n" ] && ok "owner and permissions only: not scanned" || bad "attribute change scanned"
fim /var/www/html/attr.php '"mtime","sha256"' "$H"; idle
tail -1 $LOG | grep -q '/var/www/html/attr.php' && [ "$(wc -l < $LOG)" = "$((n + 1))" ] && ok "changed contents: scanned" || bad "content change"
fim /var/www/html/attr.php '"mtime"' ''; idle
[ "$(wc -l < $LOG)" = "$((n + 2))" ] && ok "no hashes in the alert: scanned" || bad "no hashes"

# 6c. hundreds of files at once: the script returns at once, each file is scanned once, every match is reported
/usr/local/sbin/jt-yara-status; mkdir -p /var/www/html/many; n=$(wc -l < $LOG)
for i in $(seq 300); do echo "clean $i" > "/var/www/html/many/$i.php"; done
echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > '/var/www/html/many/150 "q".php'
t0=$(date +%s%N)
for i in $(seq 300) '150 \"q\"' 1 2 3; do fim "/var/www/html/many/$i.php" '"sha256"' "$H"; done
each=$(( ($(date +%s%N) - t0) / 304000000 ))
idle
[ "$each" -lt 1000 ] && ok "the agent waits under a second per file ($each ms)" || bad "the script holds the agent: $each ms"
[ "$(tail -n +$((n + 1)) $LOG | grep -c 'Scan result')" = 1 ] && grep -qF 'many/150 \"q\".php' $LOG && ok "the one match among 301 files" || { bad "match in a batch"; tail -3 $LOG; }
/usr/local/sbin/jt-yara-status
tail -1 $LOG | grep -Eq 'scans=30[1-4] errors=0 hits=1 ' && ok "every file was counted" || { bad "batch counters"; tail -1 $LOG; }

# 6d. files left in the queue by a restart are scanned at the next status line
printf '/var/www/html/attr.php\0' > /var/ossec/var/jt-yara.queue/$(printf x | sha256sum | cut -c1-64)
n=$(grep -c 'Scan result' $LOG); /usr/local/sbin/jt-yara-status; idle
[ "$(grep -c 'Scan result' $LOG)" = "$((n + 1))" ] && ok "a queue left behind is worked off" || bad "left queue"
/usr/local/sbin/jt-yara-status

# 6e. the same for the names a killed worker had already taken
printf '/var/www/html/attr.php\0' > /var/ossec/var/jt-yara.queue/.run.$(printf x | sha256sum | cut -c1-64)
n=$(grep -c 'Scan result' $LOG); /usr/local/sbin/jt-yara-status; sleep 1; idle
[ "$(grep -c 'Scan result' $LOG)" = "$((n + 1))" ] && ok "names taken by a killed worker are scanned" || bad "killed worker"
[ -z "$(ls -A /var/ossec/var/jt-yara.queue)" ] && ok "the queue is empty afterwards" || { bad "left in the queue"; ls -A /var/ossec/var/jt-yara.queue; }

# 6f. a name yr cannot read stops its list without an error: the files after it are scanned all the same
mkdir -p /var/www/html/utf; n=$(grep -c 'Scan result' $LOG)
b=$(printf '/var/www/html/utf/a\377.php'); echo clean > "$b"
echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > /var/www/html/utf/z.php
i=0; for f in "$b" /var/www/html/utf/z.php; do i=$((i + 1)); printf '%s\0' "$f" > /var/ossec/var/jt-yara.queue/$(printf "u$i" | sha256sum | cut -c1-64); done
/var/ossec/active-response/bin/jt-yara.sh --worker; idle
[ "$(grep -c 'Scan result.*utf/z.php' $LOG)" = 1 ] && ok "a name that is not UTF-8 hides nothing" || { bad "hidden by a bad name"; tail -4 $LOG; }
/usr/local/sbin/jt-yara-status

# 6g. the log cannot be written: the match is not lost, the next worker reports it
n=$(grep -c 'Scan result' $LOG); printf '/var/www/html/attr.php\0' > /var/ossec/var/jt-yara.queue/$(printf v | sha256sum | cut -c1-64)
mv $LOG $LOG.aside; mkdir $LOG
/var/ossec/active-response/bin/jt-yara.sh --worker 2>/dev/null; idle
rmdir $LOG; mv $LOG.aside $LOG
[ -n "$(ls -A /var/ossec/var/jt-yara.queue)" ] && ok "a name stays when its result could not be written" || bad "a result was lost"
/usr/local/sbin/jt-yara-status; sleep 1; idle
[ "$(grep -c 'Scan result' $LOG)" = "$((n + 1))" ] && [ -z "$(ls -A /var/ossec/var/jt-yara.queue)" ] && ok "and is reported by the next worker" || { bad "after the log is back"; tail -3 $LOG; }

# 6g2. the disk fills up after the worker has started (needs --tmpfs /var/ossec/tmp:size=256k): nothing is taken as scanned
if mountpoint -q /var/ossec/tmp; then
    n=$(grep -c 'Scan result' $LOG); q=/var/ossec/var/jt-yara.queue/$(printf w | sha256sum | cut -c1-64)
    for room in 0 1 9 17; do        # so many 4k pages are left
        printf '/var/www/html/attr.php\0' > "$q"
        head -c $(( (64 - room) * 4096 )) /dev/zero > /var/ossec/tmp/filler 2>/dev/null
        /var/ossec/active-response/bin/jt-yara.sh --worker 2>/dev/null; idle
        [ -n "$(ls -A /var/ossec/var/jt-yara.queue)" ] && ok "a full disk keeps the name ($room pages left)" || bad "a full disk lost a name ($room pages left)"
    done
    rm -f /var/ossec/tmp/filler
    # the results cannot be written, and there is room again before they are read
    mv /usr/local/bin/yr /usr/local/bin/yr.real
    printf '#!/bin/bash\nhead -c 300000 /dev/zero > /var/ossec/tmp/filler 2>/dev/null\n/usr/local/bin/yr.real "$@"; rc=$?\nrm -f /var/ossec/tmp/filler; exit $rc\n' > /usr/local/bin/yr; chmod +x /usr/local/bin/yr
    printf '/var/www/html/attr.php\0' > "$q"
    /var/ossec/active-response/bin/jt-yara.sh --worker 2>/dev/null; idle
    { [ -n "$(ls -A /var/ossec/var/jt-yara.queue)" ] || [ "$(grep -c 'Scan result' $LOG)" -gt "$n" ]; } && ok "full only while it scans: kept or reported" || bad "full only while it scans: lost"
    mv /usr/local/bin/yr.real /usr/local/bin/yr
    printf '/var/www/html/attr.php\0' > "$q"; n=$(grep -c 'Scan result' $LOG)
    /usr/local/sbin/jt-yara-status; sleep 1; idle
    [ "$(grep -c 'Scan result' $LOG)" -gt "$n" ] && [ -z "$(ls -A /var/ossec/var/jt-yara.queue)" ] && ok "and it is scanned when there is room" || { bad "after there is room"; tail -3 $LOG; }
fi

# 6h. the queue cannot be written: said in the log, the agent does not wait
mv /var/ossec/var/jt-yara.queue /tmp/queue.aside; : > /var/ossec/var/jt-yara.queue
fim /var/www/html/attr.php '"sha256"' "$H"
tail -1 $LOG | grep -q 'ERROR - cannot write the scan queue, skipped /var/www/html/attr.php' && ok "a queue that cannot be written is reported" || { bad "queue not writable"; tail -2 $LOG; }
rm -f /var/ossec/var/jt-yara.queue; mv /tmp/queue.aside /var/ossec/var/jt-yara.queue
/usr/local/sbin/jt-yara-status

# 7. broken states: rules not matching the self-test, then yr removed
cp /var/ossec/etc/yara/rules.yarc /tmp/good.yarc
/yr compile -o /var/ossec/etc/yara/rules.yarc /tmp/rules.yar >/dev/null 2>&1
/usr/local/sbin/jt-yara-status
tail -1 $LOG | grep -q 'state=broken .*problem=self-test: the compiled rules did not match the test marker' && ok "self-test failure is broken" || { bad "self-test broken"; tail -1 $LOG; }
cp /tmp/good.yarc /var/ossec/etc/yara/rules.yarc
mv /usr/local/bin/yr /tmp/yr.saved; /usr/local/sbin/jt-yara-status
tail -1 $LOG | grep -q 'state=broken yr=- .*problem=yr missing at /usr/local/bin/yr' && ok "missing yr is broken" || { bad "missing yr"; tail -1 $LOG; }
echo 'JT-E2E-FAKE-WEBSHELL-4c1d' > /var/www/html/b.php; ar /var/www/html/b.php
tail -1 $LOG | grep -q 'ERROR - yr or compiled rules missing' && ok "scan without yr logs an error" || bad "scan without yr"
mv /tmp/yr.saved /usr/local/bin/yr
# stale rules
touch -d '40 days ago' /var/ossec/etc/yara/rules.yarc; /usr/local/sbin/jt-yara-status
tail -1 $LOG | grep -q 'state=stale .*rules_age=40 ' && ok "old rules are stale" || { bad "stale"; tail -1 $LOG; }

# 8. scan-only install removes the quarantine; a second install changes nothing else and asks no restart
cp /tmp/group-agent.conf /var/ossec/etc/shared/agent.conf    # now in the group yara
bash /var/ossec/etc/shared/jt-yara-install.sh --no-quarantine >/tmp/o 2>&1 && ok "update to scan only" || { bad "scan-only"; cat /tmp/o; }
grep -q 'does not read' /tmp/o && bad "warned although the group reads the log" || ok "no warning once the group reads the log"
[ ! -e /var/ossec/active-response/bin/jt-yara-quarantine.sh ] && ok "quarantine removed" || bad "quarantine still there"
grep -q 'restart the agent' /tmp/o && bad "an update asked for a restart" || ok "an update needs no restart"
tail -1 $LOG | grep -q 'quarantine=no' && ok "status says quarantine=no" || bad "quarantine=no"
bash /var/ossec/etc/shared/jt-yara-install.sh --scan-path 'relative/' >/tmp/o 2>&1 && bad "bad --scan-path accepted" || ok "bad --scan-path refused"
grep -c '^/srv/app/$' /var/ossec/etc/yara/scan-paths.local | grep -qx 1 && ok "scan path kept once" || bad "scan path duplicated"

# 9. weekly rules update (offline: --zip), keeps the old rules when the new ones are bad
[ -f /etc/cron.d/jt-yara-update ] && ok "weekly update scheduled" || bad "update schedule"
mkdir -p /tmp/z/packages/core
{ cat /tmp/rules.yar; printf 'rule JT_E2E_Second {\n  strings:\n    $m = "JT-E2E-SECOND-77aa"\n  condition:\n    $m\n}\n'; } > /tmp/z/packages/core/yara-rules-core.yar
(cd /tmp/z && python3 -c 'import zipfile;z=zipfile.ZipFile("/tmp/good.zip","w");z.write("packages/core/yara-rules-core.yar")')
before=$(sha256sum /var/ossec/etc/yara/rules.yarc | cut -c1-12)
/usr/local/sbin/jt-yara-update --zip /tmp/good.zip --tag 20991231 >/tmp/o 2>&1 && ok "update from a zip" || { bad "update"; cat /tmp/o; }
grep -q 'UPDATE - rules yara-forge-core-20991231 installed (2 rules, was e2e-rules)' $LOG && ok "update line" || { bad "update line"; tail -3 $LOG; }
[ "$(cat /var/ossec/etc/yara/rules.name)" = yara-forge-core-20991231 ] && ok "rules.name updated" || bad "rules.name"
[ "$(sha256sum /var/ossec/etc/yara/rules.yarc | cut -c1-12)" != "$before" ] && ok "compiled rules replaced" || bad "rules not replaced"
echo 'JT-E2E-SECOND-77aa' > /var/www/html/second.php; ar /var/www/html/second.php
tail -1 $LOG | grep -q 'Scan result: JT_E2E_Second' && ok "the new rules scan" || { bad "new rules"; tail -1 $LOG; }
tail -2 $LOG | grep -q 'STATUS - state=ok .*rules_name=yara-forge-core-20991231 rules_age=0' && ok "status after update" || bad "status after update"
# a release that does not compile: error line, previous rules kept
echo 'rule broken {' > /tmp/z/packages/core/yara-rules-core.yar
(cd /tmp/z && python3 -c 'import zipfile;z=zipfile.ZipFile("/tmp/bad.zip","w");z.write("packages/core/yara-rules-core.yar")')
keep=$(sha256sum /var/ossec/etc/yara/rules.yarc | cut -c1-12)
/usr/local/sbin/jt-yara-update --zip /tmp/bad.zip --tag 20991232 >/dev/null 2>&1 && bad "a broken release installed" || ok "a broken release refused"
tail -1 $LOG | grep -q 'ERROR - rules update failed: yara-forge-core-20991232 does not compile' && ok "update failure logged" || { bad "failure line"; tail -1 $LOG; }
[ "$(sha256sum /var/ossec/etc/yara/rules.yarc | cut -c1-12)" = "$keep" ] && [ "$(cat /var/ossec/etc/yara/rules.name)" = yara-forge-core-20991231 ] && ok "previous rules kept" || bad "previous rules lost"
# a zip without the rule file
python3 -c 'import zipfile;z=zipfile.ZipFile("/tmp/empty.zip","w");z.writestr("README","x")'
/usr/local/sbin/jt-yara-update --zip /tmp/empty.zip >/dev/null 2>&1 && bad "an empty zip accepted" || ok "a zip without rules refused"
bash /var/ossec/etc/shared/jt-yara-install.sh --no-auto-update --no-quarantine >/dev/null 2>&1
[ ! -f /etc/cron.d/jt-yara-update ] && ok "--no-auto-update removes the schedule" || bad "no-auto-update"

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
