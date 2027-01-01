#!/bin/bash
# jt-yara 1.2 - Wazuh active response: scan the file a FIM alert names with YARA-X.
#
# Triggered by the FIM rules listed in the manager's <active-response> for jt-yara.
# Only web / application / temporary paths are scanned: the built-in ones below plus
# the path prefixes in /var/ossec/etc/yara/scan-paths.local (one per line, compared
# literally). Everything else FIM reports (package upgrades under /usr, /etc ...) is
# ignored here. Results go to active-responses.log as "wazuh-yara: <level> - ..." lines,
# which the agent already sends to the manager (decoder jt-yara).
#
# Wazuh runs one active response at a time and the agent waits for it: while a script runs,
# the agent cannot take the next message. So this script only writes the file's name to a
# queue and returns. One worker in the background scans everything in the queue together,
# which loads the rules once instead of once per file.
# A change of owner, permissions or time alone is not scanned: the contents are the same.
# (Restarting Zimbra's mailboxd resets the owner of 5,000 files each time.)
#
# Installed by jt-yara-install.sh:
#   /usr/local/bin/yr                    YARA-X CLI
#   /var/ossec/etc/yara/rules.yarc       compiled rules (yr compile)
#   /var/ossec/active-response/bin/jt-yara.sh
# Counters for the daily status line (jt-yara-status.sh): /var/ossec/var/jt-yara.stats

LOG=/var/ossec/logs/active-responses.log
YR=/usr/local/bin/yr
RULES=/var/ossec/etc/yara/rules.yarc
LOCAL_PATHS=/var/ossec/etc/yara/scan-paths.local
STATS=/var/ossec/var/jt-yara.stats
LOCK=/var/run/jt-yara.lock
QUEUE=/var/ossec/var/jt-yara.queue   # one file per path to scan, named after the path's hash
MAX_QUEUE=20000       # more waiting than this: the newest are not taken, and the status line counts an error
BATCH=500             # files per scan
MARKER='JT-WAZUH-YARA-TEST-7f3a9c'     # matches the test rule every installation compiles in
MAX_BYTES=104857600   # files above 100 MB are not scanned
SCAN_PATHS='^(/var/www/|/srv/www/|/usr/share/nginx/html/|/usr/local/lib/z-push/|/usr/share/z-push/|/opt/zimbra/(jetty_base/webapps|lib/ext|zimlets-deployed)/|/tmp/|/var/tmp/|/dev/shm/)'

log() { echo "wazuh-yara: $1 - $2" >> "$LOG"; }

# bump <scans> <errors> <hits>: add to the counters the status line reports and resets
bump() {
    (
        flock -w 10 8 || exit 0
        n_scans=0 n_errors=0 n_hits=0          # own names: the caller's variables must not leak in
        [ -s "$STATS" ] && read -r n_scans n_errors n_hits < "$STATS"
        echo "$(( ${n_scans:-0} + $1 )) $(( ${n_errors:-0} + $2 )) $(( ${n_hits:-0} + $3 ))" > "$STATS"
    ) 8>>"$STATS.lock"
}

in_scope() {
    [[ "$1" =~ $SCAN_PATHS ]] && return 0
    [ -r "$LOCAL_PATHS" ] || return 1
    local p
    while IFS= read -r p; do
        case "$p" in /*/) [[ "$1" == "$p"* ]] && return 0 ;; esac
    done < "$LOCAL_PATHS"
    return 1
}

# scan_batch <queue entries...>: scans the files they name; entries of files still growing stay.
# Fails when nothing could be scanned or reported: the names then stay for the next worker.
scan_batch() {
    local work entry file size n full=''
    declare -A before=()
    local -a ready=() running=()
    for entry in "$@"; do
        IFS= read -r -d '' file < "$entry"
        size=$(stat -L -c %s -- "$file" 2>/dev/null) && before[$entry]=$size || rm -f "$entry"
    done
    sleep 1                                     # an upload may still be growing
    work=$(mktemp -d /var/ossec/tmp/jt-yara.XXXXXX 2>/dev/null || mktemp -d)    # not in /tmp: FIM may watch it
    [ -n "$work" ] && : > "$work/out" && : > "$work/list" || { bump 0 1 0; [ -n "$work" ] && rm -rf "$work"; return 1; }
    for entry in "${!before[@]}"; do
        IFS= read -r -d '' file < "$entry"
        size=$(stat -L -c %s -- "$file" 2>/dev/null) || { rm -f "$entry"; continue; }
        if [ "$size" != "${before[$entry]}" ] && [ -z "$(find "$entry" -mmin +0)" ]; then
            continue                            # for a minute at most, then it is scanned as it is
        fi
        # moved aside, not deleted: a change from now on is queued again, and a worker that
        # is killed in the middle leaves the names for the next one
        n="$QUEUE/.run.${entry##*/}"
        mv -f "$entry" "$n"; running+=("$n")
        [ -f "$file" ] && [ "$size" -le "$MAX_BYTES" ] || continue
        ready+=("$file")
    done
    for file in "${ready[@]}"; do
        if [[ "$file" == *[[:cntrl:]]* ]]; then
            log ERROR "file name with control characters: $(escaped "$file")"
            scan_one "$work" "$file" || full=1  # a name with a newline cannot stand in a list
        else
            printf '%s\n' "$file" >> "$work/list" || full=1
        fi
    done
    if [ -z "$full" ] && [ -s "$work/list" ]; then
        # yr gives up on the rest of a list at a name it cannot read, and still ends with 0. The
        # last name is therefore a file that must match: without that match the list was not
        # finished, and every file is scanned on its own.
        printf '%s\n' "$MARKER" > "$work/end" && { cat "$work/list" && printf '%s\n' "$work/end"; } > "$work/all" || full=1
        if [ -n "$full" ]; then :
        elif ! run_scan 1800 --scan-list "$work/all" >> "$work/out" 2>/dev/null ||
           ! grep -F "\"path\":\"$work/end\"" "$work/out" | grep -q '"JT_Wazuh_YARA_Test"'; then
            while IFS= read -r file; do scan_one "$work" "$file" || { full=1; break; }; done < "$work/list"
        fi
    fi
    # a full disk cuts the lists and results short without a word: then nothing of this batch counts
    head -c 65536 /dev/zero > "$work/room" || full=1
    if [ -n "$full" ] || ! n=$(report "$work/out" "${ready[@]}" 2>/dev/null); then    # or the log cannot be written
        bump 0 1 0
        rm -rf "$work"
        return 1
    fi
    [ ${#ready[@]} -gt 0 ] && bump ${#ready[@]} 0 "${n:-0}"
    [ ${#running[@]} -gt 0 ] && rm -f "${running[@]}"
    rm -rf "$work"
    return 0
}

# scan_one <work dir> <file>: fails only when the result cannot be written. A file that is gone by now is no failure.
scan_one() {
    local why
    printf '\n' >> "$1/out" || return 1         # ends a line that was cut short
    why=$(run_scan 300 "$2" 2>&1 >> "$1/out") && return 0
    case "$why" in *"failed printing to stdout"*|*"No space left"*) return 1 ;; esac
    [ ! -e "$2" ] || log_failed "$why" "$(escaped "$2")"
    return 0
}

escaped() { printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read())[1:-1])'; }
log_failed() { log ERROR "yr failed on $2: $(printf '%s' "${1:0:300}" | tr -d '\000-\037')"; bump 0 1 0; }

# run_scan <seconds> [--scan-list] <target>
run_scan() {
    local limit=$1; shift
    local -a opt=()
    [ "$1" = --scan-list ] && { opt=(--scan-list); shift; }
    nice -n 19 ionice -c3 timeout "$limit" "$YR" scan -o ndjson -p 1 "${opt[@]}" -C "$RULES" "$1"
}

# A file or directory name can hold a newline. yr's text output prints it as
# is, so a name such as "x<newline>Webshell /var/www/html/index.php" made the
# first version write a forged "Scan result" line, and the quarantine then moved
# the real index.php. Results are read from yr's JSON output and kept only when
# their path is exactly a file of this batch, and a path is written to the log
# escaped, never raw. Prints the number of matches.
report() {
    local out=$1; shift
    printf '%s\0' "$@" | python3 -c '
import json, re, sys
wanted = set(sys.stdin.buffer.read().decode("utf-8", "surrogateescape").split("\0")[:-1])
seen, log = set(), open(sys.argv[2], "a", encoding="utf-8")
for line in open(sys.argv[1], encoding="utf-8", errors="surrogateescape"):
    try:
        rec = json.loads(line)
    except ValueError:
        continue
    if rec.get("path") not in wanted:
        continue
    for rule in rec.get("rules") or []:
        name = str(rule.get("identifier", ""))
        if re.fullmatch(r"[A-Za-z0-9_]{1,128}", name) and (name, rec["path"]) not in seen:
            seen.add((name, rec["path"]))
            log.write("wazuh-yara: INFO - Scan result: %s %s\n" % (name, json.dumps(rec["path"])[1:-1]))
log.close()                     # a full disk is an error here
print(len(seen))' "$out" "$LOG"
}

# The worker: takes the oldest entries until the queue is empty. Only one runs.
worker() {
    local entry
    local -a entries
    exec 9>"$LOCK"
    while :; do
        flock -n 9 || return 0                  # the running worker takes the new entry too
        rm -rf /var/ossec/tmp/jt-yara.??????    # of a worker that was killed, and the names it had taken
        for entry in "$QUEUE"/.run.*; do
            [ -e "$entry" ] && mv -f "$entry" "$QUEUE/${entry##*/.run.}"
        done
        while :; do
            mapfile -t entries < <(find "$QUEUE" -maxdepth 1 -type f -name '[0-9a-f]*' -printf '%T@ %p\n' | sort -n | head -n "$BATCH" | cut -d' ' -f2-)     # names are hashes
            [ ${#entries[@]} -gt 0 ] || break
            scan_batch "${entries[@]}" || return 1      # not again at once: the next alert or status line starts a worker
        done
        flock -u 9
        # an entry written between the last look and the unlock would wait for the next alert
        [ -n "$(find "$QUEUE" -maxdepth 1 -type f -name '[0-9a-f]*' -print -quit)" ] || return 0
    done
}

if [ "${1:-}" = --worker ]; then
    worker
    exit 0
fi

read -r INPUT
# The path, or nothing when this alert needs no scan
FILE=$(printf '%s' "$INPUT" | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    s = d["parameters"]["alert"]["syscheck"]
    changed = s.get("changed_attributes")
    hashed = any(s.get(k) for k in ("sha256_after", "sha1_after", "md5_after"))     # else nobody knows whether it changed
    same = s.get("event") == "modified" and hashed and isinstance(changed, list) and changed and not {"size", "md5", "sha1", "sha256"} & set(changed)
    if d.get("command") == "add" and not same:
        print(s["path"], end="")
except Exception:
    pass' 2>/dev/null; echo x)
FILE=${FILE%x}

[ -n "$FILE" ] || exit 0
in_scope "$FILE" || exit 0
[ -f "$FILE" ] || exit 0
if [ ! -x "$YR" ] || [ ! -r "$RULES" ]; then
    log ERROR "yr or compiled rules missing, cannot scan $(escaped "$FILE")"
    bump 0 1 0
    exit 0
fi

mkdir -p -m 0700 "$QUEUE" 2>/dev/null
ENTRY="$QUEUE/$(printf '%s' "$FILE" | sha256sum | cut -c1-64)"
if [ ! -e "$ENTRY" ]; then                      # waiting already: one scan is enough
    if [ "$(find "$QUEUE" -maxdepth 1 -type f | wc -l)" -ge "$MAX_QUEUE" ]; then
        log ERROR "scan queue full, skipped $(escaped "$FILE")"
        bump 0 1 0
        exit 0
    fi
    if ! { printf '%s\0' "$FILE" > "$QUEUE/.new.$$" && mv -f "$QUEUE/.new.$$" "$ENTRY"; } 2>/dev/null; then
        rm -f "$QUEUE/.new.$$"
        log ERROR "cannot write the scan queue, skipped $(escaped "$FILE")"
        bump 0 1 0
        exit 0
    fi
fi
# its own session and no open pipe: the agent waits until the script's output is closed
if command -v setsid >/dev/null; then
    setsid "$0" --worker </dev/null >/dev/null 2>&1 9>&- &
else
    nohup "$0" --worker </dev/null >/dev/null 2>&1 9>&- &
fi
exit 0
