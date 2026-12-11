# The build installs these functions only in the fixed Compact launchers.
compact_sample() {
    phase=$1
    label=$2
    marker=/run/neon-dsga/compact-sample-$label-$phase
    [ ! -e "$marker" ] || return 0
    : > "$marker" || return 0
    IFS= read -r membership < /proc/self/cgroup || membership=unknown
    for group in / /neon-system /neon-postgres /neon-postgres/private /neon-postgres/arrays; do
        dir=/sys/fs/cgroup$group
        [ -d "$dir" ] || continue
        current=na peak=na limit=na pids=na oom=na killed=na
        if [ -r "$dir/memory.current" ]; then read -r current < "$dir/memory.current" || current=na; fi
        if [ -r "$dir/memory.peak" ]; then read -r peak < "$dir/memory.peak" || peak=na; fi
        if [ -r "$dir/memory.max" ]; then read -r limit < "$dir/memory.max" || limit=na; fi
        if [ -r "$dir/pids.current" ]; then read -r pids < "$dir/pids.current" || pids=na; fi
        if [ -r "$dir/memory.events.local" ]; then
            while read -r key count; do
                case "$key" in oom) oom=$count ;; oom_kill) killed=$count ;; esac
            done < "$dir/memory.events.local"
        fi
        printf 'compact-check role=%s phase=%s task=%s group=%s current=%s peak=%s max=%s pids=%s oom=%s oom_kill=%s\n' "$label" "$phase" "$membership" "$group" "$current" "$peak" "$limit" "$pids" "$oom" "$killed" >&2
    done
}
compact_guard_check() {
    label=$1
    shift
    {
        /neonvm/bin/busybox flock -x 8 || return 1
        compact_sample before "$label"
        status=0
        /neonvm/bin/dsga-resource-guard "$@" 8>&- || status=$?
        if [ "$status" -eq 0 ]; then compact_sample after "$label"; else compact_sample failed "$label"; fi
        return "$status"
    } 8>>/run/neon-dsga/compact-startup-check.lock
}
