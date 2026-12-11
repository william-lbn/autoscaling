# The build installs these functions only in the fixed Compact launchers.
compact_sample() {
    phase=$1
    label=$2
    marker=/run/neon-dsga/compact-sample-$label-$phase
    [ ! -e "$marker" ] || return 0
    : > "$marker" || return 0
    IFS= read -r membership < /proc/self/cgroup || membership=unknown
    # 全部使用 shell 内建读取，fork 失败时仍可记录调用者的继承上限。
    if [ -r /proc/sys/kernel/neonvm_task_limit ]; then
        read -r global_tasks < /proc/sys/kernel/neonvm_task_limit || global_tasks=na
        read -r occupied < /proc/sys/kernel/neonvm_task_slots || occupied=na
        read -r denied < /proc/sys/kernel/neonvm_task_denials || denied=na
        read -r pid_max < /proc/sys/kernel/pid_max || pid_max=na
        read -r threads_max < /proc/sys/kernel/threads-max || threads_max=na
        nproc_soft=na nproc_hard=na
        while read -r name kind soft hard unit; do
            if [ "$name $kind" = 'Max processes' ]; then
                nproc_soft=$soft nproc_hard=$hard
                break
            fi
        done < /proc/self/limits
        printf 'compact-task-budget role=%s phase=%s pid=%s task=%s task_limit=%s task_slots=%s task_denials=%s pid_max=%s threads_max=%s nproc_soft=%s nproc_hard=%s\n' "$label" "$phase" "$$" "$membership" "$global_tasks" "$occupied" "$denied" "$pid_max" "$threads_max" "$nproc_soft" "$nproc_hard" >&2
    fi
    for group in / /neon-system /neon-postgres /neon-postgres/private /neon-postgres/arrays; do
        dir=/sys/fs/cgroup$group
        [ -d "$dir" ] || continue
        current=na peak=na limit=na pids=na oom=na killed=na
        if [ -r "$dir/memory.current" ]; then read -r current < "$dir/memory.current" || current=na; fi
        if [ -r "$dir/memory.peak" ]; then read -r peak < "$dir/memory.peak" || peak=na; fi
        if [ -r "$dir/memory.max" ]; then read -r limit < "$dir/memory.max" || limit=na; fi
        if [ -r "$dir/pids.current" ]; then read -r pids < "$dir/pids.current" || pids=na; fi
        if [ -r /proc/sys/kernel/neonvm_task_limit ]; then
            pids_max=na pids_hits=na local_hits=na
            if [ -r "$dir/pids.max" ]; then read -r pids_max < "$dir/pids.max" || pids_max=na; fi
            if [ -r "$dir/pids.events" ]; then
                while read -r key count; do [ "$key" != max ] || pids_hits=$count; done < "$dir/pids.events"
            fi
            if [ -r "$dir/pids.events.local" ]; then
                while read -r key count; do [ "$key" != max ] || local_hits=$count; done < "$dir/pids.events.local"
            fi
            printf 'compact-task-cgroup role=%s phase=%s group=%s pids_current=%s pids_max=%s pids_events_max=%s pids_events_local_max=%s\n' "$label" "$phase" "$group" "$pids" "$pids_max" "$pids_hits" "$local_hits" >&2
        fi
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
