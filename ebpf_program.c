#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define TASK_COMM_LEN 16
#define FILENAME_LEN 256

struct event_t {
    u32 pid;
    u32 ppid;
    u32 uid;
    /* Process name before execve finishes. Useful for debugging. */
    char comm[TASK_COMM_LEN];
    char parent_comm[TASK_COMM_LEN];
    /* New executable requested by execve, for example /usr/bin/python3. */
    char filename[FILENAME_LEN];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct event_t event = {};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.pid = pid_tgid >> 32;
    event.uid = uid_gid & 0xffffffff;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read_user_str(&event.filename, sizeof(event.filename), args->filename);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event.ppid = task->real_parent->tgid;
    bpf_probe_read_kernel_str(
        &event.parent_comm,
        sizeof(event.parent_comm),
        task->real_parent->comm
    );

    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
