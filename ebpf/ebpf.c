// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2024 Alessio Greggi

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>       /* most used helpers: SEC, __always_inline, etc */

#define HARPOON_TASK_COMM_LEN 16
#define HARPOON_TS_COMPAT 0x0002

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[HARPOON_TASK_COMM_LEN]);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, struct tracing);
} tracing_status SEC(".maps");

// used to store the data received from the event
struct syscall_data {
	u32 syscall_id;
};

struct tracing {
	u32 depth;
};

// implement strncmp function
// https://sysdig.com/blog/ebpf-offensive-capabilities/
static __always_inline __u64
__bpf_strncmp(const void *x, const void *y, __u64 len) {
	for (int i = 0; i < len; i++) {
		if (((char *)x)[i] != ((char *)y)[i]) {
			return ((char *)x)[i] - ((char *)y)[i];
		}
		else if (((char *)x)[i] == '\0') {
			return 0;
		}
	}
	return 0;
}

// enter_function submit the value 0 to advice 
// the frontend app that the function started its
// execution
SEC("uprobe/enter_function")
int enter_function(struct pt_regs *ctx) {
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct tracing *existing = bpf_map_lookup_elem(&tracing_status, &pid_tgid);
	struct tracing tc = { .depth = existing ? existing->depth + 1 : 1 };
	bpf_map_update_elem(&tracing_status, &pid_tgid, &tc, BPF_ANY);
	bpf_printk("enter function");
	return 0;
}

// exit_function decrements the per-thread nesting depth and deletes the map
// entry once the traced function returns to its outermost caller.
SEC("uprobe/exit_function")
int exit_function(struct pt_regs *ctx) {
	u64 pid_tgid = bpf_get_current_pid_tgid();
	struct tracing *existing = bpf_map_lookup_elem(&tracing_status, &pid_tgid);
	if (!existing) {
		return 0;
	}
	if (existing->depth <= 1) {
		bpf_map_delete_elem(&tracing_status, &pid_tgid);
	} else {
		struct tracing tc = { .depth = existing->depth - 1 };
		bpf_map_update_elem(&tracing_status, &pid_tgid, &tc, BPF_ANY);
	}
	bpf_printk("exit function");
	return 0;
}

// trace_syscall filter out the system calls executed
// in the system and return through a perf buffer the ones
// executed within the function defined by the uprobes.
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_syscall(struct trace_event_raw_sys_enter* args) {
	struct syscall_data data = {};
	struct tracing *tc;
	char comm[HARPOON_TASK_COMM_LEN];
	__u32 key_map_config = 0;
	u64 pid_tgid = bpf_get_current_pid_tgid();

	tc = bpf_map_lookup_elem(&tracing_status, &pid_tgid);
	if (!tc || tc->depth == 0) {
		return 1;
	}

	bpf_get_current_comm(&comm, sizeof(comm));

	// lookup command passed as argument from Go application
	char *input_command = bpf_map_lookup_elem(&config_map, &key_map_config);
	if (!input_command) {
		return 1;
	}

	// skip if the command is not the one we want to trace
	if (__bpf_strncmp(comm, input_command, sizeof(comm)) != 0) {
		return 1;
	}

	// Ignore 32-bit compat syscalls so they cannot collide with x86_64 numbers.
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	u32 ti_status = 0;
	bpf_probe_read_kernel(&ti_status, sizeof(ti_status), &task->thread_info.status);
	if (ti_status & HARPOON_TS_COMPAT) {
		return 0;
	}

	int id = (int)args->id;
	data.syscall_id = id;
	bpf_perf_event_output(args, &events, BPF_F_CURRENT_CPU, &data, sizeof(data));

	//u32 cpu = bpf_get_smp_processor_id();
	//bpf_printk("sending syscall ID: %d, cpu: %d", id, cpu);
	bpf_printk("sending syscall ID: %d", id);
	return 0;
}

/*
	Used to unlock some useful helpers
	More information here:
	https://github.com/nyrahul/ebpf-guide/blob/master/docs/gpl_license_ebpf.rst
*/
char __license[] SEC("license") = "GPL";