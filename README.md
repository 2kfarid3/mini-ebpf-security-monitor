# Mini eBPF Security Monitor

This project is a beginner-friendly eBPF security monitor for Linux.

Current version:

- loads an eBPF program with BCC + Python
- monitors process execution through the `execve` syscall
- sends process events from kernel space to user space
- filters selected commands using `rules.json`
- prints and logs time, user, PID, parent PID, command path, parent process, and matched rule

## Project Files

```text
mini-ebpf-security-monitor/
├── ebpf_program.c       # Kernel-side eBPF program
├── monitor.py           # User-space Python loader and event printer
├── rules.json           # Commands and detection rules
├── logs/
│   └── security_monitor.log
├── PRE_INSTALLATION.md  # Setup explanation before running
└── scripts/
    └── check_environment.sh
```

## Important

This project must be run on Linux because eBPF is a Linux kernel technology.

Recommended environment:

- Ubuntu virtual machine
- Ubuntu installed directly
- WSL2 Ubuntu only if eBPF/BCC works correctly on your setup

## Quick Start On Ubuntu

Read the setup explanation first:

```bash
cat PRE_INSTALLATION.md
```

Install dependencies:

```bash
sudo apt update
sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

Check your environment:

```bash
bash scripts/check_environment.sh
```

Run the monitor:

```bash
sudo python3 monitor.py
```

Run with all events visible:

```bash
sudo python3 monitor.py --show-all
```

Use a different rules file or log file:

```bash
sudo python3 monitor.py --rules rules.json --log-file logs/security_monitor.log
```

Open another terminal and test:

```bash
ls
python3 --version
bash
sudo whoami
curl example.com
python3 -c 'import os; os.system("/bin/sh")'
```

Expected output format:

```text
[WARNING] Time: 12:45:10 | User: farid | PID: 2345 | PPID: 1200 | Command: sh | Path: /bin/sh | Parent Process: python3 | Rule: Shell spawned by Python
```

## Current Architecture

```text
monitor.py
    uses BCC
        loads ebpf_program.c
            attaches to syscalls:sys_enter_execve
                sends events through perf buffer
                    monitor.py receives and prints events
```

## Rules

Rules are stored in `rules.json`.

Current rule types:

- `command`: matches when a specific command starts
- `parent_child`: matches when a child command is started by a specific parent command

Current detections:

- `nc` or `ncat` starts: warning
- `sh` is started by Python: warning
- `sudo` starts: privileged command
- `curl` or `ssh` starts: network-related command

## Next Features

- add JSON output
- write test scenarios for the thesis demo
