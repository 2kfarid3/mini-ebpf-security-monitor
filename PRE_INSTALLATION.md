# Pre-Installation Notes

Before running this project, prepare a Linux environment with BCC support.

## 1. Update Package Information

```bash
sudo apt update
```

Meaning:

```text
Ask Ubuntu for the latest list of available packages and versions.
```

This does not install the monitor and does not upgrade your whole system. It only refreshes package information.

## 2. Install BCC, Python BCC Bindings, And Kernel Headers

```bash
sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

This installs three important things.

## `bpfcc-tools`

This package installs ready-made BCC/eBPF tracing tools.

Example tools:

```text
execsnoop-bpfcc
opensnoop-bpfcc
tcpconnect-bpfcc
```

These are useful for learning and checking whether BCC works on your system.

## `python3-bpfcc`

This package lets Python use BCC.

Our `monitor.py` needs this line:

```python
from bcc import BPF
```

If this package is missing, Python may show:

```text
ModuleNotFoundError: No module named 'bcc'
```

## `linux-headers-$(uname -r)`

`uname -r` prints your current Linux kernel version.

Example:

```bash
uname -r
```

Possible output:

```text
6.8.0-35-generic
```

So this:

```bash
linux-headers-$(uname -r)
```

becomes something like:

```text
linux-headers-6.8.0-35-generic
```

Linux headers help BCC compile eBPF C code that uses Linux kernel types and structures.

## Why Root Permission Is Needed

You run the monitor with:

```bash
sudo python3 monitor.py
```

because loading an eBPF program into the Linux kernel requires elevated privileges.

## Mental Model

```text
Python monitor
    uses BCC
        compiles ebpf_program.c
            loads eBPF bytecode into Linux kernel
                receives process execution events
```

## Recommended First Test

After installing packages, run:

```bash
sudo execsnoop-bpfcc
```

Then open another terminal and run:

```bash
ls
whoami
python3 --version
```

If `execsnoop-bpfcc` shows process execution events, your BCC setup is probably working.
