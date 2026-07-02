#!/usr/bin/env bash
set -u

echo "Mini eBPF Security Monitor environment check"
echo

echo "Kernel version:"
uname -r
echo

echo "Checking Python 3..."
if command -v python3 >/dev/null 2>&1; then
    python3 --version
else
    echo "Python 3 not found"
fi
echo

echo "Checking BCC Python module..."
if python3 - <<'PY'
from bcc import BPF
print("BCC Python module found")
PY
then
    :
else
    echo "BCC Python module not found. Install python3-bpfcc."
fi
echo

echo "Checking BCC execsnoop tool..."
if command -v execsnoop-bpfcc >/dev/null 2>&1; then
    echo "execsnoop-bpfcc found"
elif command -v execsnoop >/dev/null 2>&1; then
    echo "execsnoop found"
else
    echo "execsnoop tool not found. Install bpfcc-tools."
fi
echo

echo "Checking kernel headers..."
headers_dir="/lib/modules/$(uname -r)/build"
if [ -e "$headers_dir" ]; then
    echo "Kernel headers found at $headers_dir"
else
    echo "Kernel headers not found. Install linux-headers-\$(uname -r)."
fi
echo

echo "If everything above is found, try:"
echo "  sudo python3 monitor.py"
