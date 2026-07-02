#!/usr/bin/env python3
"""
Mini eBPF Security Monitor

User-space controller for the eBPF program.

Run on Linux with BCC installed:
    sudo python3 monitor.py
"""

from bcc import BPF
import argparse
import ctypes as ct
from datetime import datetime
import json
from pathlib import Path
import pwd


TASK_COMM_LEN = 16
FILENAME_LEN = 256
EBPF_SOURCE = Path(__file__).with_name("ebpf_program.c")
DEFAULT_RULES = Path(__file__).with_name("rules.json")
DEFAULT_LOG_FILE = Path(__file__).with_name("logs").joinpath("security_monitor.log")


class Event(ct.Structure):
    _fields_ = [
        ("pid", ct.c_uint32),
        ("ppid", ct.c_uint32),
        ("uid", ct.c_uint32),
        ("comm", ct.c_char * TASK_COMM_LEN),
        ("parent_comm", ct.c_char * TASK_COMM_LEN),
        ("filename", ct.c_char * FILENAME_LEN),
    ]


def decode_bytes(value: bytes) -> str:
    return value.split(b"\x00", 1)[0].decode("utf-8", "replace")


def username_from_uid(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def command_from_path(filename: str, fallback: str) -> str:
    if not filename:
        return fallback
    return Path(filename).name or filename


def normalize_command(value: str) -> str:
    return Path(value).name.lower()


def load_rules(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as rules_file:
        return json.load(rules_file)


def command_matches(command: str, candidates) -> bool:
    normalized_command = normalize_command(command)
    normalized_candidates = {normalize_command(candidate) for candidate in candidates}
    return normalized_command in normalized_candidates


def parent_child_matches(parent: str, child: str, rule: dict) -> bool:
    return command_matches(parent, rule.get("parents", [])) and command_matches(
        child, rule.get("children", [])
    )


def matching_rules(command: str, parent_command: str, rules):
    matches = []

    for rule in rules:
        rule_type = rule.get("type")

        if rule_type == "command" and command_matches(command, rule.get("commands", [])):
            matches.append(rule)

        if rule_type == "parent_child" and parent_child_matches(
            parent_command, command, rule
        ):
            matches.append(rule)

    return matches


def should_log_event(command: str, config: dict, matches, show_all: bool) -> bool:
    if show_all or matches:
        return True

    settings = config.get("settings", {})
    if settings.get("log_all_events", False):
        return True

    return command_matches(command, config.get("watch_commands", []))


def format_event(event_data: dict, matches) -> str:
    if matches:
        highest_severity = matches[0].get("severity", "INFO")
        rule_names = ", ".join(rule.get("name", "Unnamed rule") for rule in matches)
    else:
        highest_severity = "INFO"
        rule_names = "No rule matched"

    return (
        f"[{highest_severity}] "
        f"Time: {event_data['time']} | "
        f"User: {event_data['user']} | "
        f"PID: {event_data['pid']} | "
        f"PPID: {event_data['ppid']} | "
        f"Command: {event_data['command']} | "
        f"Path: {event_data['path']} | "
        f"Parent Process: {event_data['parent_process']} | "
        f"Rule: {rule_names}"
    )


def append_log(log_file: Path, line: str):
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open("a", encoding="utf-8") as output:
        output.write(line + "\n")


def create_event_handler(config: dict, log_file: Path, show_all: bool):
    rules = config.get("rules", [])

    def handle_event(cpu, data, size):
        event = ct.cast(data, ct.POINTER(Event)).contents

        current_time = datetime.now().strftime("%H:%M:%S")
        username = username_from_uid(event.uid)
        previous_process_name = decode_bytes(event.comm)
        parent_command = decode_bytes(event.parent_comm)
        filename = decode_bytes(event.filename)
        command = command_from_path(filename, previous_process_name)

        matches = matching_rules(command, parent_command, rules)
        if not should_log_event(command, config, matches, show_all):
            return

        event_data = {
            "time": current_time,
            "user": username,
            "pid": event.pid,
            "ppid": event.ppid,
            "command": command,
            "path": filename,
            "parent_process": parent_command,
        }
        output_line = format_event(event_data, matches)

        # 1. Always save every event to log file
        append_log(log_file, output_line)

        # 2. Print only interesting events to terminal
        if should_log_event(command, config, matches, show_all):
         print(output_line, flush=True)

    return handle_event


def parse_args():
    parser = argparse.ArgumentParser(description="Mini eBPF process execution monitor")
    parser.add_argument(
        "--rules",
        default=str(DEFAULT_RULES),
        help="Path to rules JSON file",
    )
    parser.add_argument(
        "--log-file",
        default=str(DEFAULT_LOG_FILE),
        help="Path to output log file",
    )
    parser.add_argument(
        "--show-all",
        action="store_true",
        help="Print and log every process execution event",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    rules_path = Path(args.rules)
    log_file = Path(args.log_file)

    if not EBPF_SOURCE.exists():
        raise FileNotFoundError(f"Cannot find {EBPF_SOURCE}")
    if not rules_path.exists():
        raise FileNotFoundError(f"Cannot find rules file {rules_path}")

    config = load_rules(rules_path)

    print(f"Loading eBPF program from {EBPF_SOURCE.name} into the Linux kernel...")
    bpf = BPF(src_file=str(EBPF_SOURCE))

    print("Monitoring process execution. Press Ctrl+C to stop.")
    print(f"Rules file: {rules_path}")
    print(f"Log file: {log_file}")
    print(
        "Open another terminal and run commands like `ls`, `bash`, "
        "`python3 --version`, `nc`, or `sudo whoami`.\n"
    )

    bpf["events"].open_perf_buffer(
        create_event_handler(config, log_file, args.show_all)
    )

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\nStopped monitoring.")


if __name__ == "__main__":
    main()
