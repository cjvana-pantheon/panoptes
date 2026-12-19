"""Ubuntu 24.04 build and single-use KVM boot helpers. Run only on the Actions host."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess as sp
import uuid
from pathlib import Path

ROOT = Path("/var/lib/panoptes-actions")
IMAGE = ROOT / "images"
SLOT_ROOT = Path("/run/panoptes-actions")
GROUP = "evt-actions"
CHANNEL = "io.panoptes.actions"


def run(*args, **kwargs):
    return sp.run([str(x) for x in args], check=True, **kwargs)


def protected_networks():
    addresses = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/3",
        "::/0",
    ]
    links = json.loads(run("ip", "-j", "address", "show", capture_output=True).stdout)
    for link in links:
        for addr in link["addr_info"]:
            ip = ipaddress.ip_address(addr["local"])
            if ip.version == 4 and ip.is_global:
                addresses.append(f"{ip}/32")
    return " ".join(addresses)


def vm_command(
    *,
    image: Path,
    memory: int,
    cpus: int,
    ttl: int,
    unit: str,
    build_seed: Path | None = None,
    trial_seed: Path | None = None,
) -> list[str]:
    """Only images marked read-only for the runtime group are eligible for real jobs."""
    build = build_seed is not None
    if trial_seed and (build or not unit.startswith("evt-vm-local-")):
        raise ValueError("Test media is restricted to isolated trials")
    if not re.fullmatch(r"evt-vm-[a-z0-9-]{1,42}", unit):
        raise ValueError("Unexpected unit")
    if not 1 <= cpus <= 8 or not 2048 <= memory <= 24576 or not 10 <= ttl <= 86400:
        raise ValueError("Invalid guest resource budget")
    props = [
        "User=" + GROUP if build else "DynamicUser=yes",
        "SupplementaryGroups=kvm " + GROUP,
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateMounts=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "DevicePolicy=closed",
        "DeviceAllow=/dev/kvm rw",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK",
        "IPAddressDeny=" + protected_networks(),
        "IPAccounting=yes",
        "UMask=0077",
        f"MemoryMax={memory + 1024}M",
        "MemorySwapMax=0",
        "TasksMax=192",
        f"RuntimeMaxSec={ttl}",
        "TimeoutStopSec=8",
        "Environment=TMPDIR=/var/tmp",
        "LimitCORE=0",
    ]
    if build:
        props.append(f"ReadWritePaths={image}")
    else:
        props += [
            "InaccessiblePaths=-/run/docker.sock -/run/containerd -/run/user",
            "ProtectProc=invisible",
        ]
    qemu = [
        "/usr/bin/qemu-system-x86_64",
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-machine",
        "q35,accel=kvm,usb=off,hpet=off",
        "-cpu",
        "host",
        "-m",
        str(memory),
        "-smp",
        str(cpus),
        "-device",
        "virtio-rng-pci",
        "-netdev",
        "user,id=net,ipv6=off",
        "-device",
        "virtio-net-pci,netdev=net,mac=52:54:00:a1:b2:c3",
        "-drive",
        f"file={image},if=virtio,format=qcow2,discard=unmap,"
        + ("cache=writeback" if build else "snapshot=on,cache=unsafe"),
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
    ]
    if build:
        qemu += [
            "-drive",
            f"file={build_seed},readonly=on,media=cdrom,format=raw",
            "-serial",
            "stdio",
        ]
    else:
        qemu += [
            "-serial",
            "none",
            "-device",
            "virtio-serial-pci",
            "-chardev",
            "stdio,id=data,signal=off",
            "-device",
            "virtserialport,chardev=data,name=" + CHANNEL,
        ]
    if trial_seed is not None:
        qemu += ["-drive", f"file={trial_seed},readonly=on,media=cdrom,format=raw"]
    return [
        "systemd-run",
        "--wait",
        "--pipe",
        "--quiet",
        "--collect",
        "--unit",
        unit,
        "--service-type=exec",
        *[f"--property={p}" for p in props],
        *qemu,
    ]


def unit_name(tag="vm"):
    return "evt-vm-" + tag + "-" + uuid.uuid4().hex[:12]


def check_root():
    if os.geteuid() != 0:
        raise SystemExit("Use sudo on the designated KVM host")
    if (
        not Path("/dev/kvm").is_char_device()
        or not Path("/sys/fs/cgroup/cgroup.controllers").exists()
    ):
        raise SystemExit("KVM and cgroup v2 are required")
