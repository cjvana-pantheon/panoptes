#!/usr/bin/env python3
"""Build an image offline from repo inputs, with only public packages downloaded."""

import argparse
import grp
import hashlib
import json
import pwd
import re
import shlex
import shutil
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from machine import GROUP, IMAGE, ROOT, check_root, run, unit_name, vm_command

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CLOUD = "https://cloud-images.ubuntu.com/noble/current"
BASE = "noble-server-cloudimg-amd64.img"
CLOUD_KEY = "/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg"
NETWORK = """version: 2
ethernets:
  lan:
    match:
      macaddress: "52:54:00:a1:b2:c3"
    addresses: [10.0.2.15/24]
    routes:
      - to: default
        via: 10.0.2.2
    nameservers:
      addresses: [1.1.1.1, 9.9.9.9]
"""
INIT = """#!/bin/bash
set -eu
trap 'systemctl --no-block poweroff' EXIT
mkdir -p /run/evs-media
mount -o ro /dev/sr0 /run/evs-media
cd /run/evs-media
. ./versions
bash ./build-guest.sh
"""


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare_host():
    try:
        owner = pwd.getpwnam(GROUP)
    except KeyError:
        run(
            "useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            "--home-dir",
            "/nonexistent",
            GROUP,
        )
        owner = pwd.getpwnam(GROUP)
    if (
        owner.pw_shell != "/usr/sbin/nologin"
        or owner.pw_gid != grp.getgrnam(GROUP).gr_gid
    ):
        raise SystemExit("Unexpected builder account")
    for path in (ROOT, IMAGE):
        run("install", "-o", "root", "-g", GROUP, "-m", "0750", "-d", path)


def base_image(directory, pin, cache):
    saved = IMAGE / ("ubuntu-" + pin + ".qcow2")
    if saved.is_file() and checksum(saved) == pin:
        return saved
    if cache:
        shutil.copyfile(cache / "base.img", directory / BASE)
        for name in ["SHA256SUMS", "SHA256SUMS.gpg"]:
            shutil.copyfile(cache / name, directory / name)
    else:
        for name in ["SHA256SUMS", "SHA256SUMS.gpg", BASE]:
            run(
                "curl",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "-fsSL",
                "--retry",
                "3",
                "--max-time",
                "360",
                "-o",
                directory / name,
                f"{CLOUD}/{name}",
            )
    run("gpgv", "--keyring", CLOUD_KEY, "SHA256SUMS.gpg", "SHA256SUMS", cwd=directory)
    if not re.search(
        "^" + pin + r" [ *]" + re.escape(BASE) + "$",
        (directory / "SHA256SUMS").read_text(),
        re.MULTILINE,
    ):
        raise SystemExit(
            "The upstream release changed. Review the signed image digest first."
        )
    if checksum(directory / BASE) != pin:
        raise SystemExit("Ubuntu image checksum mismatch")
    run("install", "-m", "0440", "-g", GROUP, directory / BASE, saved)
    return saved


def read_versions():
    data = json.loads((HERE / "versions.json").read_text())
    values = {
        "PACKAGE_MANAGER": json.loads((REPO / "package.json").read_text())[
            "packageManager"
        ],
        "NODE_IMAGE": (REPO / "Dockerfile")
        .read_text()
        .split("FROM ", 1)[1]
        .split(" ")[0],
        "POSTGRES_IMAGE": (REPO / "compose.yaml")
        .read_text()
        .split("image: ", 1)[1]
        .splitlines()[0],
    }
    for k in ["node", "pnpm", "actions", "lint"]:
        values[k.upper() + "_VERSION"] = data[k]
        values[k.upper() + "_DIGEST"] = data[k + "Sha256"]
    if values["PACKAGE_MANAGER"] != "pnpm@" + values["PNPM_VERSION"]:
        raise SystemExit("versions.json pnpm pin must match package.json packageManager")
    for k, value in values.items():
        if k.endswith("_VERSION"):
            pattern = r"[0-9]+\.[0-9]+\.[0-9]+"
        elif k.endswith("_IMAGE"):
            pattern = r"(?:node|postgres):[a-z0-9.-]+@sha256:[0-9a-f]{64}"
        elif k == "PACKAGE_MANAGER":
            pattern = r"pnpm@[0-9]+\.[0-9]+\.[0-9]+"
        else:
            pattern = r"[a-f0-9]{64}"
        if not re.fullmatch(pattern, value):
            raise SystemExit("Invalid tool pin " + k)
    if not re.fullmatch("[a-f0-9]{64}", data["ubuntuSha256"]):
        raise SystemExit("Invalid image pin")
    return data["ubuntuSha256"], values


def media(directory, versions):
    seed = directory / "seed"
    seed.mkdir()
    for path in ["runner.sh", "guest.service", "build-guest.sh", "toolchain.sh"]:
        shutil.copyfile(HERE / path, seed / path)
    for pattern in (
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        "package.json",
        "Dockerfile",
        "tsconfig.base.json",
        "apps/*/package.json",
        "packages/*/package.json",
    ):
        matches = list(REPO.glob(pattern))
        if not matches:
            raise ValueError("Missing image input " + pattern)
        for source in matches:
            if (
                not source.is_file()
                or source.resolve() != source
                or not source.is_relative_to(REPO)
            ):
                raise ValueError("Expected a local file")
            target = seed / "project" / source.relative_to(REPO)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    settings = "".join(
        "export " + k + "=" + shlex.quote(v) + "\n" for k, v in versions.items()
    )
    (seed / "versions").write_text(settings)
    (seed / "network-config").write_text(NETWORK)
    (seed / "user-data").write_text(INIT)
    (seed / "meta-data").write_text("instance-id: desk-image\nlocal-hostname: desk\n")
    iso = directory / "seed.iso"
    run("genisoimage", "-quiet", "-o", iso, "-V", "cidata", "-J", "-r", seed)
    run("chgrp", GROUP, iso)
    iso.chmod(0o440)
    return iso


def build(cache):
    started = time.monotonic()
    pin, versions = read_versions()
    prepare_host()
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="bake-") as temp:
        root = Path(temp)
        run("chgrp", GROUP, temp)
        root.chmod(0o750)
        base = base_image(root, pin, cache)
        seed = media(root, versions)
        scratch = root / "candidate.qcow2"
        run(
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            base,
            scratch,
            "48G",
        )
        run("chown", GROUP, scratch)
        scratch.chmod(0o600)
        command = vm_command(
            image=scratch,
            memory=12288,
            cpus=6,
            ttl=1500,
            unit=unit_name("build"),
            build_seed=seed,
        )
        ready = False
        with sp.Popen(
            command, stdout=sp.PIPE, stdin=sp.DEVNULL, stderr=sp.STDOUT
        ) as child:
            assert child.stdout is not None
            for line in child.stdout:
                message = line.decode("utf-8", errors="replace").strip()
                if "IMAGE " in message:
                    print(message[-170:], flush=True)
                    ready |= message.endswith("IMAGE ready")
                elif re.search(
                    r"error|failed|warning:| E: | W: |qemu-system|^Failed|Permission denied|cloud-final|curl: |bad signature|not found|unable to",
                    message,
                    re.IGNORECASE,
                ):
                    print(message[:220], file=sys.stderr, flush=True)
            if child.wait() or not ready:
                raise SystemExit("Build failed. The current image is unchanged.")
        # The guest has powered off. No rebasing or editing after validation.
        run("qemu-img", "check", "-q", scratch)
        run("chown", "root:" + GROUP, scratch)
        scratch.chmod(0o440)
        output = IMAGE / (
            "job-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + ".qcow2"
        )
        scratch.rename(output)
        print(f"Candidate {output} ({time.monotonic() - started:.1f}s)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="Local Ubuntu image and signed sums")
    args = parser.parse_args()
    check_root()
    build(args.cache)
