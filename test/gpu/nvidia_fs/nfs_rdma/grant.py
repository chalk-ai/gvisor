#!/usr/bin/env python3
"""Issue a one-file grant in the private authenticated experiment namespace."""

import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def open_owned(stack, path, flags):
    fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    return fd


def verified_mount(fd, mountpoint, source, server, port):
    fdinfo = Path(f"/proc/self/fdinfo/{fd}").read_text()
    mountid = int(re.search(r"^mnt_id:\s+(\d+)$", fdinfo, re.M).group(1))
    matches = [line for line in Path("/proc/self/mountinfo").read_text().splitlines()
               if line.split()[0] == str(mountid)]
    require(len(matches) == 1, "ambiguous mount ID")
    columns, backing = matches[0].split(" - ", 1)
    fields = columns.split()
    fstype, observed_source, superopts = backing.split()
    require(fields[3] == "/" and fields[4] == str(mountpoint), "unexpected mount root")
    require(fstype == "nfs4" and observed_source == source, "unexpected NFS export")
    options = set(superopts.split(","))
    expected = {"rw", "vers=4.1", "proto=rdma", "sec=krb5", "addr=" + server, "port=" + str(port)}
    require(expected <= options, "wrong mount transport, authentication, server or version")
    for key in ("vers", "proto", "sec", "addr", "port"):
        require(len([opt for opt in options if opt.startswith(key + "=")]) == 1, "ambiguous " + key)
    head = f"device {source} mounted on {mountpoint} with fstype nfs4 statvers="
    sections = re.split(r"(?=^device )", Path("/proc/self/mountstats").read_text(), flags=re.M)
    selected = [s for s in sections if s.startswith(head)]
    require(len(selected) == 1, "ambiguous mountstats section")
    lines = [line.strip() for line in selected[0].splitlines()]
    transports = [line.split()[1] for line in lines if line.startswith("xprt:")]
    require(transports == ["rdma"], "expected a single RDMA data transport")
    require(any(re.fullmatch(r"sec:\s+flavor=6,pseudoflavor=390003", line) for line in lines),
            "RPCSEC_GSS krb5 authentication was not negotiated")
    require(any("pnfs=not configured" in line for line in lines if line.startswith("nfsv4:")),
            "unexpected pNFS topology")
    return mountid


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--file", required=True, type=Path)
    ap.add_argument("--bundle", required=True, type=Path)
    ap.add_argument("--source", required=True)
    ap.add_argument("--server", required=True)
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--runsc", required=True, type=Path)
    ap.add_argument("--runsc-arg", action="append", default=[])
    ap.add_argument("--id", required=True)
    args = ap.parse_args()
    check = json.loads((args.bundle / "config.json").read_text())
    guest_uid = check["process"]["user"]["uid"]
    require(os.geteuid() == 0, "run under the experiment's documented RPC principal")
    require(re.fullmatch(r"gds-authorized-(?:fd|exact)-[A-Za-z0-9_]+", args.file.name) and
            args.file.parent == Path("/mnt/client"), "unexpected private experiment file")
    with contextlib.ExitStack() as stack:
        # Holding an NVFS descriptor keeps the driver's runtime rpcrdma callbacks
        # registered between verification and completion of the sandbox.
        open_owned(stack, "/dev/nvidia-fs0", os.O_RDWR)
        require(re.search(r"^rpcrdma:\s*\S+\s*$", Path("/proc/driver/nvidia-fs/modules").read_text(), re.M),
                "nvidia-fs and rpcrdma did not register their GDS callbacks")
        pin = open_owned(stack, args.file, os.O_PATH)
        st = os.fstat(pin)
        require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size == 1 << 20
                and st.st_nlink == 1, "invalid private scratch file")
        mid = verified_mount(pin, args.file.parent, args.source, args.server, args.port)
        # CUDA 12.9 rejects O_NOFOLLOW in an O_DIRECT file's F_GETFL result.
        # Reopen the verified, pinned inode under this Kerberos principal.
        data = os.open(f"/proc/self/fd/{pin}", os.O_RDWR | os.O_DIRECT | os.O_CLOEXEC)
        stack.callback(os.close, data)
        cpu = os.open(f"/proc/self/fd/{pin}", os.O_RDWR | os.O_CLOEXEC)
        stack.callback(os.close, cpu)
        require(os.path.samestat(st, os.fstat(data)) and os.path.samestat(st, os.fstat(cpu)),
                "reopened descriptors differ from pinned file")
        require(verified_mount(data, args.file.parent, args.source, args.server, args.port) == mid,
                "reopened descriptor differs from authorized mount")
        mark = os.memfd_create("nfs-gds-one-file", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        stack.callback(os.close, mark)
        grant = struct.pack("<8s6Q", b"GDSKR5V1", st.st_dev, st.st_ino, mid, guest_uid, st.st_size, st.st_uid)
        require(os.write(mark, grant) == len(grant), "short grant write")
        fcntl.fcntl(mark, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        command = [str(args.runsc), *args.runsc_arg, "run", f"--pass-fd={mark}:197", f"--pass-fd={data}:198",
                   f"--pass-fd={cpu}:199", "--bundle", str(args.bundle), args.id]
        print(f"Authorized one {st.st_size}-byte file for guest UID {guest_uid} on mount {mid}, NFSv4.1 / RPCSEC_GSS krb5 / RDMA", flush=True)
        result = subprocess.run(command, pass_fds=(mark, data, cpu))
        return result.returncode


if __name__ == "__main__":
    sys.exit(main())
