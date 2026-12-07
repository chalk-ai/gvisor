# Single-file NFS/RDMA hardware experiment

This revision contains the runtime, grant launcher and cuFile probe used to
exercise the scalar nvidia-fs ioctls on an A100. The host opens a scratch file
using its Kerberos identity. The sandbox receives the same open file
description and a sealed grant for that file and guest UID. The experiment
reserves descriptors 197 and 198. The launcher also passes descriptor 199 for
an optional buffered control. The hardware acceptance run used only 198 for
both cuFile and the independent CPU direct I/O checks.

Build runsc and its release sidecars from this checkout. Build
`test/gpu/nvidia_fs/cufile_probe.cc` with the CUDA and cuFile development
packages as described in the GPU guide. Place the probe and
`cufile-strict.json` in a GPU-enabled root OCI bundle and set its process
arguments to `/bin/cufile_probe /etc/cufile-strict.json --fd-198`. Assign
the GPU and nvidia-fs channels as described in the guide. The guest can use
`--network=none`.

Start with an existing scratch NFSv4.1 mount at `/mnt/client` using
`proto=rdma,sec=krb5`. The experiment requires a single RDMA transport,
the NVIDIA `rpcrdma` callback, and an authenticated host identity with
write access to the export. Verify the native driver and mount before
launching the guest. Set `NFS_SOURCE`, `NFS_SERVER` and `NFS_PORT` to the
source, numeric server address and port in the mount options. Set `RUNSC`
and `GPU_BUNDLE` to the absolute runtime and bundle paths.

```sh
(
  set -eu
  scratch=$(mktemp /mnt/client/gds-authorized-fd-XXXXXXXX)
  trap 'rm -f -- "$scratch"' EXIT
  truncate -s 1M "$scratch"
  python3 test/gpu/nvidia_fs/nfs_rdma/grant.py \
    --file "$scratch" --source "$NFS_SOURCE" --server "$NFS_SERVER" \
    --port "$NFS_PORT" --runsc "$RUNSC" --bundle "$GPU_BUNDLE" \
    --runsc-arg=--nvproxy --runsc-arg=--nvproxy-nvidia-fs \
    --runsc-arg=--network=none --id gds-scratch-test
)
```

Success requires a CPU direct read to match every GPU-written byte, followed
by a GPU read matching a different CPU-written pattern. Confirm that the
guest issued nvidia-fs MAP, WRITE and READ and that the host driver counted
one successful write and one successful read. Omitting grant descriptor 197
from the same launch should leave both storage counters unchanged.
