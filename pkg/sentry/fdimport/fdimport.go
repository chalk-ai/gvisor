// Copyright 2020 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package fdimport provides the Import function.
package fdimport

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/host"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// ImportOptions contains options for Import().
type ImportOptions struct {
	Console       bool
	Restorable    bool
	UID           auth.KUID
	GID           auth.KGID
	ContainerName string

	// SupportTTYs indicates whether TTYs other than the console TTY should be imported as TTYs.
	SupportTTYs bool
}

// readNFSExperimentGrant verifies a sealed, host-provisioned grant for one
// exact pre-opened Kerberos file. The runtime transports both descriptors;
// no guest syscall can introduce a grant into this import path.
func readNFSExperimentGrant(fds map[int]*fd.FD, guestUID auth.KUID) (bool, error) {
	const dataSlot, grantSlot = 198, 197
	marker := fds[grantSlot]
	if marker == nil {
		return false, nil
	}
	data := fds[dataSlot]
	if data == nil {
		return false, fmt.Errorf("NFS experiment requires data and grant descriptors")
	}
	seals, err := unix.FcntlInt(uintptr(marker.FD()), unix.F_GET_SEALS, 0)
	const required = unix.F_SEAL_SEAL | unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK
	if err != nil || seals&required != required {
		return false, fmt.Errorf("invalid NFS experiment grant seals")
	}
	var m, st unix.Stat_t
	if err := unix.Fstat(marker.FD(), &m); err != nil {
		return false, err
	}
	if m.Mode&unix.S_IFMT != unix.S_IFREG || m.Size != 56 {
		return false, fmt.Errorf("invalid NFS experiment grant size")
	}
	var b [56]byte
	if n, err := unix.Pread(marker.FD(), b[:], 0); err != nil || n != len(b) || string(b[:8]) != "GDSKR5V1" {
		return false, fmt.Errorf("invalid NFS experiment grant")
	}
	if err := unix.Fstat(data.FD(), &st); err != nil {
		return false, err
	}
	var sx unix.Statx_t
	if err := unix.Statx(data.FD(), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &sx); err != nil {
		return false, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(data.FD(), &fs); err != nil {
		return false, err
	}
	flags, err := unix.FcntlInt(uintptr(data.FD()), unix.F_GETFL, 0)
	if err != nil {
		return false, err
	}
	want := []uint64{st.Dev, st.Ino, sx.Mnt_id, uint64(guestUID), 1 << 20, uint64(st.Uid)}
	for idx, value := range want {
		if binary.LittleEndian.Uint64(b[8*(idx+1):]) != value {
			return false, fmt.Errorf("NFS experiment grant does not identify the file or recipient")
		}
	}
	if fs.Type != unix.NFS_SUPER_MAGIC || sx.Mask&unix.STATX_MNT_ID == 0 ||
		st.Mode&(unix.S_IFMT|07777) != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size != 1<<20 ||
		flags&(unix.O_DIRECT|unix.O_APPEND|unix.O_ACCMODE) != unix.O_DIRECT|unix.O_RDWR {
		return false, fmt.Errorf("invalid NFS experiment scratch file")
	}
	delete(fds, grantSlot)
	if err := marker.Close(); err != nil {
		return false, err
	}
	return true, nil
}

// Import imports a map of FDs into the given FDTable. If console is true,
// sets up TTY for sentry stdin, stdout, and stderr FDs. Used FDs are either
// closed or released. It's safe for the caller to close any remaining files
// upon return.
func Import(ctx context.Context, fdTable *kernel.FDTable, fds map[int]*fd.FD, opts ImportOptions) (*host.TTYFileDescription, error) {
	k := kernel.KernelFromContext(ctx)
	if k == nil {
		return nil, fmt.Errorf("cannot find kernel from context")
	}
	mnt := k.HostMount()
	nfsGrant, err := readNFSExperimentGrant(fds, opts.UID)
	if err != nil {
		return nil, err
	}

	// Collect host fds and flags. Do this before importing any fds because
	// multiple fds may refer to the same file, and importing fds may
	// change flags.
	fdFlags := make(map[*fd.FD]kernel.FDFlags)
	for _, hostFD := range fds {
		var err error
		fdFlags[hostFD], err = getFDFlags(hostFD)
		if err != nil {
			return nil, err
		}
	}

	// We iterate through the FDs in sorted order to keep it deterministic
	// during startup, but it shouldn't matter.
	var ttyFile *vfs.FileDescription
	for _, appFD := range slices.Sorted(maps.Keys(fds)) {
		hostFD := fds[appFD]
		fdOpts := host.NewFDOptions{
			Savable:       true,
			NFSExperiment: nfsGrant && appFD == 198,
			Restorable:    opts.Restorable,
		}
		if opts.UID != auth.NoID || opts.GID != auth.NoID {
			fdOpts.VirtualOwner = true
			fdOpts.UID = opts.UID
			fdOpts.GID = opts.GID
		}
		var appFile *vfs.FileDescription

		fdOpts.RestoreKey = host.MakeResourceID(opts.ContainerName, appFD)
		if opts.Console && appFD < 3 {
			// Import the file as a host TTY file.
			if ttyFile == nil {
				fdOpts.IsTTY = true
				var err error
				appFile, err = host.NewFD(ctx, mnt, hostFD.FD(), &fdOpts)
				if err != nil {
					return nil, err
				}
				defer appFile.DecRef(ctx)
				hostFD.Release() // FD is transferred to host FD.

				// Remember this in the TTY file, as we will use it for the other stdio
				// FDs.
				ttyFile = appFile
			} else {
				// Reuse the existing TTY file, as all three stdio FDs must point to
				// the same fs.File in order to share TTY state, specifically the
				// foreground process group id.
				appFile = ttyFile
			}
		} else {
			var err error
			fdOpts.IsTTY = opts.SupportTTYs && host.IsTTY(hostFD.FD())
			appFile, err = host.NewFD(ctx, mnt, hostFD.FD(), &fdOpts)
			if err != nil {
				return nil, err
			}
			defer appFile.DecRef(ctx)
			hostFD.Release() // FD is transferred to host FD.
		}

		df, err := fdTable.NewFDAt(ctx, int32(appFD), appFile, fdFlags[hostFD])
		if err != nil {
			return nil, err
		}
		if df != nil {
			df.DecRef(ctx)
			return nil, fmt.Errorf("app FD %d displaced while importing FDs", appFD)
		}
	}
	if ttyFile == nil {
		return nil, nil
	}
	return ttyFile.Impl().(*host.TTYFileDescription), nil
}

func getFDFlags(f *fd.FD) (kernel.FDFlags, error) {
	fdflags, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(f.FD()), unix.F_GETFD, 0)
	if errno != 0 {
		return kernel.FDFlags{}, fmt.Errorf("failed to get fd flags for fd %d (errno=%d)", f, errno)
	}
	return kernel.FDFlags{
		CloseOnExec: fdflags&unix.O_CLOEXEC != 0,
	}, nil
}
