// Copyright 2026 The gVisor Authors.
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

package nvconf

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// NvidiaFSNFS identifies the root of one explicitly assigned NFS directory.
// Mount IDs change when the gofer bind-mounts this directory. Its device and
// inode survive the bind and identify the root donated to the Sentry.
type NvidiaFSNFS struct {
	Source       string
	Major, Minor uint32
	RootIno      uint64
	GuestFSUID   uint32
}

// DiscoverNvidiaFSNFS checks the pinned source directory against the kernel's
// effective mount options and its negotiated RPC transport and security flavor.
func DiscoverNvidiaFSNFS(source, modules string, guestUID uint32) (*NvidiaFSNFS, error) {
	registered := false
	for _, line := range strings.Split(modules, "\n") {
		name, version, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(name) == "rpcrdma" && strings.TrimSpace(version) != "" {
			registered = true
		}
	}
	if !registered {
		return nil, fmt.Errorf("rpcrdma is not registered with nvidia-fs")
	}
	fd, err := unix.Open(source, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_INO
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, mask, &st); err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return nil, err
	}
	if st.Mask&mask != mask || fs.Type != unix.NFS_SUPER_MAGIC {
		return nil, fmt.Errorf("source is not an identifiable NFS directory")
	}
	info, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer info.Close()
	stats, err := os.Open("/proc/self/mountstats")
	if err != nil {
		return nil, err
	}
	defer stats.Close()
	dev := fmt.Sprintf("%d:%d", st.Dev_major, st.Dev_minor)
	if err := qualifyNFS(info, stats, st.Mnt_id, dev); err != nil {
		return nil, err
	}
	return &NvidiaFSNFS{Source: source, Major: st.Dev_major, Minor: st.Dev_minor, RootIno: st.Ino, GuestFSUID: guestUID}, nil
}

// NFS can use a different security flavor for different mounts of one export.
// Match mountinfo by the pinned FD's mount ID and mountstats by both its
// mountpoint and export. An ambiguous mountstats match cannot qualify.
func qualifyNFS(info, stats io.Reader, mountID uint64, dev string) error {
	id := strconv.FormatUint(mountID, 10)
	var header string
	scan := bufio.NewScanner(info)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		left, right, ok := strings.Cut(scan.Text(), " - ")
		fields := strings.Fields(left)
		if !ok || len(fields) < 6 || fields[0] != id || fields[2] != dev {
			continue
		}
		fs := strings.Fields(right)
		if len(fs) != 3 || fs[0] != "nfs4" || !nfsOption(fs[2], "vers", "4.1") || !nfsOption(fs[2], "proto", "rdma") || !nfsOption(fs[2], "sec", "krb5") {
			return fmt.Errorf("require NFSv4.1 with proto=rdma,sec=krb5")
		}
		header = "device " + fs[1] + " mounted on " + fields[4] + " with fstype nfs4 statvers="
		break
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if header == "" {
		return fmt.Errorf("no mountinfo entry for NFS mount %s (%s)", id, dev)
	}
	selected, blocks, transports, security, layouts := false, 0, 0, 0, 0
	scan = bufio.NewScanner(stats)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		line := scan.Text()
		if strings.HasPrefix(line, "device ") {
			selected = strings.HasPrefix(line, header)
			if selected {
				blocks++
			}
			continue
		}
		if !selected {
			continue
		}
		tag, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		value = strings.TrimSpace(value)
		switch tag {
		case "xprt":
			fields := strings.Fields(value)
			if len(fields) == 0 || fields[0] != "rdma" {
				return fmt.Errorf("NFS mount has a non-RDMA transport")
			}
			transports++
		case "sec":
			if !nfsOption(value, "flavor", "6") || !nfsOption(value, "pseudoflavor", "390003") {
				return fmt.Errorf("NFS mount did not negotiate RPCSEC_GSS krb5")
			}
			security++
		case "nfsv4":
			if !nfsOption(value, "pnfs", "not configured") {
				return fmt.Errorf("pNFS layouts are unsupported")
			}
			layouts++
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if blocks != 1 || transports != 1 || security != 1 || layouts != 1 {
		return fmt.Errorf("incomplete or ambiguous NFS mountstats for %s", id)
	}
	return nil
}

func nfsOption(options, name, want string) bool {
	found := false
	for opt := range strings.SplitSeq(options, ",") {
		key, value, ok := strings.Cut(opt, "=")
		if key == name {
			if !ok || found || value != want {
				return false
			}
			found = true
		}
	}
	return found
}
