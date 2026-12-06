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

package gofer

import (
	"math"
	"regexp"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// NvidiaFSBlockDevice identifies an administrator-assigned local NVMe namespace
// or partition that the host storage driver has registered with nvidia-fs.
// Its ext4 filesystem must use ordered journaling.
type NvidiaFSBlockDevice struct {
	Major, Minor uint32
	Name, FSType string
}

var nvidiaFSBlockName = regexp.MustCompile(`^nvme[0-9]+n[1-9][0-9]*(p[1-9][0-9]*)?$`)

// selectNvidiaFSBlockDevice checks the donated root FD before exposing any
// backing storage identity. Other filesystems reached beneath this root
// retain their virtual device identities.
func (fs *filesystem) selectNvidiaFSBlockDevice(devices []NvidiaFSBlockDevice) *NvidiaFSBlockDevice {
	if len(devices) == 0 || !fs.opts.directfs.enabled || fs.opts.regularFilesUseSpecialFileFD ||
		fs.opts.virtualInodeNumbers || fs.mayCachePagesInMemoryFile() {
		return nil
	}
	root := fs.root.inode
	for _, dev := range devices {
		if dev.Major == 0 || dev.Major != root.inoKey.devMajor || dev.Minor != root.inoKey.devMinor ||
			dev.FSType != "ext4" || !nvidiaFSBlockName.MatchString(dev.Name) {
			continue
		}
		var st unix.Statfs_t
		if err := unix.Fstatfs(root.impl.(*directfsInode).controlFD, &st); err != nil || st.Type != unix.EXT4_SUPER_MAGIC {
			return nil
		}
		return &dev
	}
	return nil
}

func (i *inode) nvidiaFSBlockDevice() *NvidiaFSBlockDevice {
	dev := i.fs.nvidiaFSDevice
	if dev == nil || i.inoKey.devMajor != dev.Major || i.inoKey.devMinor != dev.Minor || i.isSynthetic() {
		return nil
	}
	return dev
}

// ProcMountIdentity implements vfs.ProcMountIdentityProvider.
func (fs *filesystem) ProcMountIdentity(vd vfs.VirtualDentry) (fsType, source, options string) {
	if dev := vd.Dentry().Impl().(*dentry).inode.nvidiaFSBlockDevice(); dev != nil {
		return dev.FSType, "/dev/" + dev.Name, "data=ordered"
	}
	return Name, "none", fs.MountOptions()
}

func (dev *NvidiaFSBlockDevice) allowsDirectIO(st *unix.Statx_t) bool {
	const excludedAttrs = unix.STATX_ATTR_DAX | unix.STATX_ATTR_ENCRYPTED | unix.STATX_ATTR_VERITY | unix.STATX_ATTR_COMPRESSED | unix.STATX_ATTR_APPEND | unix.STATX_ATTR_IMMUTABLE
	return st.Dev_major == dev.Major && st.Dev_minor == dev.Minor &&
		st.Mask&(unix.STATX_TYPE|unix.STATX_DIOALIGN) == unix.STATX_TYPE|unix.STATX_DIOALIGN &&
		st.Mode&unix.S_IFMT == unix.S_IFREG && st.Attributes&excludedAttrs == 0 &&
		st.Dio_mem_align != 0 && 4096%st.Dio_mem_align == 0 &&
		st.Dio_offset_align != 0 && 4096%st.Dio_offset_align == 0
}

// WithNvidiaFSFD performs synchronous positional I/O on a directfs regular
// file. fn must use only the requested offset, length and direction, return
// the completed byte count, and release all uses of hostFD before returning.
// It must not access application memory or recursively enter the VFS.
func (fd *regularFileFD) WithNvidiaFSFD(ctx context.Context, write bool, offset, length int64, fn func(hostFD int) (int64, error)) error {
	if offset < 0 || length <= 0 || length > math.MaxInt64-offset {
		return linuxerr.EINVAL
	}
	d := fd.dentry()
	i := d.inode
	dev := i.nvidiaFSBlockDevice()
	if dev == nil {
		return linuxerr.EOPNOTSUPP
	}
	flags := fd.vfsfd.StatusFlags()
	if flags&linux.O_DIRECT == 0 || (write && flags&linux.O_APPEND != 0) {
		return linuxerr.EOPNOTSUPP
	}
	if (write && !fd.vfsfd.IsWritable()) || (!write && !fd.vfsfd.IsReadable()) {
		return linuxerr.EBADF
	}
	// The guest file description holds a mount writer for its entire lifetime
	// if it is writable. It pins the inode and its directfs control FD even
	// if the file is unlinked or replaced.
	hostFlags := unix.O_DIRECT | int(flags&(linux.O_NOATIME|linux.O_DSYNC|linux.O_SYNC))
	if write {
		hostFlags |= unix.O_WRONLY
		limit, err := vfs.CheckLimit(ctx, offset, length)
		if err != nil {
			return err
		}
		if limit < length {
			return linuxerr.EFBIG
		}
	} else if fd.vfsfd.Mount().MountFlags()&linux.ST_NOATIME != 0 {
		hostFlags |= unix.O_NOATIME
	}
	// Each transfer needs its own O_DIRECT file description. Changing an
	// inode's shared handle with F_SETFL would affect unrelated guest FDs.
	h, err := i.impl.(*directfsInode).openHandle(uint32(hostFlags))
	if err != nil {
		return err
	}
	hostFD := int(h.fd)
	defer unix.Close(hostFD)

	// Check the open file itself: ext4 can disable direct I/O per inode.
	// nvidia-fs uses 4 KiB shadow pages and 4 KiB-aligned file offsets.
	var st unix.Statx_t
	if err := unix.Statx(hostFD, "", unix.AT_EMPTY_PATH, unix.STATX_TYPE|unix.STATX_DIOALIGN, &st); err != nil {
		return err
	}
	if !dev.allowsDirectIO(&st) {
		return linuxerr.EOPNOTSUPP
	}

	event := uint32(linux.IN_ACCESS)
	var n int64
	if write {
		event = linux.IN_MODIFY
		i.metadataMu.Lock()
		n, err = fn(hostFD)
		if n > 0 && n <= length {
			// Refresh metadata from the writable file, including changes
			// by other users of the shared filesystem.
			if statErr := i.updateMetadataLocked(ctx, h); statErr != nil {
				err = statErr
			} else if modeErr := d.clearSetIDAfterWrite(ctx); modeErr != nil {
				err = modeErr
			}
		}
		i.metadataMu.Unlock()
	} else {
		n, err = fn(hostFD)
	}
	if n < 0 || n > length {
		return linuxerr.EIO
	}
	if n > 0 {
		fd.vfsfd.Dentry().InotifyWithParent(ctx, event, 0, vfs.PathEvent)
	}
	return err
}
