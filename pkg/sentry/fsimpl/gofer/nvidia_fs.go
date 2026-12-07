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
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// NvidiaFSBlockDevice describes the ext4 device backing a cuFile bind mount.
// DirectIO is set only for a qualified PCI NVMe namespace or partition.
type NvidiaFSBlockDevice struct {
	Major, Minor uint32
	Name, FSType string
	DirectIO     bool
}

// NvidiaFSNFSMount identifies the exact directory that the runtime authorized
// for NFSv4 over RDMA. GuestFSUID is the one delegated service principal.
type NvidiaFSNFSMount struct {
	Major, Minor uint32
	RootIno      uint64
	GuestFSUID   uint32
}

func (fs *filesystem) configureNvidiaFSNFS(grant *NvidiaFSNFSMount) error {
	if !fs.opts.directfs.enabled || fs.opts.interop != InteropModeShared || fs.mayCachePagesInMemoryFile() ||
		grant.RootIno == 0 || grant.GuestFSUID == uint32(auth.NoID) {
		return linuxerr.EOPNOTSUPP
	}
	root := fs.root.inode.impl.(*directfsInode)
	var st unix.Statx_t
	if err := unix.Statx(root.controlFD, "", unix.AT_EMPTY_PATH, unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID, &st); err != nil {
		return err
	}
	if st.Mask&(unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID ||
		st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Dev_major != grant.Major || st.Dev_minor != grant.Minor || st.Ino != grant.RootIno {
		return linuxerr.EXDEV
	}
	var sf unix.Statfs_t
	if err := unix.Fstatfs(root.controlFD, &sf); err != nil {
		return err
	}
	if sf.Type != unix.NFS_SUPER_MAGIC {
		return linuxerr.EOPNOTSUPP
	}
	g := *grant
	fs.nvidiaFSNFS, fs.nvidiaFSNFSMountID = &g, st.Mnt_id
	return nil
}

// A host bind of the same inode can point at a mount with different access or
// transport policy. Compare mount IDs before admitting a dentry to the inode
// cache and while revalidating shared dentries.
func (fs *filesystem) nvidiaFSNFSStatMask() int {
	if fs.nvidiaFSNFS != nil {
		return unix.STATX_MNT_ID
	}
	return 0
}

func (fs *filesystem) matchesNvidiaFSNFSMount(st *unix.Statx_t) bool {
	nfs := fs.nvidiaFSNFS
	return nfs == nil || (st.Mask&unix.STATX_MNT_ID != 0 && st.Mnt_id == fs.nvidiaFSNFSMountID && st.Dev_major == nfs.Major && st.Dev_minor == nfs.Minor)
}

// Data descriptions are created during guest open, after guest access checks.
// The NFS client performs its own authorization with the worker's dedicated
// RPC credential. Do not reopen an NFS data FD at transfer time.
func (d *dentry) openNvidiaFSNFS(ctx context.Context, mnt *vfs.Mount, opts *vfs.OpenOptions, creds *auth.Credentials) (*vfs.FileDescription, error) {
	flags := opts.Flags & (linux.O_ACCMODE | linux.O_TRUNC | linux.O_DIRECT | linux.O_SYNC | linux.O_DSYNC | linux.O_NOATIME)
	if opts.FileExec {
		flags = flags&^linux.O_ACCMODE | linux.O_RDONLY
	}
	h, err := d.inode.impl.(*directfsInode).openHandle(flags)
	if err != nil {
		return nil, err
	}
	fd, err := newSpecialFileFD(h, mnt, d, opts.Flags, creds)
	if err != nil {
		h.close(ctx)
		return nil, err
	}
	return &fd.vfsfd, nil
}

var nvidiaFSBlockName = regexp.MustCompile(`^nvme[0-9]+n[1-9][0-9]*(p[1-9][0-9]*)?$`)

var virtioBlockName = regexp.MustCompile(`^vd[a-z]+([1-9][0-9]*)?$`)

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
			dev.FSType != "ext4" {
			continue
		}
		name := virtioBlockName
		if dev.DirectIO {
			name = nvidiaFSBlockName
		}
		if !name.MatchString(dev.Name) {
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
		options := ""
		if dev.DirectIO {
			options = "data=ordered"
		}
		return dev.FSType, "/dev/" + dev.Name, options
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
	if dev == nil || !dev.DirectIO {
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

	return fd.fileDescription.nvidiaFSIO(ctx, h, write, offset, length, fn)
}

// SetDirectIO implements the optional vfs.FileDescription status-flag hook.
// Only the qualified NFS mount owns a distinct host data description whose
// O_DIRECT setting is visible to both ordinary I/O and the NVIDIA driver.
func (fd *specialFileFD) SetDirectIO(enabled bool) error {
	if fd.filesystem().nvidiaFSNFS == nil || !fd.isRegularFile {
		return nil
	}
	fd.nvidiaFSFlagsMu.Lock()
	defer fd.nvidiaFSFlagsMu.Unlock()
	flags, err := unix.FcntlInt(uintptr(fd.handle.fd), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	flags &^= unix.O_DIRECT
	if enabled {
		flags |= unix.O_DIRECT
	}
	_, err = unix.FcntlInt(uintptr(fd.handle.fd), unix.F_SETFL, flags)
	return err
}

// WithNvidiaFSFD borrows the server-authorized open file description.
func (fd *specialFileFD) WithNvidiaFSFD(ctx context.Context, write bool, offset, length int64, fn func(int) (int64, error)) error {
	fs := fd.filesystem()
	if fs.nvidiaFSNFS == nil || !fd.isRegularFile || fd.handle.fd < 0 {
		return linuxerr.EOPNOTSUPP
	}
	if uint32(auth.CredentialsFromContext(ctx).FilesystemKUID) != fs.nvidiaFSNFS.GuestFSUID {
		return linuxerr.EACCES
	}
	if offset < 0 || length <= 0 || length > math.MaxInt64-offset || (offset|length)%4096 != 0 {
		return linuxerr.EINVAL
	}
	if (write && !fd.vfsfd.IsWritable()) || (!write && !fd.vfsfd.IsReadable()) {
		return linuxerr.EBADF
	}
	fd.nvidiaFSFlagsMu.RLock()
	defer fd.nvidiaFSFlagsMu.RUnlock()
	if fd.vfsfd.StatusFlags()&linux.O_DIRECT == 0 || (write && fd.vfsfd.StatusFlags()&linux.O_APPEND != 0) {
		return linuxerr.EOPNOTSUPP
	}
	actual, err := unix.FcntlInt(uintptr(fd.handle.fd), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if actual&unix.O_DIRECT == 0 || (write && actual&unix.O_APPEND != 0) {
		return linuxerr.EOPNOTSUPP
	}
	var st unix.Statx_t
	if err := unix.Statx(int(fd.handle.fd), "", unix.AT_EMPTY_PATH, unix.STATX_TYPE|unix.STATX_MNT_ID, &st); err != nil {
		return err
	}
	if !fs.matchesNvidiaFSNFSMount(&st) || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return linuxerr.EXDEV
	}
	if write {
		limit, err := vfs.CheckLimit(ctx, offset, length)
		if err != nil {
			return err
		}
		if limit < length {
			return linuxerr.EFBIG
		}
	}
	return fd.fileDescription.nvidiaFSIO(ctx, fd.handle, write, offset, length, fn)
}

// nvidiaFSIO accounts for the change through the originating VFS object.
func (fd *fileDescription) nvidiaFSIO(ctx context.Context, h handle, write bool, offset, length int64, fn func(int) (int64, error)) error {
	d := fd.dentry()
	i := d.inode
	hostFD := int(h.fd)
	var err error

	event := uint32(linux.IN_ACCESS)
	var n int64
	if write {
		event = linux.IN_MODIFY
		i.metadataMu.Lock()
		if err := i.invalidateDataMappings(offset, length); err != nil {
			i.metadataMu.Unlock()
			return err
		}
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
