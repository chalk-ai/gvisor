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

package nvproxy

import (
	"fmt"
	"math"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type nvidiaFSDevice struct {
	nvp       *nvproxy
	hostMajor uint32
	minor     uint32
}

func (dev *nvidiaFSDevice) Open(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil || t.ContainerID() != dev.nvp.nvidiaFSContainerID {
		return nil, linuxerr.EPERM
	}
	name := fmt.Sprintf("nvidia-fs%d", dev.minor)
	hostFD, _, err := openHostDevFile(ctx, name, dev.nvp.useDevGofer, opts.Flags&linux.O_ACCMODE)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(hostFD), &st); err != nil {
		unix.Close(int(hostFD))
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != dev.hostMajor || unix.Minor(st.Rdev) != dev.minor {
		unix.Close(int(hostFD))
		return nil, linuxerr.ENODEV
	}
	fd := &nvidiaFSFD{dev: dev, hostFD: hostFD}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, d, &vfs.FileDescriptionOptions{UseDentryMetadata: true, SpecialFile: true}); err != nil {
		unix.Close(int(hostFD))
		return nil, err
	}
	return &fd.vfsfd, nil
}

type nvidiaFSFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	dev    *nvidiaFSDevice
	hostFD int32
}

func (*nvidiaFSFD) IsNvidiaDeviceFD()          {}
func (fd *nvidiaFSFD) Release(context.Context) { unix.Close(int(fd.hostFD)) }

// checkNvidiaFSOwner preserves the GPU driver's process-based access check.
// nvfs_pin_gpu_pages calls nvidia_p2p_get_pages_persistent, which locates GPU
// address spaces registered to the *host* PID. Sharing this PID between
// independent CUDA clients could resolve a VA in another guest process.
// Keep the reservation across close, exec and fork, since the host may retain
// RM resources past the lifetime of an individual file description.
func (nvp *nvproxy) checkNvidiaFSOwner(t *kernel.Task) error {
	if nvp.devInfo.NvidiaFSDevMajor == 0 {
		return nil
	}
	if t == nil || t.ContainerID() != nvp.nvidiaFSContainerID || t.MemoryManager() == nil {
		return linuxerr.EPERM
	}
	nvp.fdsMu.Lock()
	defer nvp.fdsMu.Unlock()
	if nvp.nvidiaFSOwner == nil {
		nvp.nvidiaFSOwner = t.MemoryManager()
	}
	if nvp.nvidiaFSOwner != t.MemoryManager() {
		return linuxerr.EBUSY
	}
	return nil
}

func (fd *nvidiaFSFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil || t.ContainerID() != fd.dev.nvp.nvidiaFSContainerID {
		return 0, linuxerr.EPERM
	}
	cmd, addr := args[1].Uint(), args[2].Pointer()
	var result int64
	var err error
	switch cmd {
	case nvgpu.NVFS_IOCTL_REMOVE:
		// nvfs_remove() is a no-op in v2.31.5. The driver nevertheless
		// reads the argument union before decoding the command.
		var arg [104]byte
		_, err := t.CopyInBytes(addr, arg[:])
		return 0, err
	case nvgpu.NVFS_IOCTL_MAP:
		var p nvgpu.NVFSMapParams
		if _, err := p.CopyIn(t, addr); err != nil {
			return 0, err
		}
		if err = fd.dev.nvp.checkNvidiaFSOwner(t); err == nil {
			err = fd.mapGPU(t, &p)
		}
		if err == nil {
			return 0, nil // ioctl_return overlaps the unchanged fence pointer.
		}
	case nvgpu.NVFS_IOCTL_READ, nvgpu.NVFS_IOCTL_WRITE:
		var p nvgpu.NVFSIOParams
		if _, err := p.CopyIn(t, addr); err != nil {
			return 0, err
		}
		if err = fd.dev.nvp.checkNvidiaFSOwner(t); err == nil {
			result, err = fd.readWrite(t, cmd, &p)
		}
	default:
		return 0, linuxerr.ENOTTY
	}

	// nvfs_ioctl reports operation errors as -1 with the specific negative
	// errno in ioargs.ioctl_return. Never copy translated FDs or addresses
	// back to the application.
	if err != nil {
		if err == linuxerr.ErrExceedsFileSizeLimit {
			t.SendSignal(kernel.SignalInfoNoInfo(linux.SIGXFSZ, t, t))
			err = linuxerr.EFBIG
		}
		result = -int64(kernel.ExtractErrno(err, unix.SYS_IOCTL))
	}
	if _, copyErr := primitive.CopyInt64Out(t, addr+32, result); copyErr != nil {
		return 0, copyErr
	}
	if err != nil {
		return 0, linuxerr.EPERM
	}
	return 0, nil
}

func validNvidiaFSMap(p *nvgpu.NVFSMapParams) bool {
	size := uint64(p.Size)
	shadowSize := uint64(p.ShadowBlocks) * nvidiaFSBlockSize
	// The driver rounds the GPU interval out to 64 KiB on both ends.
	withinPage := p.GPUAddr % nvidiaFSGPUPage
	return p.ShadowAddr != 0 && hostarch.Addr(p.ShadowAddr).IsPageAligned() &&
		p.GPUAddr != 0 && p.Size > 0 && size <= 65535*nvidiaFSGPUPage-withinPage &&
		(size >= nvidiaFSGPUPage || size+withinPage <= shadowSize) &&
		p.GPUAddr <= math.MaxUint64-size-(nvidiaFSGPUPage-1) &&
		p.FenceAddr != 0 && hostarch.Addr(p.FenceAddr).IsPageAligned() &&
		p.IsBounceBuffer <= 1 && validNvidiaFSShadowLength(shadowSize)
}

func (fd *nvidiaFSFD) mapGPU(t *kernel.Task, p *nvgpu.NVFSMapParams) error {
	if !validNvidiaFSMap(p) {
		return linuxerr.EINVAL
	}
	size := uint64(p.ShadowBlocks) * nvidiaFSBlockSize
	s, prs, err := fd.pinNvidiaFSShadow(t, p.ShadowAddr, size)
	if err != nil {
		return err
	}
	defer mm.Unpin(prs)
	if size != uint64(len(s.pages)) {
		return linuxerr.EINVAL
	}
	ar, ok := hostarch.Addr(p.FenceAddr).ToRange(uint64(hostarch.PageSize))
	if !ok {
		return linuxerr.EINVAL
	}
	fence, err := t.MemoryManager().Pin(t, ar, hostarch.ReadWrite, false)
	// Only ordinary guest RAM can be used for the driver's metadata page.
	// The guest must own the complete page, including bytes beyond the fence
	// word into which the kernel writes sparse-file metadata.
	keepFence := false
	defer func() {
		if !keepFence {
			mm.Unpin(fence)
		}
	}()
	if err != nil || len(fence) != 1 {
		return linuxerr.EFAULT
	}
	mf, ok := fence[0].File.(*pgalloc.MemoryFile)
	if !ok {
		return linuxerr.EINVAL
	}
	blocks, err := mf.MapInternal(fence[0].FileRange(), hostarch.ReadWrite)
	if err != nil {
		return err
	}
	if blocks.NumBlocks() != 1 || blocks.NumBytes() != uint64(hostarch.PageSize) {
		return linuxerr.EFAULT
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gpuSize != 0 {
		return linuxerr.EBUSY
	}
	p.ShadowAddr = s.hostAddress()
	p.FenceAddr = uint64(blocks.Head().Addr())
	if _, err := fd.invoke(nvgpu.NVFS_IOCTL_MAP, p); err != nil {
		return err
	}
	s.fence = fence
	keepFence = true
	s.gpuSize = uint64(p.Size)
	s.gpuPageOffset = p.GPUAddr % nvidiaFSGPUPage
	return nil
}

// nvidiaFSFile mediates synchronous storage access through the filesystem
// owning the application FD. A HostFDProvider is insufficient: it need not
// represent a regular file or enforce VFS access rules and cache coherence.
type nvidiaFSFile interface {
	WithNvidiaFSFD(ctx context.Context, write bool, offset, length int64, fn func(hostFD int) (int64, error)) error
}

func validateNvidiaFSIO(p *nvgpu.NVFSIOParams) error {
	const (
		synchronous = 1 << 0
		useRKeys    = 1 << 3
		reserved    = 1 << 7
	)
	if p.Flags&synchronous == 0 || p.Flags&(useRKeys|reserved) != 0 {
		return linuxerr.EOPNOTSUPP
	}
	if p.Size == 0 || p.Size > math.MaxInt64 || p.Offset > math.MaxInt64-p.Size || (p.Size|p.Offset)%nvidiaFSBlockSize != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// validDeviceRange applies nvfs_io_init and nvfs_mgroup_fill_mpages' GPU
// offset constraints before the first chunk of a storage operation is issued.
func (s *nvidiaFSShadow) validDeviceRange(offset, size uint64) bool {
	if size == 0 || size > s.gpuSize || offset > s.gpuSize-size {
		return false
	}
	withinPage := (s.gpuPageOffset + offset) % nvidiaFSGPUPage
	shadowSize := uint64(len(s.pages))
	if withinPage != 0 {
		return withinPage%nvidiaFSBlockSize == 0 && size <= nvidiaFSGPUPage-withinPage && withinPage+size <= shadowSize
	}
	// Each full shadow-sized chunk must leave the next chunk on a GPU page
	// boundary; otherwise even its first block would lie outside the shadow.
	return size <= shadowSize || shadowSize%nvidiaFSGPUPage == 0
}

func (fd *nvidiaFSFD) readWrite(t *kernel.Task, cmd uint32, p *nvgpu.NVFSIOParams) (int64, error) {
	if err := validateNvidiaFSIO(p); err != nil {
		return 0, err
	}
	// The host command determines direction. Strip allowreads (obsolete)
	// and optype (only meaningful inside batch entries).
	p.Flags &= 3
	f := t.GetFile(p.FD)
	if f == nil {
		return 0, linuxerr.EBADF
	}
	defer f.DecRef(t)
	write := cmd == nvgpu.NVFS_IOCTL_WRITE
	if (write && !f.IsWritable()) || (!write && !f.IsReadable()) {
		return 0, linuxerr.EBADF
	}
	storage, ok := f.Impl().(nvidiaFSFile)
	if !ok {
		return 0, linuxerr.EOPNOTSUPP
	}
	st, err := f.Stat(t, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_INO})
	if err != nil {
		return 0, err
	}
	if st.Mode&linux.S_IFMT != linux.S_IFREG {
		return 0, linuxerr.EOPNOTSUPP
	}
	if p.Inode == 0 || p.Inode != st.Ino || p.Major != st.DevMajor || p.Minor != st.DevMinor {
		return 0, linuxerr.ESTALE
	}
	s, prs, err := fd.pinNvidiaFSShadow(t, p.ShadowAddr, uint64(hostarch.PageSize))
	if err != nil {
		return 0, err
	}
	defer mm.Unpin(prs)
	var count int64
	err = storage.WithNvidiaFSFD(t, write, int64(p.Offset), int64(p.Size), func(hostFD int) (int64, error) {
		// Do not take guest VFS or mm locks from this callback.
		var stat unix.Stat_t
		if err := unix.Fstat(hostFD, &stat); err != nil {
			return 0, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return 0, linuxerr.EINVAL
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		devOffset := hostarch.ByteOrder.Uint64(p.DeviceOffset[:])
		if !s.validDeviceRange(devOffset, p.Size) {
			return 0, linuxerr.EINVAL
		}
		p.ShadowAddr = s.hostAddress()
		p.FD = int32(hostFD)
		p.Inode = stat.Ino
		p.Major, p.Minor = unix.Major(stat.Dev), unix.Minor(stat.Dev)
		p.Result = 0
		n, err := fd.invoke(cmd, p)
		if err == nil && (n < 0 || uint64(n) > p.Size) {
			return 0, linuxerr.EIO
		}
		count = n
		return n, err
	})
	return count, err
}
