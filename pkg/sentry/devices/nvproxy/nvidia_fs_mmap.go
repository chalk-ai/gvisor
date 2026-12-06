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
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// Each successful host mmap allocates a distinct nvfs_io_mgroup, even for
// identical file offsets and file descriptions. Its pages must be mapped into
// application page tables and passed to nvfs_ioctl through the same VMA.
type nvidiaFSShadow struct {
	memmap.MappableNoHugepages
	memmap.NoBufferedIOFallback
	memmap.DefaultMemoryType
	fsutil.MmapFileRefs

	fd    *nvidiaFSFD
	owner *mm.MemoryManager
	// pages is established once in AddMapping and released when the last VMA,
	// PMA and in-flight ioctl references are gone.
	pages []byte
	// A partial guest munmap cannot split the host VMA (nvfs_vma_split).
	// Keep the host VMA alive for existing references, but no longer accept
	// fresh registrations or I/O through this incomplete guest mapping.
	unmapped atomicbitops.Bool

	// mu serializes map and I/O requests on this registration. Nothing may
	// take mm locks while holding it.
	mu            sync.Mutex
	fence         []mm.PinnedRange
	gpuSize       uint64
	gpuPageOffset uint64
}

const (
	nvidiaFSBlockSize = 4096
	nvidiaFSGPUPage   = 65536
	nvidiaFSMaxShadow = 16 << 20 // NVFS_MAX_SHADOW_PAGES * PAGE_SIZE.
)

func (fd *nvidiaFSFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	if opts.Private || opts.Offset != 0 || opts.Perms != hostarch.ReadWrite || !opts.MaxPerms.SupersetOf(hostarch.ReadWrite) {
		return linuxerr.EINVAL
	}
	t := kernel.TaskFromContext(ctx)
	if err := fd.dev.nvp.checkNvidiaFSOwner(t); err != nil {
		return err
	}
	opts.DontFork = true
	opts.MaxPerms.Execute = false
	shadow := &nvidiaFSShadow{fd: fd, owner: t.MemoryManager()}
	// AddMapping eagerly creates the real host VMA. Installing CPU page
	// tables is optional: cuFile passes this address as a registration
	// token. FD-mapping platforms cannot represent these same CPU pages.
	return vfs.GenericConfigureMMap(&fd.vfsfd, shadow, opts)
}

func validNvidiaFSShadowLength(n uint64) bool {
	return n != 0 && n <= nvidiaFSMaxShadow && n%nvidiaFSBlockSize == 0 && (n <= nvidiaFSGPUPage || n%nvidiaFSGPUPage == 0)
}

func (s *nvidiaFSShadow) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	if ms != s.owner || offset != 0 || !writable || !validNvidiaFSShadowLength(uint64(ar.Length())) || s.pages != nil {
		return linuxerr.EINVAL
	}
	pages, err := unix.Mmap(int(s.fd.hostFD), 0, int(ar.Length()), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	s.pages = pages
	s.Closer = s
	s.IncRef(memmap.FileRange{0, uint64(ar.Length())}, 0)
	// Per-page VMA refs above keep this file alive across faults; PMAs and
	// Pin() acquire independent refs. There is no separate owner ref.
	s.MappableRelease()
	return nil
}

func (s *nvidiaFSShadow) RemoveMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	s.unmapped.Store(true)
	s.DecRef(memmap.FileRange{offset, offset + uint64(ar.Length())})
}

func (*nvidiaFSShadow) CopyMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return linuxerr.ENOMEM // nvfs_vma_mremap
}

func (s *nvidiaFSShadow) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	r := optional.Intersect(memmap.MappableRange{0, uint64(len(s.pages))})
	if !r.IsSupersetOf(required) || at.Execute {
		return nil, &memmap.BusError{Err: linuxerr.EFAULT}
	}
	return []memmap.Translation{{Source: r, File: s, Offset: r.Start, Perms: hostarch.ReadWrite}}, nil
}

func (s *nvidiaFSShadow) hostAddress() uint64 {
	return uint64(safemem.BlockFromUnsafeSlice(s.pages).Addr())
}

func (s *nvidiaFSShadow) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	if at.Execute || fr.End > uint64(len(s.pages)) || fr.Start > fr.End {
		return safemem.BlockSeq{}, linuxerr.EINVAL
	}
	return safemem.BlockSeqOf(safemem.BlockFromUnsafeSlice(s.pages[fr.Start:fr.End])), nil
}

// A platform which maps host FDs into another process would allocate unrelated
// shadow pages. Report SIGBUS if guest code dereferences the shadow on
// such a platform. Pin() for NVFS operations can still use its real pages.
func (*nvidiaFSShadow) DataFD(memmap.FileRange) (int, error) {
	return -1, &memmap.BusError{Err: linuxerr.EOPNOTSUPP}
}
func (*nvidiaFSShadow) FD() int { return -1 }

func (*nvidiaFSShadow) InvalidateUnsavable(context.Context) error { return linuxerr.EOPNOTSUPP }

func (s *nvidiaFSShadow) Close() error {
	err := unix.Munmap(s.pages)
	mm.Unpin(s.fence)
	return err
}

// pinNvidiaFSShadow resolves the application address in the calling mm instead
// of trusting it as a host pointer. Pin references survive concurrent munmap.
func (fd *nvidiaFSFD) pinNvidiaFSShadow(t *kernel.Task, addr, size uint64) (*nvidiaFSShadow, []mm.PinnedRange, error) {
	ar, ok := hostarch.Addr(addr).ToRange(size)
	if addr == 0 || !ok || !ar.IsPageAligned() || size == 0 {
		return nil, nil, linuxerr.EINVAL
	}
	prs, err := t.MemoryManager().Pin(t, ar, hostarch.ReadWrite, false)
	if err != nil || len(prs) == 0 {
		mm.Unpin(prs)
		return nil, nil, linuxerr.EFAULT
	}
	s, ok := prs[0].File.(*nvidiaFSShadow)
	if !ok || s.owner != t.MemoryManager() || s.fd.dev.nvp != fd.dev.nvp || s.unmapped.Load() {
		mm.Unpin(prs)
		return nil, nil, linuxerr.EINVAL
	}
	for _, pr := range prs {
		if pr.File != s || pr.Offset != uint64(pr.Source.Start-ar.Start) {
			mm.Unpin(prs)
			return nil, nil, linuxerr.EINVAL
		}
	}
	return s, prs, nil
}

var _ memmap.File = (*nvidiaFSShadow)(nil)
var _ memmap.Mappable = (*nvidiaFSShadow)(nil)
