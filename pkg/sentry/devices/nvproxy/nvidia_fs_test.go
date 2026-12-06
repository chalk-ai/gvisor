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
	"math"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
)

func TestNvidiaFSWireLayout(t *testing.T) {
	var buf [104]byte
	io := nvgpu.NVFSIOParams{
		Result: 12345, Inode: 67890, Generation: 37, Major: 259, Minor: 23,
		FD: 147, Flags: 3,
	}
	hostarch.ByteOrder.PutUint64(io.DeviceOffset[:], 0xfedcba9876543210)
	io.MarshalBytes(buf[:])
	if io.SizeBytes() != 80 || hostarch.ByteOrder.Uint64(buf[32:]) != 12345 ||
		hostarch.ByteOrder.Uint64(buf[40:]) != 67890 || hostarch.ByteOrder.Uint32(buf[48:]) != 37 ||
		hostarch.ByteOrder.Uint32(buf[52:]) != 259 || hostarch.ByteOrder.Uint32(buf[56:]) != 23 ||
		hostarch.ByteOrder.Uint64(buf[60:]) != 0xfedcba9876543210 ||
		hostarch.ByteOrder.Uint32(buf[72:]) != 147 || buf[76] != 3 {
		t.Fatalf("incorrect nvfs_ioctl_ioargs_t layout: %x", buf)
	}
	m := nvgpu.NVFSMapParams{GPUAddr: 456, FenceAddr: 789, ShadowBlocks: 6}
	m.MarshalBytes(buf[:])
	if m.SizeBytes() != 48 || hostarch.ByteOrder.Uint64(buf[24:]) != 456 ||
		hostarch.ByteOrder.Uint64(buf[32:]) != 789 || hostarch.ByteOrder.Uint32(buf[40:]) != 6 {
		t.Fatalf("incorrect nvfs_ioctl_map_t layout: %x", buf)
	}
}

func TestNvidiaFSValidation(t *testing.T) {
	start := nvgpu.NVFSMapParams{Size: 65536, GPUAddr: 65536, ShadowAddr: 65536, FenceAddr: uint64(hostarch.PageSize), ShadowBlocks: 16}
	if !validNvidiaFSMap(&start) {
		t.Fatal("valid mapping rejected")
	}
	for _, invalid := range []func(*nvgpu.NVFSMapParams){
		func(p *nvgpu.NVFSMapParams) { p.GPUAddr = math.MaxUint64 },
		func(p *nvgpu.NVFSMapParams) { p.Size = -1 },
		func(p *nvgpu.NVFSMapParams) { p.ShadowBlocks = 4097 },
		func(p *nvgpu.NVFSMapParams) { p.ShadowBlocks = 17 },
		func(p *nvgpu.NVFSMapParams) { p.FenceAddr++ },
		func(p *nvgpu.NVFSMapParams) { p.ShadowAddr = 0 },
		func(p *nvgpu.NVFSMapParams) { p.GPUAddr += 4096; p.Size = 4096; p.ShadowBlocks = 1 },
	} {
		p := start
		invalid(&p)
		if validNvidiaFSMap(&p) {
			t.Errorf("accepted invalid mapping: %+v", p)
		}
	}
	for _, tc := range []struct {
		flags        uint8
		offset, size uint64
		want         error
	}{
		{1, 0, 4096, nil}, {3, 4096, 8192, nil},
		{0, 0, 4096, linuxerr.EOPNOTSUPP}, {9, 0, 4096, linuxerr.EOPNOTSUPP},
		{129, 0, 4096, linuxerr.EOPNOTSUPP}, {1, 1, 4096, linuxerr.EINVAL},
		{1, 0, 0, linuxerr.EINVAL}, {1, math.MaxInt64 - 4095, 4096, linuxerr.EINVAL},
	} {
		got := validateNvidiaFSIO(&nvgpu.NVFSIOParams{Flags: tc.flags, Offset: tc.offset, Size: tc.size})
		if got != tc.want {
			t.Errorf("validateNvidiaFSIO(%+v) = %v", tc, got)
		}
	}
}

func TestNvidiaFSDeviceRange(t *testing.T) {
	const block = nvidiaFSBlockSize
	for _, tc := range []struct {
		shadowSize, gpuPageOffset, offset, size uint64
		want                                    bool
	}{
		{block, 0, 0, block, true},
		{block, 0, 0, 2 * block, false},
		{nvidiaFSGPUPage, 0, 0, 2 * nvidiaFSGPUPage, true},
		{nvidiaFSGPUPage, 32, 0, block, false},
		{nvidiaFSGPUPage, 32, block - 32, block, true},
		{nvidiaFSGPUPage, 0, 15 * block, block, true},
		{nvidiaFSGPUPage, 0, 15 * block, 2 * block, false},
		{2 * block, 0, block, 2 * block, false},
		{nvidiaFSGPUPage, 0, math.MaxUint64, block, false},
		{nvidiaFSGPUPage, 0, nvidiaFSGPUPage, 2 * nvidiaFSGPUPage, false},
	} {
		s := nvidiaFSShadow{pages: make([]byte, tc.shadowSize), gpuSize: 2 * nvidiaFSGPUPage, gpuPageOffset: tc.gpuPageOffset}
		if got := s.validDeviceRange(tc.offset, tc.size); got != tc.want {
			t.Errorf("validDeviceRange(%+v) = %t", tc, got)
		}
	}
}

// A regular file stands in for the driver's VMA so mapping lifetime, address
// space checks and the FD-mapping platform behavior can run without a GPU.
func TestNvidiaFSShadowLifetime(t *testing.T) {
	ctx := context.Background()
	f, err := os.CreateTemp(t.TempDir(), "shadow")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(int64(hostarch.PageSize)); err != nil {
		t.Fatal(err)
	}
	owner := new(mm.MemoryManager)
	s := &nvidiaFSShadow{fd: &nvidiaFSFD{hostFD: int32(f.Fd())}, owner: owner}
	ar := hostarch.AddrRange{Start: hostarch.Addr(hostarch.PageSize), End: hostarch.Addr(2 * hostarch.PageSize)}
	fr := memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}
	if err := s.AddMapping(ctx, new(mm.MemoryManager), ar, 0, true); err == nil {
		t.Fatal("accepted another address space")
	}
	if err := s.AddMapping(ctx, owner, ar, 0, true); err != nil {
		t.Fatal(err)
	}
	s.IncRef(fr, 0) // In-flight ioctl.
	defer s.DecRef(fr)
	s.RemoveMapping(ctx, owner, ar, 0, true)
	mapped, err := s.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	mapped.Head().ToSlice()[0] = 41
	var value [1]byte
	if _, err := f.ReadAt(value[:], 0); err != nil || value[0] != 41 {
		t.Fatalf("retained shadow read = %v, %v", value, err)
	}
	hostFD, err := s.DataFD(fr)
	if _, ok := err.(*memmap.BusError); !ok || hostFD != -1 {
		t.Fatalf("DataFD returned %d, %v", hostFD, err)
	}
}
