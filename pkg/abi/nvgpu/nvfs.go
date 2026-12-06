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

package nvgpu

import "structs"

// nvidia-fs v2.31.5, src/nvfs-core.h. Each command encodes sizeof(int),
// although nvfs_ioctl() copies an entire nvfs_ioctl_param_union.
const (
	NVFS_IOCTL_REMOVE = 0x40047401
	NVFS_IOCTL_READ   = 0x40047402
	NVFS_IOCTL_MAP    = 0x40047403
	NVFS_IOCTL_WRITE  = 0x40047404
)

// NVFSMapParams mirrors nvfs_ioctl_map_t.
//
// +marshal
type NVFSMapParams struct {
	_              structs.HostLayout
	Size           int64
	PCIDevice      uint64
	ShadowAddr     uint64
	GPUAddr        uint64
	FenceAddr      uint64
	ShadowBlocks   uint32
	IsBounceBuffer uint16
	_              [2]byte
}

// NVFSIOParams mirrors nvfs_ioctl_ioargs_t on 64-bit Linux. The packed
// nvfs_file_args_t contains an unaligned 64-bit device offset at byte 60.
//
// +marshal
type NVFSIOParams struct {
	_            structs.HostLayout
	ShadowAddr   uint64
	Offset       uint64
	Size         uint64
	FenceValue   uint64
	Result       int64
	Inode        uint64
	Generation   uint32
	Major        uint32
	Minor        uint32
	DeviceOffset [8]byte
	_            [4]byte
	FD           int32
	Flags        uint8
	_            [3]byte
}
