// Copyright 2023 The gVisor Authors.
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
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal"
)

func p64FromPtr(ptr unsafe.Pointer) nvgpu.P64 {
	return nvgpu.P64(uint64(uintptr(ptr)))
}

func (fd *nvidiaFSFD) invoke(cmd uint32, params marshal.Marshallable) (int64, error) {
	// sizeof(nvfs_ioctl_param_union) is 104 on a v2.31.5 module built
	// with RDMA support and 80 otherwise. Always allocate the larger union.
	var arg [104]byte
	params.MarshalBytes(arg[:])
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd.hostFD), uintptr(cmd), uintptr(unsafe.Pointer(&arg[0])))
	result := int64(hostarch.ByteOrder.Uint64(arg[32:40]))
	if errno != 0 {
		if result < 0 && result >= -4095 {
			return 0, unix.Errno(-result)
		}
		return 0, errno
	}
	return result, nil
}
