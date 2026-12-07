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

package specutils

import (
	"maps"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

func gpuSpec(annotate bool, devices ...specs.LinuxDevice) *specs.Spec {
	spec := &specs.Spec{Linux: &specs.Linux{Devices: append([]specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
	}, devices...)}}
	if annotate {
		spec.Annotations = map[string]string{AnnotationNVProxyVirtualGPUMinors: "true"}
	}
	return spec
}

func gpu(path string, minor int64) specs.LinuxDevice {
	return specs.LinuxDevice{Path: path, Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: minor}
}

func TestNVProxyHostMinorsByGuest(t *testing.T) {
	got, err := NVProxyHostMinorsByGuest(gpuSpec(false, gpu("/dev/nvidia0", 1)))
	if err != nil || got != nil {
		t.Errorf("without annotation: got %v, %v; want nil, nil", got, err)
	}

	got, err = NVProxyHostMinorsByGuest(gpuSpec(true, gpu("/dev/nvidia0", 3), gpu("/dev/nvidia1", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[uint32]uint32{0: 3, 1: 1}; !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	if _, err := NVProxyHostMinorsByGuest(gpuSpec(true, gpu("/dev/gpu0", 1))); err == nil {
		t.Errorf("accepted a GPU device path without a guest minor number")
	}
	if _, err := NVProxyHostMinorsByGuest(gpuSpec(true, gpu("/dev/nvidia0", 1), gpu("/dev/nvidia0", 2))); err == nil {
		t.Errorf("accepted one guest minor number for two host GPUs")
	}
}
