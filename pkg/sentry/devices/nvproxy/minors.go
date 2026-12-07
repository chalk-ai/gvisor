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
	goContext "context"
	"fmt"
	"maps"
	"slices"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

// MinorMapping virtualizes the minor numbers of regular NVIDIA devices
// (/dev/nvidia#). The application sees each GPU at its guest minor number;
// nvproxy opens the corresponding host device and rewrites minor numbers in
// driver responses, so the application's view does not depend on which host
// GPUs the sandbox was given.
//
// +stateify savable
type MinorMapping struct {
	// HostByGuest maps each guest minor number to a host minor number.
	HostByGuest map[uint32]uint32

	// GuestByHost is the inverse of HostByGuest.
	GuestByHost map[uint32]uint32
}

// NewMinorMapping returns a MinorMapping from guest minor numbers to host
// minor numbers. The mapping must be one-to-one.
func NewMinorMapping(hostByGuest map[uint32]uint32) (*MinorMapping, error) {
	m := &MinorMapping{
		HostByGuest: make(map[uint32]uint32, len(hostByGuest)),
		GuestByHost: make(map[uint32]uint32, len(hostByGuest)),
	}
	for guest, host := range hostByGuest {
		if guest > nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX || host > nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX {
			return nil, fmt.Errorf("NVIDIA minor mapping %d => %d is outside the regular device range", guest, host)
		}
		if other, ok := m.GuestByHost[host]; ok {
			return nil, fmt.Errorf("NVIDIA host minor %d is mapped from both guest minors %d and %d", host, other, guest)
		}
		m.HostByGuest[guest] = host
		m.GuestByHost[host] = guest
	}
	return m, nil
}

func (m *MinorMapping) String() string {
	if m == nil {
		return "identity"
	}
	s := ""
	for _, guest := range slices.Sorted(maps.Keys(m.HostByGuest)) {
		if s != "" {
			s += ", "
		}
		s += fmt.Sprintf("%d=>%d", guest, m.HostByGuest[guest])
	}
	return "{" + s + "}"
}

// hostMinor returns the host minor number for the guest minor number. If m is
// nil, minor numbers are not virtualized. Otherwise, a guest minor without a
// mapping has no host device.
func (m *MinorMapping) hostMinor(guest uint32) (uint32, bool) {
	if m == nil {
		return guest, true
	}
	host, ok := m.HostByGuest[guest]
	return host, ok
}

// translateCardInfo rewrites the host minor numbers that NV_ESC_CARD_INFO
// reports into guest minor numbers.
//
// The driver reports every GPU on the host, including GPUs the sandbox has no
// device file for. Those keep their entries, as they do without
// virtualization, but receive the lowest guest minor numbers not used by the
// mapping, in host minor order. This keeps the reported minor numbers unique,
// so a GPU outside the sandbox can never be reported at a mapped guest minor
// number, and opening its device file still fails because no such file
// exists.
func (m *MinorMapping) translateCardInfo(cards []nvgpu.IoctlCardInfo) {
	var unmapped []uint32
	for i := range cards {
		if cards[i].Valid == 0 {
			continue
		}
		if _, ok := m.GuestByHost[cards[i].MinorNumber]; !ok {
			unmapped = append(unmapped, cards[i].MinorNumber)
		}
	}
	slices.Sort(unmapped)
	guestByUnmappedHost := make(map[uint32]uint32, len(unmapped))
	next := uint32(0)
	for _, host := range unmapped {
		for {
			if _, used := m.HostByGuest[next]; !used {
				break
			}
			next++
		}
		guestByUnmappedHost[host] = next
		next++
	}
	for i := range cards {
		if cards[i].Valid == 0 {
			continue
		}
		if guest, ok := m.GuestByHost[cards[i].MinorNumber]; ok {
			cards[i].MinorNumber = guest
		} else {
			cards[i].MinorNumber = guestByUnmappedHost[cards[i].MinorNumber]
		}
	}
}

const (
	// CtxMinorMapping is a Context.Value key for the *MinorMapping that
	// replaces a restored nvproxy's saved mapping. The set of host GPUs may
	// change across restore; guest minor numbers, and therefore the
	// application's device files and open FDs, do not.
	CtxMinorMapping minorMappingContextID = iota
)

type minorMappingContextID int

// minorMappingFromContext returns the MinorMapping associated with ctx and
// whether one exists.
func minorMappingFromContext(ctx goContext.Context) (*MinorMapping, bool) {
	if v := ctx.Value(CtxMinorMapping); v != nil {
		return v.(*MinorMapping), true
	}
	return nil, false
}
