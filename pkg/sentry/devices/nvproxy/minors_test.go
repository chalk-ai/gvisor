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
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

func TestNewMinorMappingRejectsSharedHostMinor(t *testing.T) {
	if _, err := NewMinorMapping(map[uint32]uint32{0: 3, 1: 3}); err == nil {
		t.Fatalf("NewMinorMapping accepted two guest minors for host minor 3")
	}
	if _, err := NewMinorMapping(map[uint32]uint32{0: nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX + 1}); err == nil {
		t.Fatalf("NewMinorMapping accepted an out-of-range host minor")
	}
}

func TestHostMinor(t *testing.T) {
	var identity *MinorMapping
	if host, ok := identity.hostMinor(5); !ok || host != 5 {
		t.Errorf("nil mapping: hostMinor(5) = %d, %t; want 5, true", host, ok)
	}
	m, err := NewMinorMapping(map[uint32]uint32{0: 1})
	if err != nil {
		t.Fatal(err)
	}
	if host, ok := m.hostMinor(0); !ok || host != 1 {
		t.Errorf("hostMinor(0) = %d, %t; want 1, true", host, ok)
	}
	// Guest minor 1 is not the sandbox's GPU; it must not fall through to
	// host minor 1, which is.
	if _, ok := m.hostMinor(1); ok {
		t.Errorf("hostMinor(1) found a host device for an unmapped guest minor")
	}
}

func cardMinors(cards []nvgpu.IoctlCardInfo) []uint32 {
	var minors []uint32
	for _, card := range cards {
		if card.Valid != 0 {
			minors = append(minors, card.MinorNumber)
		}
	}
	return minors
}

func TestTranslateCardInfo(t *testing.T) {
	for _, test := range []struct {
		name        string
		hostByGuest map[uint32]uint32
		hostMinors  []uint32
		want        []uint32
	}{
		{
			// The second of two sandboxes on a two-GPU host.
			name:        "second GPU appears first",
			hostByGuest: map[uint32]uint32{0: 1},
			hostMinors:  []uint32{0, 1},
			want:        []uint32{1, 0},
		},
		{
			name:        "two GPUs out of four",
			hostByGuest: map[uint32]uint32{0: 2, 1: 3},
			hostMinors:  []uint32{0, 1, 2, 3},
			want:        []uint32{2, 3, 0, 1},
		},
		{
			// Driver order is not minor order (see gVisor issue 9389).
			name:        "unsorted driver order",
			hostByGuest: map[uint32]uint32{0: 3},
			hostMinors:  []uint32{2, 3, 0, 1},
			want:        []uint32{3, 0, 1, 2},
		},
		{
			name:        "identity",
			hostByGuest: map[uint32]uint32{0: 0, 1: 1},
			hostMinors:  []uint32{0, 1, 2},
			want:        []uint32{0, 1, 2},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, err := NewMinorMapping(test.hostByGuest)
			if err != nil {
				t.Fatal(err)
			}
			cards := make([]nvgpu.IoctlCardInfo, nvgpu.NV_MAX_DEVICES)
			for i, minor := range test.hostMinors {
				cards[i].Valid = 1
				cards[i].MinorNumber = minor
			}
			m.translateCardInfo(cards)
			got := cardMinors(cards)
			if !slices.Equal(got, test.want) {
				t.Errorf("translated minors = %v, want %v", got, test.want)
			}
			// Each guest minor number is reported once.
			sorted := slices.Clone(got)
			slices.Sort(sorted)
			if len(slices.Compact(sorted)) != len(got) {
				t.Errorf("translated minors %v repeat a minor number", got)
			}
		})
	}
}
