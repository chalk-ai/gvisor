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

package nvconf

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNVFSBlockQualification(t *testing.T) {
	sys := t.TempDir()
	pci := "devices/pci0000:00/0000:00:03.0/0000:04:00.0"
	ctrl := pci + "/nvme/nvme4"
	ns := ctrl + "/nvme4n7"
	part := ns + "/nvme4n7p2"
	write := func(rel, value string) {
		t.Helper()
		dst := filepath.Join(sys, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(value+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(rel, target string) {
		t.Helper()
		dst := filepath.Join(sys, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(sys, target), dst); err != nil {
			t.Fatal(err)
		}
	}
	attrs := map[string]string{
		pci + "/class":                   "0x010802",
		ctrl + "/transport":              "pcie",
		ctrl + "/model":                  "NVMe drive",
		ns + "/dev":                      "259:9",
		ns + "/queue/logical_block_size": "4096",
		ns + "/integrity/device_is_integrity_capable": "0",
		ns + "/nsid":                "7",
		ns + "/wwid":                "eui.123",
		part + "/dev":               "259:19",
		part + "/partition":         "2",
		"bus/pci/drivers/nvme/test": "",
	}
	for attr, value := range attrs {
		write(attr, value)
	}
	link(pci+"/driver", "bus/pci/drivers/nvme")
	link("dev/block/259:9", ns)
	link("dev/block/259:19", part)
	for _, minor := range []uint32{9, 19} {
		v, err := collectNVFSBlock(sys, 259, minor, true)
		if err != nil || v == nil || v.Major != 259 || v.Minor != minor || v.Namespace != "nvme4n7" || v.PCIPath != pci || v.Filesystem != "ext4" {
			t.Fatalf("qualify %d: %+v, %v", minor, v, err)
		}
		if (minor == 19) != (v.Partition == 2) {
			t.Errorf("incorrect partition in %+v", v)
		}
	}
	write(ns+"/integrity/device_is_integrity_capable", "1")
	if v, err := collectNVFSBlock(sys, 259, 19, true); err != nil || v != nil {
		t.Fatalf("integrity-capable namespace: %+v, %v", v, err)
	}
	write(ns+"/integrity/device_is_integrity_capable", "0")
	// An alias with a matching name or an NVMe-oF device is not a PCI namespace.
	write("devices/virtual/block/nvme4n7/dev", "259:8")
	link("dev/block/259:8", "devices/virtual/block/nvme4n7")
	if v, err := collectNVFSBlock(sys, 259, 19, false); v != nil || err != nil {
		t.Errorf("unregistered NVMe accepted: %+v, %v", v, err)
	}
	write(ctrl+"/transport", "tcp")
	for _, minor := range []uint32{8, 9, 19} {
		if v, err := collectNVFSBlock(sys, 259, minor, true); v != nil || err != nil {
			t.Errorf("unqualified device %d: %+v, %v", minor, v, err)
		}
	}
	bus := pci + "/virtio6"
	disk := bus + "/block/vdc"
	write(disk+"/dev", "253:32")
	write(disk+"/vdc1/dev", "253:33")
	write(disk+"/vdc1/partition", "1")
	write(disk+"/queue/logical_block_size", "512")
	write("bus/virtio/drivers/virtio_blk/test", "")
	link(bus+"/driver", "bus/virtio/drivers/virtio_blk")
	link("dev/block/253:32", disk)
	link("dev/block/253:33", disk+"/vdc1")
	for _, minor := range []uint32{32, 33} {
		v, err := collectNVFSBlock(sys, 253, minor, false)
		if err != nil || v == nil || !v.Valid() || v.Virtio == nil ||
			v.Virtio.Disk != "vdc" || v.Virtio.Device != "virtio6" || v.Virtio.DiskMajor != 253 || v.Virtio.DiskMinor != 32 ||
			v.Minor != minor || v.Partition != minor-32 || v.LogicalBlockSize != 512 {
			t.Fatalf("virtio-blk 253:%d = %+v, %v", minor, v, err)
		}
	}
	write(disk+"/vdc1/partition", "2")
	if v, err := collectNVFSBlock(sys, 253, 33, true); v != nil || err != nil {
		t.Errorf("inconsistent virtio partition accepted: %+v, %v", v, err)
	}
	if err := os.Remove(filepath.Join(sys, bus, "driver")); err != nil {
		t.Fatal(err)
	}
	link(bus+"/driver", "bus/pci/drivers/nvme")
	if v, err := collectNVFSBlock(sys, 253, 32, true); v != nil || err != nil {
		t.Errorf("wrong virtio driver accepted: %+v, %v", v, err)
	}
}

func TestNVFSExt4MountIdentity(t *testing.T) {
	for _, tc := range []struct {
		id      uint64
		dev, fs string
		want    bool
	}{
		{13, "259:9", "ext4", true},
		{12, "259:9", "ext4", false},
		{13, "259:8", "ext4", false},
		{13, "259:9", "ext3", false},
		{13, "259:9", "xfs", false},
	} {
		line := fmt.Sprintf("13 1 259:9 / /data rw shared:2 - %s /dev/nvme4n7 rw\n", tc.fs)
		got, err := nvfsExt4Mount(strings.NewReader(line), tc.id, tc.dev)
		if got != tc.want || err != nil {
			t.Errorf("%+v: got %t,%v", tc, got, err)
		}
	}
}

func TestNVFSOrderedJournal(t *testing.T) {
	for _, tc := range []struct {
		options string
		want    bool
	}{
		{"delalloc\ndata=ordered\nbarrier\n", true},
		{"data=writeback\n", false},
		{"data=journal\n", false},
		{"delalloc\n", false},
	} {
		got, err := nvfsOrderedData(strings.NewReader(tc.options))
		if err != nil || got != tc.want {
			t.Errorf("options %q: %t, %v", tc.options, got, err)
		}
	}
}
