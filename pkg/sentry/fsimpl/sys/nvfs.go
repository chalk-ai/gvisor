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

package sys

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// addNvidiaFSVolumes projects only the block nodes named by eligible mounts
// and their parent namespace/controller. All files are immutable metadata.
func (fs *filesystem) addNvidiaFSVolumes(ctx context.Context, creds *auth.Credentials, root *rdmaDirTree, out *rdmaSysfsDirs, volumes []nvconf.NvidiaFSVolume) error {
	if len(volumes) == 0 {
		return nil
	}
	classBlock, classNVMe := map[string]string{}, map[string]string{}
	devBlock, disks, pciDevices := map[string]string{}, map[string]string{}, map[string]string{}
	nvmeDrivers := map[string]string{}
	virtioDevices := make(map[string]string)
	addBlock := func(rel, name, kind string, major, minor uint32, mounted bool) {
		d := root.get(rel)
		dev := fmt.Sprintf("%d:%d", major, minor)
		d.files["dev"] = dev + "\n"
		d.files["uevent"] = fmt.Sprintf("MAJOR=%d\nMINOR=%d\nDEVNAME=%s\nDEVTYPE=%s\n", major, minor, name, kind)
		// libudev imports these properties from the event. A synthetic
		// event avoids exposing the host udev database and its identifiers.
		if mounted {
			d.files["uevent"] += "ID_FS_TYPE=ext4\nID_FS_USAGE=filesystem\n"
		}
		d.symlinks["subsystem"] = strings.Repeat("../", strings.Count(rel, "/")+1) + "class/block"
		devBlock[dev] = "../../" + rel
		classBlock[name] = "../../" + rel
	}
	for _, v := range volumes {
		if !v.Valid() {
			return fmt.Errorf("invalid nvidia-fs block device %q", v.Name)
		}
		bdf := path.Base(v.PCIPath)
		pciDevices[bdf] = "../../../" + v.PCIPath
		var disk, diskPath string
		var major, minor uint32
		if b := v.Virtio; b != nil {
			busPath := path.Join(v.PCIPath, b.Device)
			bus := root.get(busPath)
			toSys := strings.Repeat("../", strings.Count(busPath, "/")+1)
			bus.symlinks["subsystem"] = toSys + "bus/virtio"
			bus.symlinks["driver"] = toSys + "bus/virtio/drivers/virtio_blk"
			bus.files["uevent"] = "DRIVER=virtio_blk\n"
			virtioDevices[b.Device] = busPath
			disk, major, minor = b.Disk, b.DiskMajor, b.DiskMinor
			diskPath = path.Join(busPath, "block", disk)
			root.get(diskPath).symlinks["device"] = "../.."
		} else {

			pci := root.get(v.PCIPath)

			toSys := strings.Repeat("../", strings.Count(v.PCIPath, "/")+1)
			pci.symlinks["subsystem"] = toSys + "bus/pci"
			pci.symlinks["driver"] = toSys + "bus/pci/drivers/nvme"
			pci.files["uevent"] = "DRIVER=nvme\nPCI_CLASS=10802\nPCI_SLOT_NAME=" + bdf + "\n"
			pci.files["class"] = "0x010802\n"
			nvmeDrivers[bdf] = "../../../../" + v.PCIPath
			controller := path.Join(v.PCIPath, "nvme", v.Controller)
			ctrl := root.get(controller)
			ctrl.files["transport"] = "pcie\n"
			ctrl.files["address"] = bdf + "\n"
			ctrl.files["model"] = v.Model + "\n"
			ctrl.files["uevent"] = "NVME_TRTYPE=pcie\n"
			ctrl.symlinks["device"] = "../.."
			ctrl.symlinks["subsystem"] = "../../" + toSys + "class/nvme"
			classNVMe[v.Controller] = "../../" + controller

			disk, major, minor = v.Namespace, v.NamespaceMajor, v.NamespaceMinor
			diskPath = path.Join(controller, disk)
			root.get(diskPath).symlinks["device"] = ".."
			root.get(diskPath + "/integrity").files["device_is_integrity_capable"] = "0\n"
			root.get(diskPath).files["wwid"] = v.WWID + "\n"
			root.get(diskPath).files["nsid"] = strconv.FormatUint(uint64(v.NamespaceID), 10) + "\n"
		}
		root.get(diskPath + "/queue").files["logical_block_size"] = strconv.FormatUint(uint64(v.LogicalBlockSize), 10) + "\n"
		disks[disk] = "../" + diskPath
		addBlock(diskPath, disk, "disk", major, minor, v.Partition == 0)
		if v.Partition != 0 {
			part := path.Join(diskPath, v.Name)
			addBlock(part, v.Name, "partition", v.Major, v.Minor, true)
			root.get(part).files["partition"] = strconv.FormatUint(uint64(v.Partition), 10) + "\n"
		}
	}
	out.block = fs.symlinkFarm(ctx, creds, disks)
	out.devBlock = fs.symlinkFarm(ctx, creds, devBlock)
	out.class["block"] = fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, classBlock))
	if len(classNVMe) != 0 {
		out.class["nvme"] = fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, classNVMe))
		out.busPCIDrivers["nvme"] = fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, nvmeDrivers))
	}
	for name, link := range fs.symlinkFarm(ctx, creds, pciDevices) {
		out.busPCIDevices[name] = link
	}
	if len(virtioDevices) != 0 {
		devices, drivers := map[string]string{}, map[string]string{}
		for name, rel := range virtioDevices {
			devices[name] = "../../../" + rel
			drivers[name] = "../../../../" + rel
		}
		out.busVirtio = fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{
			"devices": fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, devices)),
			"drivers": fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{
				"virtio_blk": fs.newDir(ctx, creds, defaultSysDirMode, fs.symlinkFarm(ctx, creds, drivers)),
			}),
		})
	}
	return nil
}
