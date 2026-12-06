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
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// NvidiaFSVolume describes an explicitly mounted ext4 volume backed by one
// local PCI NVMe namespace (or a partition on that namespace). PCIPath is the
// path of its controller's PCI function relative to /sys. No device access is
// granted by this metadata.
type NvidiaFSVolume struct {
	Major, Minor                             uint32
	Name, Filesystem                         string
	NamespaceMajor, NamespaceMinor           uint32
	Controller, Namespace, PCIPath           string
	LogicalBlockSize, NamespaceID, Partition uint32
	Model, WWID                              string
}

var nvfsNamespaceName = regexp.MustCompile(`^(nvme(?:0|[1-9][0-9]*))n([1-9][0-9]*)(?:p([1-9][0-9]*))?$`)
var nvfsPCIPath = regexp.MustCompile(`^devices/pci[0-9a-f]{4,}:[0-9a-f]{2}(/[0-9a-f]{4,}:[0-9a-f]{2}:[0-9a-f]{2}[.][0-7])+$`)

// Valid reports whether the snapshot contains a consistent local NVMe device.
// The PCI path and device names are used when constructing synthetic symlinks.
func (v *NvidiaFSVolume) Valid() bool {
	m := nvfsNamespaceName.FindStringSubmatch(v.Name)
	if m == nil || v.Filesystem != "ext4" || v.Controller != m[1] || v.Namespace != m[1]+"n"+m[2] ||
		!nvfsPCIPath.MatchString(v.PCIPath) || v.Major == 0 || v.NamespaceMajor == 0 ||
		v.NamespaceID == 0 || v.LogicalBlockSize == 0 || v.LogicalBlockSize&(v.LogicalBlockSize-1) != 0 {
		return false
	}
	if v.Partition == 0 {
		return m[3] == "" && v.Major == v.NamespaceMajor && v.Minor == v.NamespaceMinor
	}
	return m[3] == strconv.FormatUint(uint64(v.Partition), 10) && (v.Major != v.NamespaceMajor || v.Minor != v.NamespaceMinor)
}

// DiscoverNvidiaFSVolume checks the filesystem pinned by the supplied host
// bind source. Missing NVMe integration and other storage types are ordinary
// unsupported mounts and return (nil, nil).
func DiscoverNvidiaFSVolume(source, modules string) (*NvidiaFSVolume, error) {
	nvme := false
	for _, line := range strings.Split(modules, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if ok && key == "nvme" && strings.TrimSpace(val) != "" {
			nvme = true
			break
		}
	}
	if !nvme {
		return nil, nil
	}
	fd, err := unix.Open(source, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &st); err != nil {
		return nil, err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 || st.Dev_major == 0 {
		return nil, nil
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return nil, err
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC {
		return nil, nil
	}
	mounts, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer mounts.Close()
	dev := fmt.Sprintf("%d:%d", st.Dev_major, st.Dev_minor)
	ext4, err := nvfsExt4Mount(mounts, st.Mnt_id, dev)
	if err != nil || !ext4 {
		return nil, err
	}
	vol, err := collectNVFSBlock("/sys", st.Dev_major, st.Dev_minor)
	if err != nil || vol == nil {
		return nil, err
	}
	// mountinfo omits default superblock options on modern kernels. The ext4
	// proc file reports the effective mode, including implicit data=ordered.
	opts, err := os.Open(filepath.Join("/proc/fs/ext4", vol.Name, "options"))
	if os.IsNotExist(err) || os.IsPermission(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer opts.Close()
	ordered, err := nvfsOrderedData(opts)
	if err != nil || !ordered {
		return nil, err
	}
	return vol, nil
}

func nvfsOrderedData(opts io.Reader) (bool, error) {
	scan := bufio.NewScanner(opts)
	for scan.Scan() {
		if strings.HasPrefix(scan.Text(), "data=") {
			return scan.Text() == "data=ordered", nil
		}
	}
	return false, scan.Err()
}

func nvfsExt4Mount(mounts io.Reader, mountID uint64, dev string) (bool, error) {
	id := strconv.FormatUint(mountID, 10)
	scan := bufio.NewScanner(mounts)
	// mount options can exceed bufio's default line size.
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		first, last, ok := strings.Cut(scan.Text(), " - ")
		if !ok {
			continue
		}
		fields := strings.Fields(first)
		if len(fields) < 6 || fields[0] != id || fields[2] != dev {
			continue
		}
		fs, _, _ := strings.Cut(last, " ")
		return fs == "ext4", nil
	}
	return false, scan.Err()
}

func readNVFSAttr(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if len(b) > 256 || strings.ContainsAny(s, "\x00\r\n") {
		return "", fmt.Errorf("invalid NVMe attribute %q", path)
	}
	return s, nil
}

func readNVFSUint(path string) (uint32, error) {
	s, err := readNVFSAttr(path)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err
}

func nvfsDevNumbers(path string) (uint32, uint32, error) {
	s, err := readNVFSAttr(path)
	if err != nil {
		return 0, 0, err
	}
	a, b, ok := strings.Cut(s, ":")
	major, e1 := strconv.ParseUint(a, 10, 32)
	minor, e2 := strconv.ParseUint(b, 10, 32)
	if !ok || e1 != nil || e2 != nil || major == 0 {
		return 0, 0, fmt.Errorf("invalid NVMe device number %q", s)
	}
	return uint32(major), uint32(minor), nil
}

func collectNVFSBlock(sysRoot string, major, minor uint32) (*NvidiaFSVolume, error) {
	block, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "dev", "block", fmt.Sprintf("%d:%d", major, minor)))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	name := filepath.Base(block)
	m := nvfsNamespaceName.FindStringSubmatch(name)
	if m == nil {
		return nil, nil
	}
	ns := m[1] + "n" + m[2]
	nsPath := block
	vol := &NvidiaFSVolume{Major: major, Minor: minor, Name: name, Filesystem: "ext4", Controller: m[1], Namespace: ns}
	if m[3] != "" {
		nsPath = filepath.Dir(block)
		part, err := readNVFSUint(filepath.Join(block, "partition"))
		if err != nil {
			return nil, err
		}
		if strconv.FormatUint(uint64(part), 10) != m[3] {
			return nil, nil
		}
		vol.Partition = part
	}
	ctrl := filepath.Dir(nsPath)
	nvme := filepath.Dir(ctrl)
	pci := filepath.Dir(nvme)
	rel, err := filepath.Rel(sysRoot, pci)
	if err != nil {
		return nil, err
	}
	if filepath.Base(nsPath) != ns || filepath.Base(ctrl) != m[1] || filepath.Base(nvme) != "nvme" || !nvfsPCIPath.MatchString(rel) {
		return nil, nil
	}
	transport, err := readNVFSAttr(filepath.Join(ctrl, "transport"))
	if err != nil {
		return nil, err
	}
	driver, err := filepath.EvalSymlinks(filepath.Join(pci, "driver"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	class, err := readNVFSAttr(filepath.Join(pci, "class"))
	if err != nil {
		return nil, err
	}
	if class != "0x010802" || transport != "pcie" || driver != filepath.Join(sysRoot, "bus", "pci", "drivers", "nvme") {
		return nil, nil
	}
	actualMajor, actualMinor, err := nvfsDevNumbers(filepath.Join(block, "dev"))
	if err != nil {
		return nil, err
	}
	if actualMajor != major || actualMinor != minor {
		return nil, nil
	}
	vol.PCIPath = rel
	vol.NamespaceMajor, vol.NamespaceMinor, err = nvfsDevNumbers(filepath.Join(nsPath, "dev"))
	if err != nil {
		return nil, err
	}
	// Block integrity metadata is processed by the CPU. NVIDIA does not
	// support direct transfers on integrity-capable NVMe namespaces.
	integrity, err := readNVFSUint(filepath.Join(nsPath, "integrity", "device_is_integrity_capable"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if integrity != 0 {
		return nil, nil
	}
	vol.LogicalBlockSize, err = readNVFSUint(filepath.Join(nsPath, "queue", "logical_block_size"))
	if err != nil {
		return nil, err
	}
	if vol.LogicalBlockSize == 0 || vol.LogicalBlockSize&(vol.LogicalBlockSize-1) != 0 {
		return nil, nil
	}
	vol.NamespaceID, err = readNVFSUint(filepath.Join(nsPath, "nsid"))
	if err != nil {
		return nil, err
	}
	if vol.NamespaceID == 0 {
		return nil, nil
	}
	vol.Model, err = readNVFSAttr(filepath.Join(ctrl, "model"))
	if err != nil {
		return nil, err
	}
	vol.WWID, err = readNVFSAttr(filepath.Join(nsPath, "wwid"))
	if err != nil {
		return nil, err
	}
	if !vol.Valid() {
		return nil, nil
	}
	return vol, nil
}
