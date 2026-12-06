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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

// OpenNvidiaFSNode pins the host inode named by a validated assignment. It
// does not invoke the device's open method until its class and number match.
func OpenNvidiaFSNode(dev specs.LinuxDevice) (*os.File, error) {
	fd, err := unix.Open(dev.Path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	node := os.NewFile(uintptr(fd), dev.Path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		node.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || int64(unix.Major(st.Rdev)) != dev.Major || int64(unix.Minor(st.Rdev)) != dev.Minor {
		node.Close()
		return nil, fmt.Errorf("%s does not match OCI character device %d:%d", dev.Path, dev.Major, dev.Minor)
	}
	classDev := filepath.Join("/sys/class/nvidia-fs-class", filepath.Base(dev.Path), "dev")
	data, err := os.ReadFile(classDev)
	if err != nil {
		node.Close()
		return nil, err
	}
	if strings.TrimSpace(string(data)) != fmt.Sprintf("%d:%d", dev.Major, dev.Minor) {
		node.Close()
		return nil, fmt.Errorf("device number does not match %s", classDev)
	}
	return node, nil
}

// OpenNvidiaFSChannel opens one assigned channel to register the available DMA
// callbacks. Keeping it open pins the audited driver and its registrations for
// the sandbox lifetime, including periods with no guest channel open.
func OpenNvidiaFSChannel(spec *specs.Spec, channel uint32) (*os.File, error) {
	param, err := os.ReadFile("/sys/module/nvidia_fs/parameters/require_cap_sys_admin")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(param)) != "N" {
		return nil, fmt.Errorf("nvidia-fs requires host CAP_SYS_ADMIN")
	}
	for _, dev := range spec.Linux.Devices {
		if minor, ok := NvidiaFSMinor(dev.Path); ok && minor == channel {
			node, err := OpenNvidiaFSNode(dev)
			if err != nil {
				return nil, err
			}
			defer node.Close()
			return os.Open(fmt.Sprintf("/proc/self/fd/%d", node.Fd()))
		}
	}
	return nil, fmt.Errorf("missing nvidia-fs channel %d", channel)
}

// CollectNvidiaFSSettings snapshots metadata while an assigned channel is
// open. Only explicitly bound volumes can qualify for direct I/O.
func CollectNvidiaFSSettings(spec *specs.Spec, directFS bool, mounts []GoferMountConf) (*nvconf.NvidiaFSSettings, error) {
	cfg := &nvconf.NvidiaFSSettings{Volumes: make(map[string]nvconf.NvidiaFSVolume)}
	version, err := os.ReadFile("/sys/module/nvidia_fs/version")
	if err != nil {
		return nil, err
	}
	cfg.Version = strings.TrimSpace(string(version))
	if cfg.Version != nvconf.NvidiaFSVersion {
		return nil, fmt.Errorf("unsupported nvidia-fs version %q (want %s)", cfg.Version, nvconf.NvidiaFSVersion)
	}
	const proc = "/proc/driver/nvidia-fs/"
	modules, err := os.ReadFile(proc + "modules")
	if err != nil {
		return nil, err
	}
	cfg.Modules = string(modules)
	if directFS {
		if err := collectNvidiaFSVolumes(spec, mounts, cfg); err != nil {
			return nil, err
		}
	}
	peers := make(map[string]bool)
	for _, v := range cfg.Volumes {
		peers[filepath.Base(v.PCIPath)] = true
	}
	var gpus map[string]bool
	if len(peers) != 0 {
		gpus, err = nvidiaFSGPUAddresses(spec)
		if err != nil {
			return nil, err
		}
	}
	table, err := os.ReadFile(proc + "peer_distance")
	if err != nil {
		return nil, err
	}
	var routes map[string]bool
	cfg.PeerDistance, routes, err = nvidiaFSPeerDistance(string(table), gpus, peers)
	if err != nil {
		return nil, err
	}
	for src, v := range cfg.Volumes {
		if !routes[filepath.Base(v.PCIPath)] {
			delete(cfg.Volumes, src)
		}
	}
	// bridges contains the PCI addresses of bridges with ACS redirection.
	// Preserve this restriction for every route cuFile is allowed to see.
	if len(cfg.Volumes) != 0 {
		data, err := os.ReadFile(proc + "bridges")
		if err != nil {
			return nil, err
		}
		cfg.Bridges = string(data)
	}
	return cfg, nil
}

func collectNvidiaFSVolumes(spec *specs.Spec, mounts []GoferMountConf, cfg *nvconf.NvidiaFSSettings) error {
	idx := 1 // The first entry describes the rootfs.
	for _, m := range spec.Mounts {
		if !HasMountConfig(m) {
			continue
		}
		if idx >= len(mounts) {
			return fmt.Errorf("missing mount configuration for %s", m.Destination)
		}
		mc := mounts[idx]
		idx++
		if !IsGoferMount(m) || mc.ShouldUseOverlayfs() || !mc.ShouldUseLisafs() {
			continue
		}
		v, err := nvconf.DiscoverNvidiaFSVolume(m.Source, cfg.Modules)
		if err != nil {
			return fmt.Errorf("checking nvidia-fs storage at %q: %w", m.Source, err)
		}
		if v != nil {
			cfg.Volumes[m.Source] = *v
		}
	}
	return nil
}

func nvidiaFSGPUAddresses(spec *specs.Spec) (map[string]bool, error) {
	assigned := make(map[string]bool)
	for _, dev := range spec.Linux.Devices {
		if dev.Major == nvgpu.NV_MAJOR_DEVICE_NUMBER && (dev.Type == "u" || dev.Type == "c") && dev.Path == fmt.Sprintf("/dev/nvidia%d", dev.Minor) {
			assigned[strconv.FormatInt(dev.Minor, 10)] = true
		}
	}
	addresses := make(map[string]bool)
	infos, err := filepath.Glob("/proc/driver/nvidia/gpus/*/information")
	if err != nil {
		return nil, err
	}
	for _, info := range infos {
		data, err := os.ReadFile(info)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if minor, ok := strings.CutPrefix(line, "Device Minor:"); ok && assigned[strings.TrimSpace(minor)] {
				addresses[filepath.Base(filepath.Dir(info))] = true
			}
		}
	}
	return addresses, nil
}

func nvidiaFSPeerDistance(table string, gpus, peers map[string]bool) (string, map[string]bool, error) {
	header, rows, ok := strings.Cut(table, "\n")
	if !ok || strings.Join(strings.Fields(header), " ") != "gpu peer peerrank p2pdist link gen numa np2p class" {
		return "", nil, fmt.Errorf("unexpected nvidia-fs peer_distance header %q", header)
	}
	routes := make(map[string]bool)
	var result strings.Builder
	result.WriteString(header + "\n")
	for _, line := range strings.Split(rows, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 9 && gpus[fields[0]] && peers[fields[1]] && fields[8] == "nvme" {
			routes[fields[1]] = true
			fields[7] = "0" // The host's traffic counter includes other sandboxes.
			result.WriteString(strings.Join(fields, "\t") + "\n")
		}
	}
	return result.String(), routes, nil
}
