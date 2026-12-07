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
	"strings"
	"testing"
)

func TestNFSQualification(t *testing.T) {
	const mount = "42 1 0:174 / /mnt/client rw,nosuid - nfs4 storage:/ rw,vers=4.1,proto=rdma,sec=krb5\n"
	const stats = "device storage:/ mounted on /mnt/client with fstype nfs4 statvers=1.1\n\tnfsv4:\tsessions,pnfs=not configured,lease_time=10\n\tsec:\tflavor=6,pseudoflavor=390003\n\txprt:\trdma 0 1 2\n"
	for _, tc := range []struct {
		name, info, stats string
		ok                bool
	}{
		{"qualified", mount, stats, true},
		{"wrong mount ID", strings.Replace(mount, "42 ", "43 ", 1), stats, false},
		{"wrong device", strings.Replace(mount, "0:174", "0:175", 1), stats, false},
		{"wrong version", strings.Replace(mount, "4.1", "4.2", 1), stats, false},
		{"tcp", strings.Replace(mount, "proto=rdma", "proto=tcp", 1), stats, false},
		{"mixed transport options", strings.Replace(mount, "proto=rdma", "proto=tcp,proto=rdma", 1), stats, false},
		{"privacy", strings.Replace(mount, "sec=krb5", "sec=krb5p", 1), stats, false},
		{"other mount", mount, strings.Replace(stats, "/mnt/client ", "/mnt/client2 ", 1), false},
		{"other export", mount, strings.Replace(stats, "storage:/ ", "storage:/other ", 1), false},
		{"stacked mounts", mount, stats + stats, false},
		{"different transport negotiated", mount, strings.Replace(stats, "rdma ", "tcp ", 1), false},
		{"multiple transports", mount, stats + "xprt: tcp 0 1 2\n", false},
		{"unrelated TCP transport", mount, stats + "device tmpfs mounted on /tmp with fstype tmpfs\nxprt: tcp 1 2\n", true},
		{"auth sys", mount, strings.Replace(stats, "flavor=6,", "flavor=1,", 1), false},
		{"integrity", mount, strings.Replace(stats, "390003", "390004", 1), false},
		{"pNFS", mount, strings.Replace(stats, "not configured", "flexfiles", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := qualifyNFS(strings.NewReader(tc.info), strings.NewReader(tc.stats), 42, "0:174"); (err == nil) != tc.ok {
				t.Errorf("qualifyNFS returned %v, want success %t", err, tc.ok)
			}
		})
	}
}
