// Copyright 2020 The gVisor Authors.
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

package gofer

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestDestroyIdempotent(t *testing.T) {
	ctx := contexttest.Context(t)
	fs := filesystem{
		mf:         pgalloc.MemoryFileFromContext(ctx),
		inoByKey:   make(map[inoKey]uint64),
		inodeByKey: make(map[inoKey]*inode),
		clock:      ktime.RealtimeClockFromContext(ctx),
		// There is no VFS to allocate device numbers from.
		devMinorByHostDev: map[uint64]uint32{0: 1},
		// Test relies on no dentry being held in the cache.
		dentryCache: &dentryCache{maxCachedDentries: 0},
		client:      &lisafs.Client{},
	}

	parentInode := lisafs.Inode{
		ControlFD: 1,
		Stat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE,
			Mode: linux.S_IFDIR | 0666,
		},
	}
	parent, err := fs.newLisafsDentry(ctx, &parentInode)
	if err != nil {
		t.Fatalf("fs.newDentry(): %v", err)
	}

	childInode := lisafs.Inode{
		ControlFD: 2,
		Stat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_SIZE,
			Mode: linux.S_IFREG | 0666,
			Size: 0,
		},
	}

	child, err := fs.newLisafsDentry(ctx, &childInode)
	if err != nil {
		t.Fatalf("fs.newDentry(): %v", err)
	}
	parent.opMu.Lock()
	parent.childrenMu.Lock()
	parent.cacheNewChildLocked(child, "child")
	parent.childrenMu.Unlock()
	parent.opMu.Unlock()

	fs.renameMu.Lock()
	defer fs.renameMu.Unlock()
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	if got := child.refs.Load(); got != -1 {
		t.Fatalf("child.refs=%d, want: -1", got)
	}
	// Parent will also be destroyed when child reference is removed.
	if got := parent.refs.Load(); got != -1 {
		t.Fatalf("parent.refs=%d, want: -1", got)
	}
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
}

func TestStringFixedCache(t *testing.T) {
	names := []string{"a", "b", "c"}
	cache := stringFixedCache{}

	cache.init(uint64(len(names)))
	if inited := cache.isInited(); !inited {
		t.Fatalf("cache.isInited(): %v, want: true", inited)
	}
	for _, s := range names {
		victim := cache.add(s)
		if victim != "" {
			t.Fatalf("cache.add(): %v, want: \"\"", victim)
		}
	}
	for _, s := range names {
		victim := cache.add("something")
		if victim != s {
			t.Fatalf("cache.add(): %v, want: %v", victim, s)
		}
	}
}

func TestXattrCacheValues(t *testing.T) {
	ino := &inode{}

	// 1. Initial state
	if _, _, found := ino.xattrCache.get("user.foo"); found {
		t.Errorf("get(user.foo) got found=true, want false")
	}

	// 2. Cache present xattr
	ino.xattrCache.add("user.foo", "bar")
	val, negative, found := ino.xattrCache.get("user.foo")
	if !found || negative || val != "bar" {
		t.Errorf("get(user.foo) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "bar")
	}

	// 3. Cache negative xattr
	ino.xattrCache.addNegative("user.neg")
	val, negative, found = ino.xattrCache.get("user.neg")
	if !found || !negative || val != "" {
		t.Errorf("get(user.neg) = (%q, %v, %v), want (%q, true, true)", val, negative, found, "")
	}

	// Overwrite negative xattr with present xattr
	ino.xattrCache.add("user.neg", "baz")
	val, negative, found = ino.xattrCache.get("user.neg")
	if !found || negative || val != "baz" {
		t.Errorf("get(user.neg) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "baz")
	}

	// 4. Overlay opaque xattr
	ino.xattrCache.addNegative(xattrOverlayOpaque)
	val, negative, found = ino.xattrCache.get(xattrOverlayOpaque)
	if !found || !negative || val != "" {
		t.Errorf("get(xattrOverlayOpaque) = (%q, %v, %v), want (%q, true, true)", val, negative, found, "")
	}

	// Overwrite overlay opaque xattr with present xattr
	ino.xattrCache.add(xattrOverlayOpaque, "y")
	val, negative, found = ino.xattrCache.get(xattrOverlayOpaque)
	if !found || negative || val != "y" {
		t.Errorf("get(xattrOverlayOpaque) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "y")
	}
}

func TestXattrCacheList(t *testing.T) {
	ino := &inode{}

	// 1. Initial state
	if _, found := ino.xattrCache.getList(); found {
		t.Errorf("getList() got found=true, want false")
	}

	// 2. Cache empty list
	ino.xattrCache.setList([]string{})
	list, found := ino.xattrCache.getList()
	if !found || len(list) != 0 {
		t.Errorf("getList() = (%v, %v), want ([], true)", list, found)
	}

	// 3. Cache non-empty list
	initialList := []string{"user.foo", "user.bar"}
	ino.xattrCache.setList(initialList)
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, initialList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, initialList)
	}

	// 4. Cache new xattr updates list
	ino.xattrCache.add("user.baz", "val")
	wantList := []string{"user.foo", "user.bar", "user.baz"}
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}

	// 5. Cache existing xattr does not duplicate in list
	ino.xattrCache.add("user.foo", "val2")
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}

	// 6. Cache negative xattr removes from list
	ino.xattrCache.addNegative("user.bar")
	wantList = []string{"user.foo", "user.baz"}
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}
}

type recycledInoConnImpl struct {
	mu         sync.Mutex
	rootStat   lisafs.Statx
	targetStat lisafs.Statx
	rootPath   string
}

func (s *recycledInoConnImpl) getTargetStat() lisafs.Statx {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.targetStat
}

func (s *recycledInoConnImpl) setTargetStat(st lisafs.Statx) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targetStat = st
}

// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (s *recycledInoConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	hostFD := -1
	if s.rootPath != "" {
		var err error
		hostFD, err = unix.Open(s.rootPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, lisafs.Statx{}, -1, err
		}
	}
	mountNode.IncRef()
	fd := &recycledInoControlFD{connImpl: s, isRoot: true, stat: s.rootStat}
	fd.Init(c, mountNode, linux.ModeDirectory, fd)
	return fd.FD(), s.rootStat, hostFD, nil
}

func (s *recycledInoConnImpl) MaxMessageSize() uint32 {
	return lisafs.MaxMessageSize()
}

func (s *recycledInoConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.FStat,
		lisafs.Walk,
		lisafs.WalkStat,
		lisafs.OpenAt,
		lisafs.Close,
		lisafs.Flush,
	}
}

type recycledInoControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	connImpl *recycledInoConnImpl
	isRoot   bool
	stat     lisafs.Statx
}

func (fd *recycledInoControlFD) FD() *lisafs.ControlFD { return &fd.ControlFD }
func (fd *recycledInoControlFD) Close()                {}

func (fd *recycledInoControlFD) Stat() (lisafs.Statx, error) {
	if fd.isRoot {
		return fd.connImpl.rootStat, nil
	}
	return fd.stat, nil
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *recycledInoControlFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	if !fd.isRoot || (name != "target" && name != "target_link") {
		return nil, lisafs.Statx{}, unix.ENOENT
	}
	st := fd.connImpl.getTargetStat()
	var childNode *lisafs.Node
	fd.Node().WithChildrenMu(func() {
		childNode = fd.Node().LookupChildLocked(name)
		if childNode == nil {
			childNode = &lisafs.Node{}
			childNode.InitLocked(name, fd.Node())
		} else {
			childNode.IncRef()
		}
	})
	child := &recycledInoControlFD{connImpl: fd.connImpl, stat: st}
	// Conn returns fd.ControlFD.conn, whose server rename lock is required
	// on entry; checklocks does not retain that identity across the getter.
	child.Init(fd.Conn(), childNode, linux.FileMode(st.Mode), child) // +checklocksignore
	return child.FD(), st, nil
}

func (fd *recycledInoControlFD) WalkStat(path lisafs.StringArray, recordStat func(lisafs.Statx)) error {
	curIsRoot := fd.isRoot
	for i, comp := range path {
		if i == 0 && comp == "" {
			if curIsRoot {
				recordStat(fd.connImpl.rootStat)
			} else {
				recordStat(fd.stat)
			}
			continue
		}
		if curIsRoot && (comp == "target" || comp == "target_link") {
			recordStat(fd.connImpl.getTargetStat())
			curIsRoot = false
			continue
		}
		break
	}
	return nil
}

func (fd *recycledInoControlFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	ofd := &recycledInoOpenFD{stat: fd.stat}
	ofd.Init(fd.FD(), flags, ofd)
	return &ofd.OpenFD, -1, nil
}

type recycledInoOpenFD struct {
	lisafs.OpenFD
	lisafs.OpenFDImpl
	stat lisafs.Statx
}

func (fd *recycledInoOpenFD) FD() *lisafs.OpenFD          { return &fd.OpenFD }
func (fd *recycledInoOpenFD) Close()                      {}
func (fd *recycledInoOpenFD) Stat() (lisafs.Statx, error) { return fd.stat, nil }

func mountTestLisafsFS(t *testing.T, targetStat lisafs.Statx) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	return mountTestLisafsFSWithOpts(t, targetStat, "")
}

func mountTestLisafsFSWithOpts(t *testing.T, targetStat lisafs.Statx, extraOpts string) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	return mountTestGoferFS(t, targetStat, extraOpts, "")
}

func mountTestGoferFS(t *testing.T, targetStat lisafs.Statx, extraOpts, rootPath string, devices ...NvidiaFSBlockDevice) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)

	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair: %v", err)
	}

	srv := lisafs.NewServer()
	t.Cleanup(func() { srv.Destroy() })

	connImpl := &recycledInoConnImpl{
		rootStat: lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
			Mode:     linux.S_IFDIR | 0755,
			DevMajor: 0,
			DevMinor: 1,
			Ino:      1,
		},
		targetStat: targetStat,
		rootPath:   rootPath,
	}
	conn, err := srv.CreateConnection(serverSock, "/", lisafs.ConnectionOpts{WalkStatSupported: true}, connImpl)
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("srv.CreateConnection: %v", err)
	}
	srv.StartConnection(conn)
	t.Cleanup(func() { srv.Wait() })

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		clientSock.Close()
		t.Fatalf("vfsObj.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})

	sockFD, err := clientSock.Release()
	if err != nil {
		t.Fatalf("clientSock.Release: %v", err)
	}
	data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,cache=remote_revalidating", sockFD, sockFD)
	if extraOpts != "" {
		data += "," + extraOpts
	}
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:         data,
			InternalData: InternalFilesystemOptions{NvidiaFSDevices: devices},
		},
	}, nil)
	if err != nil {
		_ = unix.Close(sockFD)
		t.Fatalf("NewMountNamespace: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })

	root := mntns.Root(ctx)
	t.Cleanup(func() { root.DecRef(ctx) })
	return ctx, creds, connImpl, vfsObj, root
}

// TestOpenAtRecycledInoTypeChange reproduces host inode number recycling across
// file types end-to-end through vfs.VirtualFilesystem.OpenAt with zero open FDs
// held by the application.
func TestOpenAtRecycledInoTypeChange(t *testing.T) {
	ctx, creds, connImpl, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
		Mode:     linux.S_IFSOCK | 0777,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      42,
	})

	pop := vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("target"),
	}

	// 1. Stat "/target" while it is a Unix domain socket (ino=42). Even
	// with no open FD, dcache retains the dentry and fs.inodeByKey retains
	// the socket inode.
	st, err := vfsObj.StatAt(ctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("StatAt(socket): %v", err)
	}
	if got := st.Mode & linux.S_IFMT; got != linux.S_IFSOCK {
		t.Fatalf("StatAt(socket) mode = %#o, want %#o", got, linux.S_IFSOCK)
	}

	// 2. Host unlinks "/target" and creates a regular file at "/target"
	// that reuses host st_ino=42.
	connImpl.setTargetStat(lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0644,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      42,
		Size:     64,
	})

	// 3. OpenAt("/target"): doRevalidationLisafs invalidates the old socket
	// dentry (deferring its destruction in ds until OpenAt returns), and
	// stepLocked -> newLisafsDentry immediately walks the new regular file
	// and hits the still-cached socket inode in fs.inodeByKey.
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(regular): %v", err)
	}
	defer fd.DecRef(ctx)

	regStat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("fd.Stat(regular): %v", err)
	}
	if got := regStat.Mode & linux.S_IFMT; got != linux.S_IFREG {
		t.Fatalf("fd.Stat(regular) mode = %#o, want %#o", got, linux.S_IFREG)
	}
	if regStat.Size != 64 {
		t.Fatalf("fd.Stat(regular) size = %d, want 64", regStat.Size)
	}

	// 4. Verify that destroying the superseded socket dentry at the end of
	// OpenAt did not evict the new regular inode from fs.inodeByKey, and
	// that walking a second hard link refreshes the shared inode's size.
	connImpl.setTargetStat(lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0644,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      42,
		Size:     256,
	})
	linkPop := vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("target_link"),
	}
	linkFD, err := vfsObj.OpenAt(ctx, creds, &linkPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(target_link): %v", err)
	}
	defer linkFD.DecRef(ctx)

	regInode := fd.Dentry().Impl().(*dentry).inode
	linkInode := linkFD.Dentry().Impl().(*dentry).inode
	if linkInode != regInode {
		t.Fatalf("hard link did not share replacement *gofer.inode")
	}
	if got := regInode.size.Load(); got != 256 {
		t.Fatalf("regInode.size = %d, want 256", got)
	}
}

type recordingMappingSpace struct {
	inv []hostarch.AddrRange
}

func (ms *recordingMappingSpace) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	ms.inv = append(ms.inv, ar)
}

func TestNvidiaFSInodeEligibility(t *testing.T) {
	dev := NvidiaFSBlockDevice{Major: 259, Minor: 2}
	direct := unix.Statx_t{
		Dev_major: 259, Dev_minor: 2, Mode: unix.S_IFREG | 0600,
		Mask: unix.STATX_TYPE | unix.STATX_DIOALIGN, Dio_mem_align: 512, Dio_offset_align: 4096,
	}
	if !dev.allowsDirectIO(&direct) {
		t.Fatal("eligible inode rejected")
	}
	for name, change := range map[string]func(*unix.Statx_t){
		"other device":      func(st *unix.Statx_t) { st.Dev_minor++ },
		"block node":        func(st *unix.Statx_t) { st.Mode = unix.S_IFBLK },
		"unknown alignment": func(st *unix.Statx_t) { st.Mask &^= unix.STATX_DIOALIGN },
		"buffered inode":    func(st *unix.Statx_t) { st.Dio_mem_align = 0 },
		"unaligned offset":  func(st *unix.Statx_t) { st.Dio_offset_align = 8192 },
		"encrypted":         func(st *unix.Statx_t) { st.Attributes = unix.STATX_ATTR_ENCRYPTED },
		"dax":               func(st *unix.Statx_t) { st.Attributes = unix.STATX_ATTR_DAX },
		"verity":            func(st *unix.Statx_t) { st.Attributes = unix.STATX_ATTR_VERITY },
		"append-only":       func(st *unix.Statx_t) { st.Attributes = unix.STATX_ATTR_APPEND },
		"immutable":         func(st *unix.Statx_t) { st.Attributes = unix.STATX_ATTR_IMMUTABLE },
	} {
		st := direct
		change(&st)
		if dev.allowsDirectIO(&st) {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestNvidiaFSDirectFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data")
	if err := os.WriteFile(path, nil, 0666); err != nil {
		t.Fatal(err)
	}
	probe, err := unix.Open(path, unix.O_DIRECT|unix.O_RDWR, 0)
	if err == unix.EINVAL || err == unix.EOPNOTSUPP {
		t.Skipf("temporary directory does not support O_DIRECT: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(probe)
	var original unix.Stat_t
	if err := unix.Fstat(probe, &original); err != nil {
		t.Fatal(err)
	}
	procFD, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldProcFD := procSelfFD
	SetProcSelfFD(procFD)
	t.Cleanup(func() {
		SetProcSelfFD(oldProcFD)
		unix.Close(procFD)
	})
	dev := NvidiaFSBlockDevice{
		Major: unix.Major(original.Dev), Minor: unix.Minor(original.Dev),
		Name: "nvme14n2p1", FSType: "ext4", DirectIO: true,
	}
	// An unassigned mount of the same host directory keeps its guest identity
	// and cannot supply a storage FD, even when the host supports direct I/O.
	uc, ucreds, _, uvfs, uroot := mountTestGoferFS(t, lisafs.Statx{}, moptDirectfs, dir)
	ucreds = auth.NewUserCredentials(auth.KUID(original.Uid), auth.KGID(original.Gid), nil, nil, ucreds.UserNamespace)
	upath := vfs.PathOperation{Root: uroot, Start: uroot, Path: fspath.Parse("data")}
	unassigned, err := uvfs.OpenAt(uc, ucreds, &upath, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECT})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unassigned.DecRef(uc) })
	if fs, err := uvfs.StatFSAt(uc, ucreds, &upath); err != nil || fs.Type != linux.V9FS_MAGIC {
		t.Fatalf("unassigned statfs: %#x, %v", fs.Type, err)
	}
	if stat, err := unassigned.Stat(uc, vfs.StatOptions{}); err != nil || stat.DevMajor != linux.UNNAMED_MAJOR {
		t.Fatalf("unassigned stat: %d:%d, %v", stat.DevMajor, stat.DevMinor, err)
	}
	var proc bytes.Buffer
	if err := uvfs.GenerateProcMountInfo(uc, uroot, &proc); err != nil || !strings.Contains(proc.String(), " - 9p none rw,trans=fd") || strings.Contains(proc.String(), "data=ordered") {
		t.Fatalf("unassigned mountinfo = %q, %v", proc.String(), err)
	}
	proc.Reset()
	if err := uvfs.GenerateProcMounts(uc, uroot, &proc); err != nil || !strings.Contains(proc.String(), "none / 9p rw,trans=fd") || strings.Contains(proc.String(), "data=ordered") {
		t.Fatalf("unassigned mounts = %q, %v", proc.String(), err)
	}
	forbid := func(int) (int64, error) {
		t.Fatal("unqualified filesystem reached device transfer")
		return 0, nil
	}
	if err := unassigned.Impl().(*regularFileFD).WithNvidiaFSFD(uc, false, 0, 4096, forbid); err != linuxerr.EOPNOTSUPP {
		t.Fatalf("unassigned transfer: got %v, want EOPNOTSUPP", err)
	}

	// Exercise metadata-only policy even if the CI filesystem is not ext4.
	// Supply the already-open file's own identity so that the device matches.
	fallback := NvidiaFSBlockDevice{Major: dev.Major, Minor: dev.Minor, Name: "vdc1", FSType: "ext4"}
	file := unassigned.Impl().(*regularFileFD)
	file.filesystem().nvidiaFSDevice = &fallback
	if got := file.dentry().inode.nvidiaFSBlockDevice(); got == nil {
		t.Fatal("missing fallback file identity")
	}
	if err := file.WithNvidiaFSFD(uc, false, 0, 4096, forbid); err != linuxerr.EOPNOTSUPP {
		t.Fatalf("metadata-only mount supplied a DMA file: %v", err)
	}
	file.filesystem().nvidiaFSDevice = nil

	ctx, creds, _, vfsObj, root := mountTestGoferFS(t, lisafs.Statx{}, moptDirectfs, dir, dev)
	// Directfs imports the test runner's host UID and GID on the mount
	// and file. Open them as that owner, including in unprivileged CI.
	creds = auth.NewUserCredentials(auth.KUID(original.Uid), auth.KGID(original.Gid), nil, nil, creds.UserNamespace)
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("data")}
	open := func(flags uint32) *regularFileFD {
		fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: flags})
		if err != nil {
			t.Fatalf("OpenAt(%#x): %v", flags, err)
		}
		t.Cleanup(func() { fd.DecRef(ctx) })
		return fd.Impl().(*regularFileFD)
	}
	reader := open(linux.O_DIRECT | linux.O_RDONLY)
	writer := open(linux.O_DIRECT | linux.O_WRONLY)
	buffered := open(linux.O_RDONLY)
	appender := open(linux.O_DIRECT | linux.O_WRONLY | linux.O_APPEND)
	statfs, err := vfsObj.StatFSAt(ctx, creds, &pop)
	if err != nil {
		t.Fatal(err)
	}
	var hostFS unix.Statfs_t
	if err := unix.Fstatfs(probe, &hostFS); err != nil {
		t.Fatal(err)
	}
	if hostFS.Type != unix.EXT4_SUPER_MAGIC || dev.Major == 0 {
		if statfs.Type != linux.V9FS_MAGIC {
			t.Fatalf("unexpected filesystem identity %#x for unqualified backend", statfs.Type)
		}
		err := reader.WithNvidiaFSFD(ctx, false, 0, 4096, forbid)
		if err != linuxerr.EOPNOTSUPP {
			t.Fatalf("unqualified filesystem transfer: got %v, want EOPNOTSUPP", err)
		}
		t.Skip("positive direct-I/O fixture requires ext4")
	}
	if statfs.Type != unix.EXT4_SUPER_MAGIC {
		t.Fatalf("eligible filesystem type %#x, want ext4", statfs.Type)
	}
	sg, err := reader.vfsfd.Stat(ctx, vfs.StatOptions{})
	if err != nil || sg.DevMajor != dev.Major || sg.DevMinor != dev.Minor {
		t.Fatalf("stat backing device = %d:%d, %v, want %d:%d", sg.DevMajor, sg.DevMinor, err, dev.Major, dev.Minor)
	}
	proc.Reset()
	if err := vfsObj.GenerateProcMountInfo(ctx, root, &proc); err != nil || !strings.Contains(proc.String(), " - ext4 /dev/"+dev.Name+" rw,data=ordered\n") {
		t.Fatalf("mountinfo = %q, %v", proc.String(), err)
	}
	proc.Reset()
	if err := vfsObj.GenerateProcMounts(ctx, root, &proc); err != nil || !strings.Contains(proc.String(), "/dev/"+dev.Name+" / ext4 rw,data=ordered 0 0\n") {
		t.Fatalf("mounts = %q, %v", proc.String(), err)
	}

	// Replace the path after opening both guest file descriptions. Both
	// transfer FDs must still address the original file.
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	buf, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(buf)
	for _, tc := range []struct {
		fd         *regularFileFD
		write      bool
		accessMode int
	}{
		{writer, true, unix.O_WRONLY},
		{reader, false, unix.O_RDONLY},
	} {
		err := tc.fd.WithNvidiaFSFD(ctx, tc.write, 0, 4096, func(hostFD int) (int64, error) {
			var st unix.Stat_t
			if err := unix.Fstat(hostFD, &st); err != nil {
				return 0, err
			}
			if st.Ino != original.Ino || st.Dev != original.Dev {
				t.Errorf("transfer reached replacement file: inode %d, want %d", st.Ino, original.Ino)
			}
			flags, err := unix.FcntlInt(uintptr(hostFD), unix.F_GETFL, 0)
			if err != nil {
				return 0, err
			}
			if flags&(unix.O_ACCMODE|unix.O_DIRECT) != tc.accessMode|unix.O_DIRECT {
				t.Errorf("unexpected host status flags %#x", flags)
			}
			if tc.write {
				buf[0] = 0x75
				n, err := unix.Pwrite(hostFD, buf, 0)
				return int64(n), err
			}
			buf[0] = 0
			n, err := unix.Pread(hostFD, buf, 0)
			if err == nil && (n != len(buf) || buf[0] != 0x75) {
				t.Errorf("read %d bytes starting with %#x", n, buf[0])
			}
			return int64(n), err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	limits.FromContextOrDie(ctx).SetUnchecked(limits.FileSize, limits.Limit{Cur: 4096, Max: 4096})
	for _, tc := range []struct {
		fd             *regularFileFD
		write          bool
		offset, length int64
		want           error
	}{
		{reader, true, 0, 4096, linuxerr.EBADF},
		{writer, false, 0, 4096, linuxerr.EBADF},
		{buffered, false, 0, 4096, linuxerr.EOPNOTSUPP},
		{appender, true, 0, 4096, linuxerr.EOPNOTSUPP},
		{writer, true, 0, 8192, linuxerr.EFBIG},
		{writer, true, 4096, 4096, linuxerr.ErrExceedsFileSizeLimit},
		{reader, false, -1, 4096, linuxerr.EINVAL},
	} {
		err := tc.fd.WithNvidiaFSFD(ctx, tc.write, tc.offset, tc.length, func(int) (int64, error) {
			t.Error("invalid request reached host file")
			return 0, nil
		})
		if err != tc.want {
			t.Errorf("write=%t offset=%d length=%d: got %v, want %v", tc.write, tc.offset, tc.length, err, tc.want)
		}
	}
}

func TestRegularFileDirectWriteZeroLength(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	ctx, creds, _, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0666,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      100,
		Size:     2 * pageSize,
	})

	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	defer fd.DecRef(ctx)
	if _, ok := fd.Impl().(*regularFileFD); !ok {
		t.Fatalf("fd.Impl() = %T, want *regularFileFD", fd.Impl())
	}

	d := fd.Dentry().Impl().(*dentry)
	mf := d.inode.fs.mf
	fr, err := mf.Allocate(2*pageSize, pgalloc.AllocOpts{})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	wantCacheMR := memmap.MappableRange{Start: 0, End: 2 * pageSize}
	d.inode.dataMu.Lock()
	d.inode.cache.InsertRange(wantCacheMR, fr.Start)
	d.inode.dataMu.Unlock()
	defer func() {
		d.inode.dataMu.Lock()
		d.inode.cache.DropAll(mf)
		d.inode.dataMu.Unlock()
	}()

	ms := &recordingMappingSpace{}
	mapBase := hostarch.Addr(16 * pageSize)
	mapAR := hostarch.AddrRange{Start: mapBase, End: mapBase + hostarch.Addr(2*pageSize)}
	d.inode.mapsMu.Lock()
	d.inode.mappings.AddMapping(ms, mapAR, 0, true)
	d.inode.mapsMu.Unlock()
	defer func() {
		d.inode.mapsMu.Lock()
		d.inode.mappings.RemoveMapping(ms, mapAR, 0, true)
		d.inode.mapsMu.Unlock()
	}()

	for _, offset := range []int64{0, int64(pageSize), int64(pageSize) + 128, int64(2 * pageSize)} {
		n, err := fd.PWrite(ctx, usermem.BytesIOSequence(nil), offset, vfs.WriteOptions{})
		if err != nil || n != 0 {
			t.Fatalf("PWrite(offset=%#x, len=0) = (%d, %v), want (0, nil)", offset, n, err)
		}
		if len(ms.inv) != 0 {
			t.Fatalf("PWrite(offset=%#x, len=0) triggered invalidations: %+v", offset, ms.inv)
		}
		d.inode.dataMu.RLock()
		cseg := d.inode.cache.FirstSegment()
		cacheOK := cseg.Ok() && cseg.Range() == wantCacheMR && cseg.Value() == fr.Start && !cseg.NextSegment().Ok()
		d.inode.dataMu.RUnlock()
		if !cacheOK {
			t.Fatalf("PWrite(offset=%#x, len=0) altered cache", offset)
		}
	}
}

func TestSpecialFileZeroLengthWrite(t *testing.T) {
	t.Run("regular_file", func(t *testing.T) {
		pageSize := uint64(hostarch.PageSize)
		ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
			Mode:     linux.S_IFREG | 0666,
			DevMajor: 0,
			DevMinor: 1,
			Ino:      101,
			Size:     2 * pageSize,
		}, moptDisableFileHandleSharing)

		pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
		fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt: %v", err)
		}
		defer fd.DecRef(ctx)
		if _, ok := fd.Impl().(*specialFileFD); !ok {
			t.Fatalf("fd.Impl() = %T, want *specialFileFD", fd.Impl())
		}

		d := fd.Dentry().Impl().(*dentry)
		ms := &recordingMappingSpace{}
		mapBase := hostarch.Addr(16 * pageSize)
		mapAR := hostarch.AddrRange{Start: mapBase, End: mapBase + hostarch.Addr(2*pageSize)}
		d.inode.mapsMu.Lock()
		d.inode.mappings.AddMapping(ms, mapAR, 0, true)
		d.inode.mapsMu.Unlock()
		defer func() {
			d.inode.mapsMu.Lock()
			d.inode.mappings.RemoveMapping(ms, mapAR, 0, true)
			d.inode.mapsMu.Unlock()
		}()

		for _, offset := range []int64{0, int64(pageSize), int64(pageSize) + 128, int64(2 * pageSize)} {
			n, err := fd.PWrite(ctx, usermem.BytesIOSequence(nil), offset, vfs.WriteOptions{})
			if err != nil || n != 0 {
				t.Fatalf("PWrite(offset=%#x, len=0) = (%d, %v), want (0, nil)", offset, n, err)
			}
			if len(ms.inv) != 0 {
				t.Fatalf("PWrite(offset=%#x, len=0) triggered invalidations: %+v", offset, ms.inv)
			}
		}
	})

	t.Run("non_seekable_fifo", func(t *testing.T) {
		ctx, creds, _, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
			Mode:     linux.S_IFIFO | 0666,
			DevMajor: 0,
			DevMinor: 1,
			Ino:      102,
		})

		pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
		fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_WRONLY | linux.O_NONBLOCK})
		if err != nil {
			t.Fatalf("OpenAt(fifo): %v", err)
		}
		defer fd.DecRef(ctx)

		if n, err := fd.Write(ctx, usermem.BytesIOSequence(nil), vfs.WriteOptions{}); err != nil || n != 0 {
			t.Fatalf("Write(len=0) on FIFO = (%d, %v), want (0, nil)", n, err)
		}
	})
}

// TestEmptyWriteKeepsOffsetAndSize verifies that a write of no bytes changes
// neither the file offset nor the file size, as in Linux.
func TestEmptyWriteKeepsOffsetAndSize(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	for _, tc := range []struct {
		name      string
		mountOpts string
		ino       uint64
	}{
		{name: "regularFileFD", ino: 103},
		{name: "specialFileFD", mountOpts: moptDisableFileHandleSharing, ino: 104},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode:     linux.S_IFREG | 0666,
				DevMajor: 0,
				DevMinor: 1,
				Ino:      tc.ino,
				Size:     2 * pageSize,
			}, tc.mountOpts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}

			// With O_APPEND, the write must not move the offset to the end of
			// the file.
			appendFD, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
			if err != nil {
				t.Fatalf("OpenAt(O_APPEND): %v", err)
			}
			defer appendFD.DecRef(ctx)
			if _, err := appendFD.Seek(ctx, 1, linux.SEEK_SET); err != nil {
				t.Fatalf("Seek(1, SEEK_SET): %v", err)
			}
			if n, err := appendFD.Write(ctx, usermem.BytesIOSequence(nil), vfs.WriteOptions{}); err != nil || n != 0 {
				t.Fatalf("Write(len=0) = (%d, %v), want (0, nil)", n, err)
			}
			if off, err := appendFD.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != 1 {
				t.Errorf("after Write(len=0) with O_APPEND, Seek(0, SEEK_CUR) = (%d, %v), want (1, nil)", off, err)
			}

			// Past the end of the file, the write must not change the file
			// size.
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("OpenAt: %v", err)
			}
			defer fd.DecRef(ctx)
			if n, err := fd.PWrite(ctx, usermem.BytesIOSequence(nil), int64(3*pageSize), vfs.WriteOptions{}); err != nil || n != 0 {
				t.Fatalf("PWrite(offset=%#x, len=0) = (%d, %v), want (0, nil)", 3*pageSize, n, err)
			}
			d := fd.Dentry().Impl().(*dentry)
			if got, want := d.inode.size.Load(), 2*pageSize; got != want {
				t.Errorf("after PWrite(offset=%#x, len=0), file size = %d, want %d", 3*pageSize, got, want)
			}
		})
	}
}

func TestValidateRestoredFileType(t *testing.T) {
	for _, test := range []struct {
		name         string
		savedMode    uint32
		savedRdev    [2]uint32 // major, minor
		restoredMode uint32
		restoredRdev [2]uint32 // major, minor
		wantErr      bool
	}{
		{
			name:         "RegularFile",
			savedMode:    linux.S_IFREG | 0644,
			restoredMode: linux.S_IFREG | 0600,
		},
		{
			name:         "Directory",
			savedMode:    linux.S_IFDIR | 0755,
			restoredMode: linux.S_IFDIR | 0755,
		},
		{
			name:         "CharDevice",
			savedMode:    linux.S_IFCHR | 0666,
			savedRdev:    [2]uint32{1, 3},
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{1, 3},
		},
		{
			name:         "RegularFileReplacedByDirectory",
			savedMode:    linux.S_IFREG | 0644,
			restoredMode: linux.S_IFDIR | 0755,
			wantErr:      true,
		},
		{
			name:         "DirectoryReplacedBySymlink",
			savedMode:    linux.S_IFDIR | 0755,
			restoredMode: linux.S_IFLNK | 0777,
			wantErr:      true,
		},
		{
			name:         "FIFOReplacedByCharDevice",
			savedMode:    linux.S_IFIFO | 0644,
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{1, 3},
			wantErr:      true,
		},
		{
			name:         "RegularFileReplacedByBlockDevice",
			savedMode:    linux.S_IFREG | 0644,
			restoredMode: linux.S_IFBLK | 0660,
			restoredRdev: [2]uint32{8, 0},
			wantErr:      true,
		},
		{
			name:         "BlockDevice",
			savedMode:    linux.S_IFBLK | 0660,
			savedRdev:    [2]uint32{8, 0},
			restoredMode: linux.S_IFBLK | 0660,
			restoredRdev: [2]uint32{8, 0},
			wantErr:      true,
		},
		{
			name:         "CharDeviceMajorChanged",
			savedMode:    linux.S_IFCHR | 0666,
			savedRdev:    [2]uint32{1, 3},
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{4, 3},
			wantErr:      true,
		},
		{
			name:         "CharDeviceMinorChanged",
			savedMode:    linux.S_IFCHR | 0666,
			savedRdev:    [2]uint32{1, 3},
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{1, 5},
			wantErr:      true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			i := &inode{
				fs:        &filesystem{},
				mode:      atomicbitops.FromUint32(test.savedMode),
				rdevMajor: test.savedRdev[0],
				rdevMinor: test.savedRdev[1],
			}
			d := &dentry{inode: i}
			err := i.validateRestoredFileType(test.restoredMode, test.restoredRdev[0], test.restoredRdev[1], d)
			if !test.wantErr {
				if err != nil {
					t.Errorf("validateRestoredFileType(%#o, %d, %d) = %v, want nil", test.restoredMode, test.restoredRdev[0], test.restoredRdev[1], err)
				}
				return
			}
			var corruption vfs.ErrCorruption
			if !errors.As(err, &corruption) {
				t.Errorf("validateRestoredFileType(%#o, %d, %d) = %v, want vfs.ErrCorruption", test.restoredMode, test.restoredRdev[0], test.restoredRdev[1], err)
			}
		})
	}
}

func TestCompleteRestoreDirectFSNoProcSelfFD(t *testing.T) {
	prev := procSelfFD
	defer func() { procSelfFD = prev }()
	procSelfFD = -1

	ctx := contexttest.Context(t)
	var fs filesystem
	fs.opts.directfs.enabled = true
	err := fs.CompleteRestore(ctx, vfs.CompleteRestoreOptions{})
	if err == nil || !strings.Contains(err.Error(), "SetProcSelfFD") {
		t.Fatalf("CompleteRestore() = %v, want SetProcSelfFD error", err)
	}
}

// TestNvidiaFSNFSOpen exercises the per-open directfs file path with a local
// scratch filesystem. The qualification probe must reject this filesystem.
// Injecting the private mount identity below tests VFS behavior without
// issuing an NVIDIA ioctl or requiring an NFS server in ordinary CI.
func TestNvidiaFSNFSOpen(t *testing.T) {
	// A FUSE/virtiofs test tree may return a host data descriptor whose
	// STATX_MNT_ID differs from the directory's. Use Linux shared memory for
	// this local fixture when available. An actual NFS mount must always pass
	// the stricter mount identity check.
	dir, err := os.MkdirTemp("/dev/shm", "gofer-nfs-")
	if err != nil {
		dir = t.TempDir()
	} else {
		t.Cleanup(func() {
			if err := os.RemoveAll(dir); err != nil {
				t.Error(err)
			}
		})
	}
	procFD, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(procFD)
	prevProcFD := procSelfFD
	SetProcSelfFD(procFD)
	defer SetProcSelfFD(prevProcFD)
	ctx, base, _, vfsObj, root := mountTestGoferFS(t, lisafs.Statx{}, moptDirectfs, dir)
	fs := root.Mount().Filesystem().Impl().(*filesystem)
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, dir, 0, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		t.Skip("kernel does not provide mount IDs")
	}
	grant := NvidiaFSNFSMount{Major: st.Dev_major, Minor: st.Dev_minor, RootIno: st.Ino, GuestFSUID: st.Uid}
	if err := fs.configureNvidiaFSNFS(&grant); err != linuxerr.EOPNOTSUPP {
		t.Fatalf("host filesystem qualification: got %v, want EOPNOTSUPP", err)
	}
	fs.nvidiaFSNFS = &grant
	fs.nvidiaFSNFSMountID = st.Mnt_id
	wrong := st
	wrong.Mnt_id++
	if fs.matchesNvidiaFSNFSMount(&wrong) {
		t.Fatal("accepted a different mount with identical device and inode")
	}
	creds := auth.NewUserCredentials(auth.KUID(st.Uid), auth.KGID(st.Gid), nil, nil, base.UserNamespace)
	ctx = auth.ContextWithCredentials(ctx, creds)
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("file")}
	open := func(creds *auth.Credentials, flags uint32) (*vfs.FileDescription, error) {
		return vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: flags, Mode: 0600})
	}
	vf, err := open(creds, linux.O_CREAT|linux.O_EXCL|linux.O_RDWR|linux.O_DIRECT)
	if linuxerr.Equals(linuxerr.EINVAL, err) || linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
		t.Skipf("test filesystem lacks direct I/O: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer vf.DecRef(ctx)
	data := vf.Impl().(*specialFileFD)
	other := auth.NewUserCredentials(auth.KUID(st.Uid^1), auth.KGID(st.Gid), nil, nil, base.UserNamespace)
	if fd, err := open(other, linux.O_RDWR); err != linuxerr.EACCES {
		if fd != nil {
			fd.DecRef(ctx)
		}
		t.Fatalf("different principal open: got %v, want EACCES", err)
	}
	pop.Path = fspath.Parse("denied")
	if file, err := open(other, linux.O_CREAT|linux.O_RDWR); err != linuxerr.EACCES {
		if file != nil {
			file.DecRef(ctx)
		}
		t.Fatalf("different principal create: got %v, want EACCES", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "denied")); !os.IsNotExist(err) {
		t.Fatalf("denied create left a file: %v", err)
	}
	pop.Path = fspath.Parse("file")
	if file, err := open(creds, linux.O_CREAT|linux.O_EXCL|linux.O_RDWR|linux.O_DIRECT); err != linuxerr.EEXIST {
		if file != nil {
			file.DecRef(ctx)
		}
		t.Fatalf("exclusive create collision: got %v, want EEXIST", err)
	}
	blocked := func(int) (int64, error) { t.Fatal("ineligible transfer invoked callback"); return 0, nil }
	if err := data.WithNvidiaFSFD(auth.ContextWithCredentials(ctx, other), false, 0, 4096, blocked); err != linuxerr.EACCES {
		t.Fatalf("different caller: got %v", err)
	}
	buffered, err := open(creds, linux.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer buffered.DecRef(ctx)
	reader := buffered.Impl().(*specialFileFD)
	if reader.handle.fd == data.handle.fd {
		t.Fatal("independent opens use same data handle")
	}
	if err := reader.WithNvidiaFSFD(ctx, false, 0, 4096, blocked); err != linuxerr.EOPNOTSUPP {
		t.Fatalf("buffered transfer: got %v", err)
	}
	if err := buffered.SetStatusFlags(ctx, creds, linux.O_DIRECT); err != nil {
		t.Fatal(err)
	}
	if flags, err := unix.FcntlInt(uintptr(reader.handle.fd), unix.F_GETFL, 0); err != nil || flags&unix.O_DIRECT == 0 {
		t.Fatalf("host direct flag after F_SETFL: %#x, %v", flags, err)
	}
	if err := reader.WithNvidiaFSFD(ctx, true, 0, 4096, blocked); err != linuxerr.EBADF {
		t.Fatalf("write via read-only descriptor: got %v", err)
	}
	if err := vf.SetStatusFlags(ctx, creds, linux.O_DIRECT|linux.O_APPEND); err != nil {
		t.Fatal(err)
	}
	if err := data.WithNvidiaFSFD(ctx, true, 0, 4096, blocked); err != linuxerr.EOPNOTSUPP {
		t.Fatalf("append transfer: got %v", err)
	}
	if err := vf.SetStatusFlags(ctx, creds, linux.O_DIRECT); err != nil {
		t.Fatal(err)
	}
	var dataStat unix.Stat_t
	if err := unix.Fstat(int(data.handle.fd), &dataStat); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "file"), filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := data.WithNvidiaFSFD(ctx, false, 0, 4096, func(actual int) (int64, error) {
		called = true
		var st unix.Stat_t
		if err := unix.Fstat(actual, &st); err != nil {
			return 0, err
		}
		if actual != int(data.handle.fd) || st.Ino != dataStat.Ino || st.Dev != dataStat.Dev {
			t.Fatal("reopened file during transfer")
		}
		return 0, nil
	}); err != nil || !called {
		t.Fatalf("authorized transfer: %v, called=%t", err, called)
	}
	if err := buffered.SetStatusFlags(ctx, creds, 0); err != nil {
		t.Fatal(err)
	}
	if flags, err := unix.FcntlInt(uintptr(reader.handle.fd), unix.F_GETFL, 0); err != nil || flags&unix.O_DIRECT != 0 {
		t.Fatalf("host direct flag after clearing F_SETFL: %#x, %v", flags, err)
	}
	if err := fs.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err == nil {
		t.Fatal("checkpoint accepted unsaved authenticated mount")
	}
}
