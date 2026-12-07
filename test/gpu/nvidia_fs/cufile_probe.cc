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

/* Build with the CUDA and cuFile development packages:
   c++ -std=c++17 -O2 -I/usr/local/cuda/include cufile_probe.cc \
       -L/usr/local/cuda/lib64 -Wl,-rpath,/usr/local/cuda/lib64 \
       -lcudart -lcufile -o /tmp/cufile_probe
*/
// Run the same binary natively and under runsc. CUDA_VISIBLE_DEVICES selects
// the GPU. Pass the included cufile-strict.json and a GDS-capable mount:
//   /tmp/cufile_probe /absolute/path/to/cufile-strict.json /mnt/gds
// To check driver and GPU buffer registration without touching storage:
//   /tmp/cufile_probe /absolute/path/to/cufile-strict.json --buffer-only

#include <cuda_runtime_api.h>
#include <cufile.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/sysmacros.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace {

bool CudaOK(const char* op, cudaError_t err) {
  if (err == cudaSuccess) return true;
  std::fprintf(stderr, "FAIL %s: %s (%d)\n", op, cudaGetErrorString(err), err);
  return false;
}

bool GdsOK(const char* op, CUfileError_t err) {
  if (err.err == CU_FILE_SUCCESS) return true;
  std::fprintf(stderr, "FAIL %s: %s (cuFile=%d CUDA=%d)\n", op,
               CUFILE_ERRSTR(err.err), err.err, err.cu_err);
  return false;
}

bool Transferred(const char* op, ssize_t bytes, size_t expected) {
  if (bytes == static_cast<ssize_t>(expected)) return true;
  std::fprintf(stderr, "FAIL %s: returned %zd, expected %zu", op, bytes,
               expected);
  if (bytes == -1) std::fprintf(stderr, " (%s)", std::strerror(errno));
  std::fputc('\n', stderr);
  return false;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: %s STRICT_CONFIG MOUNT_OR_--buffer-only\n",
                 argv[0]);
    return 2;
  }
  if (access(argv[1], R_OK) != 0 ||
      setenv("CUFILE_ENV_PATH_JSON", argv[1], 1) != 0 ||
      setenv("CUFILE_ALLOW_COMPAT_MODE", "false", 1) != 0 ||
      setenv("CUFILE_FORCE_COMPAT_MODE", "false", 1) != 0 ||
      setenv("CUFILE_USE_PCIP2PDMA", "false", 1) != 0) {
    std::perror("FAIL strict configuration");
    return 1;
  }
  constexpr size_t kBytes = 1 << 20;
  const bool buffer_only = std::strcmp(argv[2], "--buffer-only") == 0;
  CUfileDrvProps_t props{};
  CUfileHandle_t handle{};
  void* gpu = nullptr;
  bool buffer_registered = false;
  bool file_registered = false;
  bool passed = false;
  int cpu_fd = -1;
  int fd = -1;
  if (!CudaOK("cudaSetDevice(0)", cudaSetDevice(0)) ||
      !CudaOK("cudaFree(0)", cudaFree(nullptr)) ||
      !GdsOK("cuFileDriverOpen", cuFileDriverOpen())) {
    return 1;
  }
  std::puts("OK CUDA context and cuFile driver open");
  if (!GdsOK("cuFileDriverGetProperties", cuFileDriverGetProperties(&props))) {
    goto cleanup;
  }
  if (props.nvfs.dcontrolflags & (1U << CU_FILE_ALLOW_COMPAT_MODE)) {
    std::fputs("FAIL cuFile reports compatibility mode enabled\n", stderr);
    goto cleanup;
  }
#if CUDART_VERSION >= 12090
  for (auto param : {CUFILE_PARAM_FORCE_COMPAT_MODE, CUFILE_PARAM_USE_PCIP2PDMA}) {
    bool enabled = true;
    if (!GdsOK("cuFileGetParameterBool", cuFileGetParameterBool(param, &enabled))) {
      goto cleanup;
    }
    if (enabled) {
      std::fprintf(stderr, "FAIL cuFile enabled excluded transfer mode %d\n",
                   param);
      goto cleanup;
    }
  }
#endif
  if (!CudaOK("cudaMalloc", cudaMalloc(&gpu, kBytes)) ||
      !GdsOK("cuFileBufRegister", cuFileBufRegister(gpu, kBytes, 0))) {
    goto cleanup;
  }
  buffer_registered = true;
  std::puts("OK registered 1 MiB of GPU memory");
  if (buffer_only) {
    passed = true;
    goto cleanup;
  }

  {
    fd = 198;
    const int flags = fcntl(fd, F_GETFL);
    struct stat st{};
    struct statfs sfs{};
    if (flags < 0 || fstat(fd, &st) != 0 || fstatfs(fd, &sfs) != 0) {
      std::perror("FAIL donated storage FD"); goto cleanup;
    }
    std::printf("FD198 dev=%u:%u inode=%llu size=%lld flags=%#x fstype=%#lx\n",
        major(st.st_dev), minor(st.st_dev), (unsigned long long)st.st_ino,
        (long long)st.st_size, flags, (unsigned long)sfs.f_type);
    if ((flags & (O_ACCMODE|O_DIRECT)) != (O_RDWR|O_DIRECT) || !S_ISREG(st.st_mode) ||
        st.st_size != (off_t)kBytes) {
      std::fputs("FAIL expected private 1 MiB O_RDWR|O_DIRECT regular file\n", stderr);
      goto cleanup;
    }
    cpu_fd = fd;
    if (std::strcmp(argv[2], "--fd-198-buffered-control") == 0) {
      struct stat ctrl{};
      if (fstat(199, &ctrl) != 0 || ctrl.st_dev != st.st_dev || ctrl.st_ino != st.st_ino) {
        std::fputs("FAIL CPU control FD does not match payload inode\n",stderr); goto cleanup;
      }
      cpu_fd = 199;
    } else if (std::strcmp(argv[2], "--fd-198") != 0) {
      std::fputs("FAIL expected --fd-198 or --fd-198-buffered-control\n",stderr); goto cleanup;
    }
    std::printf("CPU control FD=%d\n",cpu_fd);
  }
  {
    CUfileDescr_t desc{};
    desc.type = CU_FILE_HANDLE_TYPE_OPAQUE_FD;
    desc.handle.fd = fd;
    if (!GdsOK("cuFileHandleRegister", cuFileHandleRegister(&handle, &desc))) {
      goto cleanup;
    }
    file_registered = true;
    std::vector<unsigned char> expected(kBytes), actual(kBytes);
    uint32_t state = 123456789;
    for (auto& byte : expected) {
      state = 1664525U * state + 1013904223U;
      byte = state >> 24;
    }
    if (!CudaOK("copy pattern to GPU", cudaMemcpy(gpu, expected.data(), kBytes,
                                                  cudaMemcpyHostToDevice)) ||
        !Transferred("cuFileWrite", cuFileWrite(handle, gpu, kBytes, 0, 0),
                     kBytes)) {
      goto cleanup;
    }
    if (fsync(fd) != 0) {
      std::perror("FAIL fsync");
      goto cleanup;
    }
    // Check each direction independently. A cuFile-only round trip cannot
    // distinguish GPU DMA from a storage driver accessing CPU shadow pages.
    std::unique_ptr<void, decltype(&std::free)> cpu(
        std::aligned_alloc(4096, kBytes), &std::free);
    if (!cpu || !Transferred("O_DIRECT pread", pread(cpu_fd, cpu.get(), kBytes, 0),
                             kBytes)) {
      if (!cpu) std::perror("FAIL aligned_alloc");
      goto cleanup;
    }
    if (std::memcmp(cpu.get(), expected.data(), kBytes) != 0) {
      std::fputs("FAIL CPU readback differs from GPU-written pattern\n", stderr);
      goto cleanup;
    }
    std::puts("OK CPU verified the GPU-written pattern on disk");
    for (auto& byte : expected) byte ^= 0xa5;
    std::memcpy(cpu.get(), expected.data(), kBytes);
    if (!Transferred("O_DIRECT pwrite", pwrite(cpu_fd, cpu.get(), kBytes, 0),
                     kBytes)) {
      goto cleanup;
    }
    if (fsync(cpu_fd) != 0) {
      std::perror("FAIL fsync CPU-written pattern");
      goto cleanup;
    }
    // Erase the source so a read that transfers nothing cannot pass.
    if (!CudaOK("clear GPU buffer", cudaMemset(gpu, 0, kBytes)) ||
        !CudaOK("synchronize clear", cudaDeviceSynchronize()) ||
        !Transferred("cuFileRead", cuFileRead(handle, gpu, kBytes, 0, 0),
                     kBytes) ||
        !CudaOK("copy result from GPU", cudaMemcpy(actual.data(), gpu, kBytes,
                                                   cudaMemcpyDeviceToHost))) {
      goto cleanup;
    }
    if (expected != actual) {
      std::fputs("FAIL GPU readback differs from CPU-written pattern\n", stderr);
      goto cleanup;
    }
    passed = true;
  }

cleanup:
  if (file_registered) cuFileHandleDeregister(handle);
  if (fd >= 0) {
    if (close(fd) != 0) {
      std::perror("FAIL close");
      passed = false;
    }
  }
  if (buffer_registered && !GdsOK("cuFileBufDeregister", cuFileBufDeregister(gpu))) {
    passed = false;
  }
  if (gpu && !CudaOK("cudaFree", cudaFree(gpu))) passed = false;
  if (!GdsOK("cuFileDriverClose", cuFileDriverClose())) passed = false;
  if (passed) {
    std::puts(buffer_only ? "PASS GPU buffer registration only"
                          : "PASS strict cuFile 1 MiB GPU write and GPU read, independently verified");
  }
  return passed ? 0 : 1;
}
