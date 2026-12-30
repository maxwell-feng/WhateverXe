// Copyright (c) 2026 b00t0x. BSD-3-Clause.
// Opt-in (-wex-igc-nojt) in-memory mitigation for the Apple libigc-tgl.dylib
// LLVM JumpThreading crash seen in MTLCompilerService. The adapter checks the
// complete file hash of libigc-tgl.dylib and the binary is Apple platform
// signed, so the artifact on disk cannot be patched or re-signed. Patch only
// the validated executable page in memory through Lilu's _cs_validate_page
// hook, the same mechanism used for the opt-in Metal driver prefetch patch.
// JumpThreading::runOnFunction returns false (the pass is skipped) while all
// other LLVM passes and the signed file on disk stay unchanged.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace WexIgcNoJumpThreadingPolicy {
static constexpr size_t PageSize = 4096U;

// Verified on the installed Apple libigc-tgl.dylib (x86_64, SHA256
// a27eaea380aee524a1972927cb44774da1affe0cea93e94c307927f38d41aaf4):
// 0x71b310 __ZN12_GLOBAL__N_113JumpThreading13runOnFunctionERN4llvm8FunctionE
//   55 48 89 E5 41 57 41 56 41 55 41 54 53 48 81 EC  (push rbp; mov rbp,rsp; ...)
// Patch the first 3 bytes to 31 C0 C3 (xor eax,eax; ret): bool false.
static constexpr uint64_t PageOffset = 0x71b000ULL;
static constexpr size_t FindOffset = 0x310U;
static constexpr uint8_t FindBytes[16] {
	0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
	0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xEC,
};
static constexpr uint8_t PatchBytes[3] {0x31, 0xC0, 0xC3};

static_assert(FindOffset + sizeof(FindBytes) <= PageSize, "signature out of page");
static_assert(sizeof(PatchBytes) <= sizeof(FindBytes), "patch outside signature");
static_assert(FindBytes[0] != PatchBytes[0] || FindBytes[1] != PatchBytes[1] ||
	FindBytes[2] != PatchBytes[2], "original bytes must differ");

// Exact target path, with or without the /System/Volumes/Data firmlink prefix.
inline bool matchTargetPath(const char *path) {
	if (!path) return false;
	constexpr char dataPrefix[] = "/System/Volumes/Data";
	if (strncmp(path, dataPrefix, sizeof(dataPrefix) - 1) == 0) path += sizeof(dataPrefix) - 1;
	return strcmp(path,
		"/Library/GPUBundles/XeCompilerAdapter.bundle/"
		"Contents/MacOS/libigc-tgl.dylib") == 0;
}

inline bool isCandidatePageOffset(uint64_t pageOffset) {
	return pageOffset == PageOffset;
}

// Fast read-only signature check before vn_getpath in _cs_validate_page.
inline bool matchesPageSignature(uint64_t pageOffset, const uint8_t *page, size_t pageSize) {
	return page && pageOffset == PageOffset && pageSize >= PageSize &&
		memcmp(page + FindOffset, FindBytes, sizeof(FindBytes)) == 0;
}

inline bool applyPagePatch(uint64_t pageOffset, uint8_t *page, size_t pageSize) {
	if (!matchesPageSignature(pageOffset, page, pageSize)) return false;
	memcpy(page + FindOffset, PatchBytes, sizeof(PatchBytes));
	return true;
}
}
