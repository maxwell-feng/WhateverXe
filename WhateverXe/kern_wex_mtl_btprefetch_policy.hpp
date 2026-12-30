// Copyright (c) 2026 b00t0x. BSD-3-Clause.
// Opt-in (-wex-mtl-btprefetch) in-memory patch for the WhateverXe-Graphics
// 0.4.6 Metal driver (16.0.32). Mirrors the one-byte btprefetch fix from
// WhateverXe #331 / g15: COCLGen8CommandTransport::PatchIDData writes a
// binding-table entry count of 31 into every compute INTERFACE_DESCRIPTOR
// (0 - 1 masked to 0x1F); the hardware prefetches stale entries that may point
// at already-unmapped surfaces and raises CAT faults in GPGPU_WALKER.
// Clearing 0x1f -> 0x00 disables the prefetch while keeping the signed bundle
// on disk untouched (compatible with AMFIAnchor and Library Validation).
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace WexMtlBtPrefetchPolicy {
static constexpr size_t PageSize = 4096U;

// Verified on the installed Graphics 0.4.6 MTL driver (x86_64, 16.0.32):
// 0x39048: 49 BB 1F 00 FF FF FF FF 00 00  (movabs $0xffffffff001f,%r11)
// 0x3904a: 1f -> 00 (binding-table prefetch count 31 -> 0).
static constexpr uint64_t PageOffset = 0x39000ULL;
static constexpr size_t FindOffset = 0x048U;
static constexpr size_t PatchDelta = 2U;
static constexpr uint8_t FindBytes[10] {
	0x49, 0xBB, 0x1F, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00,
};
static constexpr uint8_t PatchedByte = 0x00U;

static_assert(FindOffset + sizeof(FindBytes) <= PageSize, "signature out of page");
static_assert(PatchDelta < sizeof(FindBytes), "patch outside signature");
static_assert(FindBytes[PatchDelta] != PatchedByte, "original byte must differ");

// Exact target path, with or without the /System/Volumes/Data firmlink prefix.
inline bool matchTargetPath(const char *path) {
	if (!path) return false;
	constexpr const char dataPrefix[] = "/System/Volumes/Data";
	if (strncmp(path, dataPrefix, sizeof(dataPrefix) - 1) == 0) path += sizeof(dataPrefix) - 1;
	return strcmp(path,
		"/Library/GPUBundles/AppleIntelTGLGraphicsMTLDriver.bundle/"
		"Contents/MacOS/AppleIntelTGLGraphicsMTLDriver") == 0;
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
	if (!page || !matchesPageSignature(pageOffset, page, pageSize)) return false;
	page[FindOffset + PatchDelta] = PatchedByte;
	return true;
}
}
