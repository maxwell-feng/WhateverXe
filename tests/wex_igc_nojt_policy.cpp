#include "kern_wex_igc_nojt_policy.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
	using namespace WexIgcNoJumpThreadingPolicy;
	const char *target =
		"/Library/GPUBundles/XeCompilerAdapter.bundle/Contents/MacOS/libigc-tgl.dylib";
	char prefixed[512];
	snprintf(prefixed, sizeof(prefixed), "/System/Volumes/Data%s", target);
	assert(matchTargetPath(target));
	assert(matchTargetPath(prefixed));
	assert(!matchTargetPath(nullptr));
	assert(!matchTargetPath(""));
	assert(!matchTargetPath("/Library/GPUBundles/XeCompilerAdapter.bundle/Contents/MacOS/libigc-tgl.dylib.old"));
	assert(!matchTargetPath("/Library/GPUBundles/XeCompilerAdapter.bundle/Contents/MacOS/adapter.dylib"));
	assert(!matchTargetPath("/Library/GPUBundles/AppleIntelTGLGraphicsMTLDriver.bundle/Contents/MacOS/AppleIntelTGLGraphicsMTLDriver"));
	assert(!matchTargetPath("/tmp/libigc-tgl.dylib"));
	assert(!matchTargetPath("/System/Volumes/Data2/Library/GPUBundles/XeCompilerAdapter.bundle/Contents/MacOS/libigc-tgl.dylib"));

	assert(isCandidatePageOffset(PageOffset));
	assert(!isCandidatePageOffset(0));
	assert(!isCandidatePageOffset(0x71a000ULL));
	assert(!isCandidatePageOffset(0x71c000ULL));
	assert(!isCandidatePageOffset(PageOffset + 1));

	uint8_t page[PageSize] {};
	assert(!matchesPageSignature(PageOffset, page, sizeof(page)));
	assert(!applyPagePatch(PageOffset, page, sizeof(page)));
	assert(page[FindOffset] == 0x00U);

	memcpy(page + FindOffset, FindBytes, sizeof(FindBytes));
	assert(matchesPageSignature(PageOffset, page, sizeof(page)));
	assert(!matchesPageSignature(0x71a000ULL, page, sizeof(page)));
	assert(!matchesPageSignature(PageOffset, page, sizeof(page) - 1));
	assert(!matchesPageSignature(PageOffset, nullptr, sizeof(page)));
	assert(!applyPagePatch(PageOffset, nullptr, sizeof(page)));
	assert(!applyPagePatch(PageOffset, page, sizeof(page) - 1));

	uint8_t before[PageSize];
	memcpy(before, page, sizeof(before));
	assert(applyPagePatch(PageOffset, page, sizeof(page)));
	assert(memcmp(page + FindOffset, PatchBytes, sizeof(PatchBytes)) == 0);
	for (size_t i = 0; i < PageSize; ++i) {
		if (i < FindOffset || i >= FindOffset + sizeof(PatchBytes))
			assert(page[i] == before[i]);
	}
	assert(!matchesPageSignature(PageOffset, page, sizeof(page)));
	assert(!applyPagePatch(PageOffset, page, sizeof(page)));

	// Optional live check against the installed Apple libigc-tgl.dylib.
	const char *realPath =
		"/Library/GPUBundles/XeCompilerAdapter.bundle/Contents/MacOS/libigc-tgl.dylib";
	if (FILE *fp = fopen(realPath, "rb")) {
		uint8_t realPage[PageSize] {};
		const bool read = fseek(fp, static_cast<long>(PageOffset), SEEK_SET) == 0 &&
			fread(realPage, 1, sizeof(realPage), fp) == sizeof(realPage);
		fclose(fp);
		if (read && matchesPageSignature(PageOffset, realPage, sizeof(realPage))) {
			assert(applyPagePatch(PageOffset, realPage, sizeof(realPage)));
			assert(memcmp(realPage + FindOffset, PatchBytes, sizeof(PatchBytes)) == 0);
			puts("wex_igc_nojt_policy: ok (real libigc-tgl page verified)");
		} else {
			puts("wex_igc_nojt_policy: ok (real libigc differs or already patched)");
		}
	} else {
		puts("wex_igc_nojt_policy: ok (synthetic only)");
	}
	return 0;
}
