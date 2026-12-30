#include "kern_wex_mtl_btprefetch_policy.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
	using namespace WexMtlBtPrefetchPolicy;
	const char *target = "/Library/GPUBundles/AppleIntelTGLGraphicsMTLDriver.bundle/Contents/MacOS/AppleIntelTGLGraphicsMTLDriver";
	char prefixed[512];
	snprintf(prefixed, sizeof(prefixed), "/System/Volumes/Data%s", target);
	assert(matchTargetPath(target));
	assert(matchTargetPath(prefixed));
	assert(!matchTargetPath(nullptr));
	assert(!matchTargetPath(""));
	assert(!matchTargetPath("/Library/GPUBundles/AppleIntelTGLGraphicsMTLDriver.bundle/Contents/MacOS/AppleIntelTGLGraphicsMTLDriver.old"));
	assert(!matchTargetPath("/Library/GPUBundles/AppleIntelTGLGraphicsVADriver.bundle/Contents/MacOS/AppleIntelTGLGraphicsVADriver"));
	assert(!matchTargetPath("/tmp/AppleIntelTGLGraphicsMTLDriver"));
	assert(!matchTargetPath("/System/Volumes/Data2/Library/GPUBundles/AppleIntelTGLGraphicsMTLDriver.bundle/Contents/MacOS/AppleIntelTGLGraphicsMTLDriver"));

	assert(isCandidatePageOffset(PageOffset));
	assert(!isCandidatePageOffset(0));
	assert(!isCandidatePageOffset(0x38000ULL));
	assert(!isCandidatePageOffset(0x3a000ULL));
	assert(!isCandidatePageOffset(PageOffset + 1));

	uint8_t page[PageSize] {};
	assert(!matchesPageSignature(PageOffset, page, sizeof(page)));
	assert(!applyPagePatch(PageOffset, page, sizeof(page)));
	assert(page[FindOffset + PatchDelta] == 0x00U);

	memcpy(page + FindOffset, FindBytes, sizeof(FindBytes));
	assert(matchesPageSignature(PageOffset, page, sizeof(page)));
	assert(!matchesPageSignature(0x38000ULL, page, sizeof(page)));
	assert(!matchesPageSignature(PageOffset, page, sizeof(page) - 1));
	assert(!matchesPageSignature(PageOffset, nullptr, sizeof(page)));
	assert(!applyPagePatch(PageOffset, nullptr, sizeof(page)));
	assert(!applyPagePatch(PageOffset, page, sizeof(page) - 1));
	assert(page[FindOffset + PatchDelta] == 0x1FU);

	uint8_t before[PageSize];
	memcpy(before, page, sizeof(before));
	assert(applyPagePatch(PageOffset, page, sizeof(page)));
	assert(page[FindOffset + PatchDelta] == PatchedByte);
	for (size_t i = 0; i < PageSize; ++i) {
		if (i != FindOffset + PatchDelta) assert(page[i] == before[i]);
	}
	assert(!matchesPageSignature(PageOffset, page, sizeof(page)));
	assert(!applyPagePatch(PageOffset, page, sizeof(page)));

	// Optional live check against an installed, unpatched Graphics 0.4.6 driver.
	const char *realPath =
		"/Library/GPUBundles/AppleIntelTGLGraphicsMTLDriver.bundle/Contents/MacOS/AppleIntelTGLGraphicsMTLDriver";
	if (FILE *fp = fopen(realPath, "rb")) {
		uint8_t realPage[PageSize] {};
		const bool read = fseek(fp, static_cast<long>(PageOffset), SEEK_SET) == 0 &&
			fread(realPage, 1, sizeof(realPage), fp) == sizeof(realPage);
		fclose(fp);
		if (read && matchesPageSignature(PageOffset, realPage, sizeof(realPage))) {
			assert(applyPagePatch(PageOffset, realPage, sizeof(realPage)));
			assert(realPage[FindOffset + PatchDelta] == 0x00U);
			puts("wex_mtl_btprefetch_policy: ok (real Graphics 0.4.6 page verified)");
		} else {
			puts("wex_mtl_btprefetch_policy: ok (real driver differs or already patched)");
		}
	} else {
		puts("wex_mtl_btprefetch_policy: ok (synthetic only)");
	}
	return 0;
}
