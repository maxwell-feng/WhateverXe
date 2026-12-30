// Copyright (c) 2026 b00t0x. BSD-3-Clause.
// Opt-in (-wex-mtl-btprefetch) in-memory Metal driver patch via Lilu's
// _cs_validate_page hook (same mechanism as RestrictEvents). Driver pages are
// patched after the kernel validated the signed page, so the bundle on disk and
// its AMFIAnchor-trusted signature stay untouched.
#include "kern_wex_mtl_btprefetch.hpp"
#include "kern_wex_mtl_btprefetch_policy.hpp"
#include <Headers/kern_api.hpp>
#include <Headers/kern_user.hpp>
#include <Headers/kern_util.hpp>
#include <IOKit/IORegistryEntry.h>
#include <libkern/OSAtomic.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSSerialize.h>
#include <sys/vnode.h>

namespace {
constexpr size_t MTLPageSize = WexMtlBtPrefetchPolicy::PageSize;

using CsValidatePage = void (*)(vnode_t vp, memory_object_t pager,
	memory_object_offset_t page_offset, const void *data,
	int *validated_p, int *tainted_p, int *nx_p);

mach_vm_address_t orgCsValidatePage {};
bool requested {};
bool ready {};
// [0] pages patched, [1] signature matches rejected by the path check.
volatile SInt32 hits[2] {};

bool serializeHits(void *, void *, OSSerialize *serializer) {
	uint32_t out[2] {
		static_cast<uint32_t>(__atomic_load_n(&hits[0], __ATOMIC_RELAXED)),
		static_cast<uint32_t>(__atomic_load_n(&hits[1], __ATOMIC_RELAXED)),
	};
	auto *data = OSData::withBytes(out, sizeof(out));
	if (!data) return false;
	const bool ok = data->serialize(serializer);
	data->release();
	return ok;
}

__attribute__((noinline))
void maybePatchPage(vnode_t vp, uint64_t pageOffset, const void *data,
		const int *validated_p, const int *tainted_p) {
	if (!vp || !data) return;
	if (validated_p && !*validated_p) return;
	if (tainted_p && *tainted_p) return;

	auto *page = static_cast<uint8_t *>(const_cast<void *>(data));
	// Signature first: other binaries at the same page offset never pay for a
	// VFS path lookup.
	if (!WexMtlBtPrefetchPolicy::matchesPageSignature(pageOffset, page, MTLPageSize)) return;

	char path[256] {};
	int pathlen = static_cast<int>(sizeof(path));
	if (vn_getpath(vp, path, &pathlen) != 0) return;
	if (!WexMtlBtPrefetchPolicy::matchTargetPath(path)) {
		OSIncrementAtomic(&hits[1]);
		return;
	}

	if (WexMtlBtPrefetchPolicy::applyPagePatch(pageOffset, page, MTLPageSize)) {
		if (OSIncrementAtomic(&hits[0]) == 0)
			SYSLOG("wex", "MTL binding-table prefetch count cleared");
	}
}

void wrapCsValidatePage(vnode_t vp, memory_object_t pager,
		memory_object_offset_t page_offset, const void *data,
		int *validated_p, int *tainted_p, int *nx_p) {
	FunctionCast(wrapCsValidatePage, orgCsValidatePage)(
		vp, pager, page_offset, data, validated_p, tainted_p, nx_p);
	const auto off = static_cast<uint64_t>(page_offset);
	if (UNLIKELY(ready && WexMtlBtPrefetchPolicy::isCandidatePageOffset(off))) {
		maybePatchPage(vp, off, data, validated_p, tainted_p);
	}
}
}

void WexMtlBtPrefetch::processKernel(KernelPatcher &patcher) {
	if (requested) return;
	auto *root = IORegistryEntry::getRegistryRoot();
	requested = checkKernelArgument("-wex-mtl-btprefetch");
	if (root) root->setProperty("WEXMtlBtPrefetchRequested", requested);
	if (!requested) return;

	bool hooked = false;
	if (getKernelVersion() >= KernelVersion::BigSur) {
		KernelPatcher::RouteRequest routes[] {
			{"_cs_validate_page", wrapCsValidatePage, orgCsValidatePage}
		};
		hooked = patcher.routeMultiple(KernelPatcher::KernelID, routes, arrsize(routes));
		patcher.clearError();
	}
	ready = hooked;
	if (root) {
		root->setProperty("WEXMtlBtPrefetchReady", ready);
		if (ready) {
			if (auto *ser = OSSerializer::forTarget(nullptr, serializeHits)) {
				root->setProperty("WEXMtlBtPrefetchHits", ser);
				ser->release();
			}
		}
	}
	SYSLOG("wex", "MTL btprefetch hook=%d", ready);
}
