// Per-plane pitch for IOSurface texture views.
// IGAccelResource::calculateIOSurfaceDeviceCacheVRAMBytes lays out every plane
// of the driver's own copy in a table, but publishes only plane 0 to user
// space. IGAccelResource::initialize then copies that record into each view,
// so Metal samples and blits plane 1+ with the luma pitch. The two are equal
// in 4:2:0/4:2:2 biplanar surfaces, and differ in 4:4:4 and three-plane 4:2:0.
#pragma once
#include <stdint.h>
#include <string.h>

namespace PlanePitch {
constexpr uint8_t View=0x82,Surface=0xC0;
constexpr uint32_t Linear=3,EntryBytes=0x28,MaxPlanes=4,RowAlign=32,MaxPitch=0x40000;
// Bytes of the shared record this code relies on: size, tiling, slot, pitch.
constexpr uint32_t RecordBytes=0x20;

template<class T> inline T load(const uint8_t *p,uint32_t offset) {T v;memcpy(&v,p+offset,sizeof(v));return v;}

struct Entry {uint32_t offset,pitch,rows,tiling;};
inline Entry entry(const uint8_t *table,uint32_t plane) {
    const auto p=table+plane*EntryBytes;
    return {load<uint32_t>(p,4),load<uint32_t>(p,0xC),load<uint16_t>(p,0x12),load<uint16_t>(p,0x1E)};
}
inline uint64_t bytes(const Entry &e) {
    return uint64_t(e.pitch)*((e.rows+RowAlign-1)&~(RowAlign-1));
}
inline bool valid(const Entry &e) {return e.pitch && e.pitch<=MaxPitch && e.rows && e.tiling==Linear;}

struct Fix {bool apply;uint32_t pitch;uint64_t size;};
// record is the view's copy, made by the native initializer. Act only when it
// is exactly plane 0's layout and the whole table agrees with itself.
inline Fix plan(uint8_t view,uint8_t surface,uint32_t plane,const uint8_t *table,uint32_t tableBytes,const uint8_t *record) {
    const Fix none {};
    if(view!=View || surface!=Surface || !plane || !table || !record || tableBytes%EntryBytes)return none;
    const auto count=tableBytes/EntryBytes;
    if(count<2 || count>MaxPlanes || plane>=count)return none;
    // Compression owns the auxiliary fields and never coexists with planes.
    if(load<uint32_t>(record,8)!=Linear || load<uint32_t>(record,0x14) || load<uint32_t>(record,0x18))return none;
    uint64_t offset=0;
    for(uint32_t i=0;i<count;++i) {
        const auto e=entry(table,i);
        if(!valid(e) || e.offset!=offset)return none;
        offset+=bytes(e);
        if(offset>UINT32_MAX)return none;
    }
    const auto first=entry(table,0),wanted=entry(table,plane);
    if(load<uint32_t>(record,0x10)!=first.pitch || load<uint64_t>(record,0)!=bytes(first))return none;
    if(wanted.pitch==first.pitch)return none;
    return {true,wanted.pitch,bytes(wanted)};
}
// Metal derives the row count from size/pitch, so both must change together.
inline void apply(const Fix &fix,uint8_t *record) {
    if(!fix.apply)return;
    memcpy(record,&fix.size,sizeof(fix.size));memcpy(record+0x10,&fix.pitch,sizeof(fix.pitch));
}
}
