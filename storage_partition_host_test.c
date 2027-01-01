// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
static struct medium {
    u8 bytes[128*4096];
    u32 sector, media;
    u64 length;
    unsigned operations, short_at, error_at, error_code;
} media;
static unsigned allocations, fail_at, live, checks;
static void *whisky_disk_alloc(size_t n)
{
    if (++allocations == fail_at)
        return NULL;
    void *p = malloc(n);
    assert(p);
    ++live;
    memset(p, 0xa5, n);
    return p;
}
static void whisky_disk_free(void *p)
{
    assert(p && live);
    --live;
    free(p);
}
static u32 whisky_disk_crc(const u8 *p, u32 n)
{
    u32 v = ~0U;
    while (n--) {
        v ^= *p++;
        for (unsigned i=0;i<8;i++)
            v = (v >> 1) ^ ((v & 1) ? 0xedb88320U : 0);
    }
    return ~v;
}
static void put32(u8 *p,u32 x) { memcpy(p,&x,4); }
static void put64(u8 *p,u64 x) { memcpy(p,&x,8); }
static u32 transfer(struct medium *m,void *out,const void *data,u32 n,u64 *done)
{
    assert(m==&media);
    if (++m->operations==m->error_at)
        return m->error_code;
    *done = n-(m->operations==m->short_at);
    memcpy(out,data,*done);
    return 0;
}
static u32 whisky_disk_control(void *device,u32 code,void *out,u32 size,u64 *done)
{
    struct medium *m = device;
    u8 geometry[24] = {0};

    if (code==0x7405c) {
        assert(size==8);
        return transfer(m,out,&m->length,8,done);
    }
    assert(code==0x70000 && size==24);
    put32(geometry+8,m->media);
    put32(geometry+20,m->sector);
    return transfer(m,out,geometry,24,done);
}
static u32 whisky_disk_transfer(void *device,u64 position,void *out,u32 n,u64 *done)
{
    struct medium *m = device;
    assert(position % m->sector==0 && n % m->sector==0);
    assert(position<=m->length && n<=m->length-position);
    return transfer(m,out,m->bytes+position,n,done);
}
#include "whisky_nt_partition.h"

static void reset(u32 size)
{
    assert(!live);
    memset(&media,0,sizeof(media));
    media.sector=size;
    media.media=12;
    media.length=128ULL*size;
}
static u8 *sector(unsigned n) { return media.bytes + n * media.sector; }
static void mbr(unsigned table,unsigned slot,u8 type,u32 lba,u32 length)
{
    u8 *p=sector(table), *e=p+446+slot*16;
    p[510]=0x55; p[511]=0xaa;
    e[4]=type;
    put32(e+8,lba);
    put32(e+12,length);
}
static void header_crc(u8 *p)
{
    put32(p+16,0);
    put32(p+16,whisky_disk_crc(p,92));
}
static void gpt(unsigned h,unsigned array)
{
    u8 *p=sector(h), *e=sector(array)+128;
    memcpy(p,"EFI PART",8);
    put32(p+8,0x10000);
    put32(p+12,92);
    put64(p+24,h);
    put64(p+32,h==1?127:1);
    put64(p+40,8);
    put64(p+48,120);
    p[56]=0x42;
    put64(p+72,array);
    put32(p+80,5);
    put32(p+84,128);
    e[0]=0x31; e[16]=0x41;
    put64(e+32,12); put64(e+40,15);
    put64(e+48,0x8000000000000001ULL);
    e[56]='A'; e[127]=0x55;
    put32(p+88,whisky_disk_crc(sector(array),640));
    header_crc(p);
}
static struct whisky_drive_layout *run(u32 expected)
{
    struct whisky_drive_layout *out=(void *)(uintptr_t)1;
    assert(!live);
    allocations=media.operations=0;
    u32 status=whisky_read_layout(&media,&out);
    if (status!=expected)
        fprintf(stderr,"case %u expected %08x got %08x\n",checks,expected,status);
    assert(status==expected);
    assert(expected ? !out && live==0 : out && live==1);
    ++checks;
    return out;
}
static void inject(void)
{
    whisky_disk_free(run(0));
    unsigned total=allocations, calls=media.operations;
    for (fail_at=1;fail_at<=total;++fail_at)
        run(WHISKY_DISK_NO_MEMORY);
    fail_at=0;
    for (unsigned i=1;i<=calls;++i) {
        media.error_at=i;
        media.error_code=0xc00000a2;
        run(media.error_code);
        media.error_code=WHISKY_DISK_CORRUPT;
        run(media.error_code);
        assert(media.operations==i);
        media.error_at=0;
        media.short_at=i;
        run(WHISKY_DISK_SHORT_IO);
        media.short_at=0;
    }
}
static void check_media(unsigned size)
{
    struct whisky_drive_layout *out;
    reset(size);
    put32(sector(0),123);
    out=run(0);
    assert(!out->style && !out->count && out->mbr.checksum==0U-123);
    whisky_disk_free(out);
    inject();
    media.media=11;
    out=run(0);
    assert(out->count==1 && out->mbr.signature==1 && out->entries[0].mbr.type==4 &&
           out->entries[0].length==media.length && out->entries[0].number==UINT32_MAX);
    whisky_disk_free(out);
    reset(size);
    mbr(0,0,7,2,10);
    sector(0)[446]=128;
    put32(sector(0)+440,0xdeadbeef);
    mbr(0,1,15,20,96);
    mbr(20,0,7,1,3);
    mbr(20,1,5,10,40);
    mbr(30,0,0x83,2,4);
    out=run(0);
    assert(!out->style && out->count==12 && out->mbr.signature==0xdeadbeef);
    assert(out->entries[0].mbr.boot && out->entries[0].mbr.recognized &&
           out->entries[0].offset==2*size && out->entries[0].length==10*size);
    assert(!out->entries[1].mbr.recognized && out->entries[4].offset==21*size &&
           out->entries[5].offset==30*size && out->entries[8].mbr.hidden==2 &&
           out->entries[8].mbr.signature==0xdeadbeef &&
           out->entries[8].mbr.offset==32*size && !out->entries[8].rewrite);
    whisky_disk_free(out);
    inject();
    mbr(30,1,5,10,40);
    run(WHISKY_DISK_CORRUPT);
    reset(size);
    mbr(0,0,0xee,1,127);
    gpt(1,2); gpt(127,125);
    out=run(0);
    assert(out->style==1 && out->count==1 && out->gpt.maximum==5 &&
           out->gpt.id[0]==0x42 && out->gpt.start==8*size && out->gpt.length==113*size);
    struct whisky_partition *p=out->entries;
    assert(p->style==1 && p->number==UINT32_MAX && p->offset==12*size &&
           p->length==4*size && p->gpt.type[0]==0x31 && p->gpt.id[0]==0x41 &&
           p->gpt.attributes==0x8000000000000001ULL && p->gpt.name[0]=='A' &&
           p->gpt.name[71]==0x55 && !p->rewrite && !p->service);
    whisky_disk_free(out);
    inject();
    sector(1)[16]^=1;
    out=run(0);
    assert(out->style==1 && media.operations==6);
    whisky_disk_free(out);
    inject();
    sector(1)[16]^=1;
    sector(2)[130]^=1;
    out=run(0);
    assert(out->style==1 && media.operations==7);
    whisky_disk_free(out);
    sector(127)[0]=0;
    out=run(0);
    assert(!out->style && out->count==4 && out->entries[0].mbr.type==0xee);
    whisky_disk_free(out);
    put32(sector(1)+80,1025);
    header_crc(sector(1));
    out=run(0);
    assert(!out->style && media.operations==6);
    whisky_disk_free(out);
    reset(size);
    media.length=0;
    run(WHISKY_DISK_NOT_READY);
    reset(size);
    media.sector=513;
    run(WHISKY_DISK_CORRUPT);
    assert(!live);
}
int main(void)
{
    assert(whisky_disk_crc((const u8 *)"123456789",9)==0xcbf43926);
    check_media(512);
    check_media(4096);
    printf("partition PASS %u cases, no live allocations\n",checks);
}
