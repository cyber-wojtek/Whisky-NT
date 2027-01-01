// SPDX-License-Identifier: GPL-2.0
/* Exercise the kernel adapter through a real buffered PE driver dispatch. */
#include <stdint.h>

extern uint32_t IoCreateDevice(void *,uint32_t,void *,uint32_t,uint32_t,uint8_t,void **);
extern void IoDeleteDevice(void *);
extern uint32_t IoReadPartitionTableEx(void *,void **);
extern void IofCompleteRequest(void *,int8_t);
extern void ExFreePoolWithTag(void *,uint32_t);

static unsigned mode, controls, reads;
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static uint32_t dispatch(void *device,void *packet)
{
    uint8_t *irp = packet, *stack = *(uint8_t **)(irp+0xb8);
    uint8_t *buffer = *(uint8_t **)(irp+0x18);
    uint32_t length = *(uint32_t *)(stack+8), status = 0xc0000010, done = 0;
    (void)device;
    if (!buffer)
        goto finish;
    for (uint32_t i=0;i<length;i++)
        buffer[i]=0;
    if (*stack==14) {
        uint32_t code=*(uint32_t *)(stack+0x18);
        ++controls;
        if (code==0x7405c && length==8)
            *(uint64_t *)buffer=128*512;
        else if (code==0x70000 && length==24) {
            *(uint32_t *)(buffer+8)=12;
            *(uint32_t *)(buffer+20)=512;
        } else
            goto finish;
    } else if (*stack==3 && length==512 && *(uint64_t *)(stack+16)==0 && (stack[2]&2)) {
        ++reads;
        if (mode==2) {
            status=0xc00000a2;
            goto finish;
        }
        buffer[510]=0x55;
        buffer[511]=0xaa;
        buffer[450]=7;
        buffer[454]=2;
        buffer[458]=10;
    } else
        goto finish;
    done=length-(*stack==3 && mode==1);
    status=0;
finish:
    *(uint32_t *)(irp+0x30)=status;
    *(uintptr_t *)(irp+0x38)=done;
    IofCompleteRequest(irp,0);
    return status;
}

uint32_t DriverEntry(void *driver,void *path)
{
    void *device=0;
    void **major=(void **)((uint8_t *)driver+0x70);
    void *prior_read=major[3], *prior_control=major[14];
    uint32_t result=0;
    (void)path;
    *(void **)((uint8_t *)driver+0x68)=(void *)anchor;
    if (IoCreateDevice(driver,0,0,7,0,0,&device))
        return 0xc00d0001;
    major[3]=major[14]=(void *)dispatch;
    *(uint32_t *)((uint8_t *)device+0x30) |= 4;
    *(uint32_t *)((uint8_t *)device+0x30) &= ~0x80U;
    for (mode=0;mode<3 && !result;++mode) {
        void *output=0;
        controls=reads=0;
        uint32_t status=IoReadPartitionTableEx(device,&output);
        uint8_t *layout=output;
        if (controls!=2 || reads!=1)
            result=0xc00d0002;
        else if (!mode) {
            if (status || !layout || *(uint32_t *)layout ||
                *(uint32_t *)(layout+4)!=4 || *(uint64_t *)(layout+0x38)!=1024 ||
                *(uint64_t *)(layout+0x40)!=5120 || layout[0x50]!=7)
                result=0xc00d0003;
        } else if (layout || status!=(mode==1 ? 0xc0000185 : 0xc00000a2))
            result=0xc00d0004;
        if (layout)
            ExFreePoolWithTag(layout,0x54506f49);
    }
    major[3]=prior_read;
    major[14]=prior_control;
    IoDeleteDevice(device);
    return result;
}
