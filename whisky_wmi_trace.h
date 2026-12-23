#undef TRACE_SYSTEM
#define TRACE_SYSTEM whisky_ntmm

#if !defined(WHISKY_WMI_TRACE_H) || defined(TRACE_HEADER_MULTI_READ)
#define WHISKY_WMI_TRACE_H

#include <linux/tracepoint.h>

TRACE_EVENT(whisky_wmi_event,
    TP_PROTO(u32 provider_id, const u8 *guid, u32 size, u32 flags,
             bool registered),
    TP_ARGS(provider_id, guid, size, flags, registered),
    TP_STRUCT__entry(
        __field(u32, provider_id)
        __array(u8, guid, 16)
        __field(u32, size)
        __field(u32, flags)
        __field(bool, registered)
    ),
    TP_fast_assign(
        __entry->provider_id = provider_id;
        memcpy(__entry->guid, guid, sizeof(__entry->guid));
        __entry->size = size;
        __entry->flags = flags;
        __entry->registered = registered;
    ),
    TP_printk("provider_id=%u guid=%pUl size=%u flags=0x%x registered=%d",
              __entry->provider_id, __entry->guid, __entry->size,
              __entry->flags, __entry->registered)
);

#endif

#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#undef TRACE_INCLUDE_FILE
#define TRACE_INCLUDE_FILE whisky_wmi_trace
#include <trace/define_trace.h>
