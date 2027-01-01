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

/* Fragments stay below a trace ring page. Sequence and offset permit
 * interleaving and expose lost fragments without mixing different writes. */
TRACE_EVENT(whisky_etw,
    TP_PROTO(u64 sequence, const u8 *provider, const u8 *descriptor,
             const u8 *activity, const u8 *related, u32 supplied, u32 count,
             u32 total, u32 offset, const u8 *data, u32 length),
    TP_ARGS(sequence, provider, descriptor, activity, related, supplied,
            count, total, offset, data, length),
    TP_STRUCT__entry(
        __field(u64, sequence)
        __array(u8, provider, 16)
        __array(u8, descriptor, 16)
        __array(u8, activity, 16)
        __array(u8, related, 16)
        __field(u32, supplied)
        __field(u32, count)
        __field(u32, total)
        __field(u32, offset)
        __dynamic_array(u8, payload, length)
    ),
    TP_fast_assign(
        __entry->sequence = sequence;
        memcpy(__entry->provider, provider, 16);
        memcpy(__entry->descriptor, descriptor, 16);
        memcpy(__entry->activity, activity, 16);
        memcpy(__entry->related, related, 16);
        __entry->supplied = supplied;
        __entry->count = count;
        __entry->total = total;
        __entry->offset = offset;
        if (length)
            memcpy(__get_dynamic_array(payload), data, length);
    ),
    TP_printk("seq=%llu provider=%pUl descriptor=%s activity=%pUl related=%pUl supplied=%u count=%u total=%u offset=%u payload=%s",
              __entry->sequence, __entry->provider, __print_hex(__entry->descriptor, 16),
              __entry->activity, __entry->related, __entry->supplied,
              __entry->count, __entry->total, __entry->offset,
              __print_hex(__get_dynamic_array(payload), __get_dynamic_array_len(payload)))
);

#endif

#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#undef TRACE_INCLUDE_FILE
#define TRACE_INCLUDE_FILE whisky_wmi_trace
#include <trace/define_trace.h>
