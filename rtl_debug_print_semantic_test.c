#include <stdarg.h>
#include <stdint.h>

__declspec(dllimport) uint32_t vDbgPrintEx(
    uint32_t component_id, uint32_t level, const char *format,
    va_list arguments);

static uint32_t invoke_vdbg_print(uint32_t component_id, uint32_t level,
                                  const char *format, ...)
{
    va_list arguments;
    uint32_t result;

    va_start(arguments, format);
    result = vDbgPrintEx(component_id, level, format, arguments);
    va_end(arguments);
    return result;
}

uint32_t rtl_debug_print_semantic_test(void)
{
    (void)invoke_vdbg_print(0x65, 0,
                            "Whisky vDbgPrintEx semantic %s:%04x\n",
                            "formatted", 0x1904U);
    return 0;
}
