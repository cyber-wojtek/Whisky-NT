obj-m += whisky_ntmm.o
whisky_ntmm-objs := whisky_ntmm_core.o whisky_seh.o whisky_seh_callback.o whisky_pool_frontend.o whisky_guard_dispatch.o whisky_xstate_test.o whisky_nofault.o whisky_x86_decoder.o whisky_gs_window.o whisky_nt_audit.o
ccflags-y += -DWHISKY_NTMM_BUGCHECK_PANIC=$(if $(BUGCHECK_PANIC),$(BUGCHECK_PANIC),1)
CFLAGS_whisky_ntmm_core.o += -I$(src)

# Explicit isolated-guest qualification only; normal builds reject this mode.
ifeq ($(WHISKY_LCPB_QUALIFICATION),1)
CFLAGS_whisky_ntmm_core.o += -DWHISKY_LCPB_QUALIFICATION=1
endif

ifeq ($(WHISKY_AUDIT_QUEUE_TEST),1)
obj-m += whisky_audit_queue_test.o
whisky_audit_queue_test-y := audit_queue_semantic_test.o whisky_nt_audit.o
endif
