obj-m += whisky_ntmm.o
whisky_ntmm-objs := whisky_ntmm_core.o whisky_seh.o whisky_seh_callback.o whisky_pool_frontend.o whisky_guard_dispatch.o whisky_xstate_test.o whisky_nofault.o whisky_x86_decoder.o
ccflags-y += -DWHISKY_NTMM_BUGCHECK_PANIC=$(if $(BUGCHECK_PANIC),$(BUGCHECK_PANIC),1)
