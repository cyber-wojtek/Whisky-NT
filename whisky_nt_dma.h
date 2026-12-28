/* 19041.2965 IoGetDmaAdapter (RVA 0x761ad0) and PnpQueryInterface
 * (RVA 0x762ab4). The public PDB has the same GUID and a later age.
 * The offsets below come from the corresponding PE instructions. */
struct whisky_nt_device_description {
    u32 version;
    u8 dma_flags[8];
    u32 bus_number;
    u32 dma_channel;
    s32 interface_type;
    u32 dma_width;
    u32 dma_speed;
    u32 maximum_length;
    u32 dma_port;
    u32 dma_address_width;
    u32 dma_controller_instance;
    u32 dma_request_line;
    u64 device_address;
};

static_assert(offsetof(struct whisky_nt_device_description, interface_type) == 0x14);
static_assert(offsetof(struct whisky_nt_device_description, dma_address_width) == 0x28);
static_assert(sizeof(struct whisky_nt_device_description) == 0x40);

struct whisky_nt_bus_interface_standard {
    u16 size;
    u16 version;
    void *context;
    void *reference;
    void *dereference;
    void *translate_bus_address;
    void *get_dma_adapter;
    void *set_bus_data;
    void *get_bus_data;
};

static_assert(offsetof(struct whisky_nt_bus_interface_standard, context) == 8);
static_assert(offsetof(struct whisky_nt_bus_interface_standard, dereference) == 0x18);
static_assert(offsetof(struct whisky_nt_bus_interface_standard, get_dma_adapter) == 0x28);
static_assert(sizeof(struct whisky_nt_bus_interface_standard) == 0x40);

struct whisky_nt_pnp_query_interface_parameters {
    const guid_t *interface_type;
    u16 size;
    u16 version;
    void *interface;
    void *interface_specific_data;
};

static_assert(offsetof(struct whisky_nt_pnp_query_interface_parameters,
                       interface) == 0x10);
static_assert(offsetof(struct whisky_nt_pnp_query_interface_parameters,
                       interface_specific_data) == 0x18);
static_assert(sizeof(struct whisky_nt_pnp_query_interface_parameters) == 0x20);

static const guid_t whisky_nt_guid_bus_interface_standard =
    GUID_INIT(0x496b8280, 0x6f25, 0x11d0, 0xbe, 0xaf, 0x08, 0x00,
              0x2b, 0xe2, 0x09, 0x2f);

extern void *whisky_call_nt_get_dma_adapter(void *target, void *context,
                                           const void *description,
                                           u32 *map_registers);

static u32 whisky_nt_pnp_query_interface(
    struct whisky_nt_device_object_layout *top, const guid_t *type, u16 version,
    u16 size, void *output, void *interface_specific_data)
{
    struct whisky_nt_pnp_query_interface_parameters parameters = {
        .interface_type = type,
        .size = size,
        .version = version,
        .interface = output,
        .interface_specific_data = interface_specific_data,
    };
    void *irp;
    u8 *stack;
    u32 status;

    if (size < 0x20)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    memset(output, 0, size);
    put_unaligned_le16(size, output);
    put_unaligned_le16(version, (u8 *)output + 2);
    irp = whisky_nt_IoAllocateIrp(READ_ONCE(top->stack_size), 0);
    if (!irp)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;

    stack = whisky_nt_irp_next_stack(irp);
    stack[0] = 0x1b; /* IRP_MJ_PNP */
    stack[1] = 8; /* IRP_MN_QUERY_INTERFACE */
    memcpy(stack + 8, &parameters, sizeof(parameters));
    WRITE_ONCE(*(u32 *)((u8 *)irp + 0x30), WHISKY_NT_STATUS_NOT_SUPPORTED);
    status = whisky_nt_IoSynchronousCallDriver(top, irp);
    whisky_nt_IoFreeIrp(irp);
    return status;
}

static void *whisky_nt_get_bus_dma_adapter(
    const struct whisky_nt_bus_interface_standard *interface,
    const void *description, u32 *map_registers)
{
    struct whisky_nt_image *get_image = NULL, *release_image = NULL;
    void *adapter = NULL;
    unsigned int depth;
    void *routine;

    /* Successful QUERY_INTERFACE already acquired one provider reference.
     * Retain both images until that reference has been returned. */
    if (!interface->dereference ||
        !whisky_image_claim_callback(interface->dereference, &release_image))
        return NULL;
    if (interface->get_dma_adapter &&
        whisky_image_claim_callback(interface->get_dma_adapter, &get_image)) {
        routine = whisky_nt_prepare_callback_target(interface->get_dma_adapter);
        if (routine) {
            depth = whisky_nt_callback_enter();
            adapter = whisky_call_nt_get_dma_adapter(
                routine, interface->context, description, map_registers);
            whisky_nt_callback_leave(depth);
        }
    }
    routine = whisky_nt_require_callback_target(interface->dereference);
    depth = whisky_nt_callback_enter();
    whisky_call_nt_ex_work_item(routine, interface->context);
    whisky_nt_callback_leave(depth);
    whisky_image_release_callback(get_image);
    whisky_image_release_callback(release_image);
    return adapter;
}

static void *WHISKY_NT_MS_ABI whisky_nt_IoGetDmaAdapter(
    void *pdo, const void *description, u32 *map_registers)
{
    const struct whisky_nt_device_description *input = description;
    struct whisky_nt_device_description normalized = {};
    struct whisky_nt_bus_interface_standard interface;
    struct whisky_nt_device_object_layout *top;
    struct whisky_nt_pnp_device_node *node;
    struct whisky_nt_object *object;
    const void *fault = NULL;
    void *adapter = NULL;
    s32 interface_type;
    u32 version, length, required;
    u32 status;

    if (!pdo)
        return NULL;

    whisky_nt_xstate_suspend();
    object = whisky_reference_native_body(pdo, WHISKY_NT_OBJECT_DEVICE);
    node = object ? whisky_nt_pnp_node_from_device(pdo) : NULL;
    if (!node || (READ_ONCE(node->native.flags) & 0x20000)) {
        whisky_nt_pnp_node_put(node);
        whisky_object_put(object);
        whisky_nt_xstate_resume();
        whisky_nt_KeBugCheckEx(0xca, 2, (unsigned long)pdo, 0, 0);
    }
    if (copy_from_kernel_nofault(&interface_type, &input->interface_type,
                                 sizeof(interface_type))) {
        fault = &input->interface_type;
        goto out;
    }
    /* InterfaceTypeUndefined and PNPBus both use DevicePropertyLegacyBusType.
     * The target copies the legacy prefix for versions 0-2 and all of v3. */
    if (interface_type == -1 || interface_type == 15) {
        if (copy_from_kernel_nofault(&version, &input->version, sizeof(version))) {
            fault = &input->version;
            goto out;
        }
        length = version < 3 ? 0x28 : version == 3 ? sizeof(normalized) : 0;
        if (length && copy_from_kernel_nofault(&normalized, input, length)) {
            fault = input;
            goto out;
        }
        status = whisky_nt_IoGetDeviceProperty(
            pdo, 13, sizeof(normalized.interface_type), &normalized.interface_type,
            &required);
        if ((s32)status < 0)
            normalized.interface_type = 1; /* Isa */
        input = &normalized;
    }
    top = whisky_nt_IoGetAttachedDeviceReference(pdo);
    if (!top)
        goto out;

    status = whisky_nt_pnp_query_interface(
        top, &whisky_nt_guid_bus_interface_standard, 1, sizeof(interface),
        &interface, NULL);
    if ((s32)status >= 0)
        adapter = whisky_nt_get_bus_dma_adapter(&interface, input, map_registers);
    whisky_nt_ObfDereferenceObject(top);
out:
    whisky_nt_pnp_node_put(node);
    whisky_object_put(object);
    whisky_nt_xstate_resume();
    if (fault)
        whisky_nt_raise_access_violation((void *)fault, false);
    return adapter;
}
