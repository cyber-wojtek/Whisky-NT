/* SPDX-License-Identifier: GPL-2.0 */

/* Must-equivalence of the low dwords, with separate proof that a register's
 * upper dword is zero. Unknown instructions discard knowledge. This analysis
 * changes no code and is used only to establish a switch table's extent. */
struct whisky_pe_register_state {
    u16 equal[16];
    u16 zero_high;
};

struct whisky_pe_flow_state {
    struct whisky_pe_register_state registers;
    bool reached;
    bool pending;
};

static void whisky_pe_register_forget(struct whisky_pe_register_state *state,
                                      u32 reg)
{
    for (u32 other = 0; other < 16; ++other)
        state->equal[other] &= ~(1U << reg);
    state->equal[reg] = 1U << reg;
    state->zero_high &= ~(1U << reg);
}

static void whisky_pe_register_reset(struct whisky_pe_register_state *state)
{
    memset(state, 0, sizeof(*state));
    for (u32 reg = 0; reg < 16; ++reg)
        state->equal[reg] = 1U << reg;
}

static void whisky_pe_register_transfer(struct whisky_pe_register_state *state,
                                         const struct insn *insn,
                                         enum whisky_pe_flow_kind flow)
{
    u8 opcode = insn->opcode.bytes[0];
    u8 rex = insn->rex_prefix.nbytes ? insn->rex_prefix.bytes[0] : 0;
    u8 modrm = insn->modrm.bytes[0];
    u32 reg = X86_MODRM_REG(modrm) | ((rex & 4) ? 8 : 0);
    u32 rm = X86_MODRM_RM(modrm) | ((rex & 1) ? 8 : 0);
    bool register_operand = insn->modrm.nbytes && X86_MODRM_MOD(modrm) == 3;

    if (flow == WHISKY_PE_FLOW_CALL) {
        whisky_pe_register_reset(state);
        return;
    }
    if (insn->opcode.nbytes == 1) {
        if ((opcode >= 0x70 && opcode <= 0x7f) || opcode == 0xe3 ||
            opcode == 0xe9 || opcode == 0xeb ||
            (opcode == 0x90 && !(rex & 1)) ||
            opcode == 0x3c || opcode == 0x3d || opcode == 0xa8 ||
            opcode == 0xa9 || (opcode >= 0x38 && opcode <= 0x3b) ||
            opcode == 0x84 || opcode == 0x85 ||
            ((opcode == 0x80 || opcode == 0x81 || opcode == 0x83) &&
             X86_MODRM_REG(modrm) == 7))
            return;
        if (opcode == 0x89 || opcode == 0x8b) {
            u32 destination = opcode == 0x8b ? reg : rm;
            u32 source = opcode == 0x8b ? rm : reg;
            u16 aliases = state->equal[source];
            bool zero = insn->opnd_bytes == 4 ||
                        (state->zero_high & (1U << source));

            if (opcode == 0x89 && !register_operand)
                return;
            whisky_pe_register_forget(state, destination);
            if (register_operand && insn->opnd_bytes >= 4) {
                aliases |= 1U << destination;
                state->equal[destination] = aliases;
                for (u32 other = 0; other < 16; ++other)
                    if (aliases & (1U << other))
                        state->equal[other] |= 1U << destination;
            }
            if (insn->opnd_bytes == 4 || (register_operand && zero))
                state->zero_high |= 1U << destination;
            return;
        }
        if (opcode == 0x8d) {
            whisky_pe_register_forget(state, reg);
            if (insn->opnd_bytes == 4)
                state->zero_high |= 1U << reg;
            return;
        }
    } else if (opcode == 0x0f) {
        u8 second = insn->opcode.bytes[1];

        if ((second >= 0x80 && second <= 0x8f) || second == 0x1f ||
            (second == 0x1e && modrm == 0xfa))
            return;
        if (second == 0xb6 || second == 0xb7) {
            whisky_pe_register_forget(state, reg);
            if (insn->opnd_bytes >= 4)
                state->zero_high |= 1U << reg;
            return;
        }
    }
    whisky_pe_register_reset(state);
}

static void whisky_pe_flow_merge(struct whisky_pe_flow_state *states,
                                  u32 *queue, u32 capacity, u32 *tail,
                                  u32 *queued, u32 offset,
                                  const struct whisky_pe_register_state *input)
{
    struct whisky_pe_flow_state *destination = &states[offset];
    bool changed = !destination->reached;

    if (!destination->reached) {
        destination->registers = *input;
        destination->reached = true;
    } else {
        for (u32 reg = 0; reg < 16; ++reg) {
            u16 common = destination->registers.equal[reg] & input->equal[reg];

            changed |= common != destination->registers.equal[reg];
            destination->registers.equal[reg] = common;
        }
        changed |= (destination->registers.zero_high & input->zero_high) !=
                   destination->registers.zero_high;
        destination->registers.zero_high &= input->zero_high;
    }
    if (changed && !destination->pending) {
        destination->pending = true;
        queue[*tail] = offset;
        *tail = (*tail + 1) % capacity;
        ++*queued;
    }
}

static bool whisky_pe_unwind_root(struct whisky_nt_image *image,
                                   const u8 *entry, u32 *root)
{
    const u8 *mapping = image->mapping;

    for (u32 depth = 0; depth < 32; ++depth) {
        u32 unwind = get_unaligned_le32(entry + 8);
        u32 chain;

        if (!whisky_pe_range_ok(unwind, 4, image->image_size))
            return false;
        if (!(mapping[unwind] & 0x20)) {
            *root = get_unaligned_le32(entry);
            return true;
        }
        chain = unwind + 4 + ALIGN(mapping[unwind + 2], 2) * 2;
        if (!whisky_pe_range_ok(chain, 12, image->image_size))
            return false;
        entry = mapping + chain;
    }
    return false;
}

static bool whisky_pe_switch_registers_equal(struct whisky_nt_image *image,
                                              u32 compare_rva, u32 index,
                                              u32 compared)
{
    struct whisky_pe_flow_state *states;
    struct whisky_pe_register_state unknown;
    u32 begin = 0, end = 0, root = 0, capacity;
    u32 head = 0, tail = 0, queued = 0;
    u32 *queue;
    bool equal = false;

    if (index == compared)
        return true;
    if (index >= 16 || compared >= 16)
        return false;
    for (u32 offset = 0; offset < image->exception_size; offset += 12) {
        u8 *entry = (u8 *)image->mapping + image->exception_rva + offset;
        u32 first = get_unaligned_le32(entry);
        u32 last = get_unaligned_le32(entry + 4);

        if (first <= compare_rva && compare_rva < last) {
            if (!whisky_pe_unwind_root(image, entry, &root))
                return false;
            begin = first;
            end = last;
            break;
        }
    }
    /* MSVC separates hot/cold and shrink-wrapped regions into chained
     * RUNTIME_FUNCTION entries. Include the complete shared unwind family. */
    for (u32 offset = 0; end && offset < image->exception_size; offset += 12) {
        const u8 *entry = (u8 *)image->mapping + image->exception_rva + offset;
        u32 candidate;

        if (whisky_pe_unwind_root(image, entry, &candidate) && candidate == root) {
            begin = min(begin, get_unaligned_le32(entry));
            end = max(end, get_unaligned_le32(entry + 4));
        }
    }
    if (!end || end > image->image_size || end - begin > SZ_256K)
        return false;
    capacity = end - begin;
    states = kvcalloc(capacity, sizeof(*states), GFP_KERNEL);
    queue = kvmalloc_array(capacity, sizeof(*queue), GFP_KERNEL);
    if (!states || !queue)
        goto out;
    whisky_pe_register_reset(&unknown);
    whisky_pe_flow_merge(states, queue, capacity, &tail, &queued, 0, &unknown);

    /* A cold fragment or another function can enter this range directly.
     * Such entries cannot inherit assumptions from its ordinary prologue. */
    for (u32 offset = 0; offset < image->exception_size; offset += 12) {
        u8 *entry = (u8 *)image->mapping + image->exception_rva + offset;
        u32 cursor = get_unaligned_le32(entry);
        u32 last = get_unaligned_le32(entry + 4);
        u32 candidate;

        if (last > image->image_size ||
            (whisky_pe_unwind_root(image, entry, &candidate) && candidate == root))
            continue;
        if (cursor >= begin && cursor < end)
            whisky_pe_flow_merge(states, queue, capacity, &tail, &queued,
                                  cursor - begin, &unknown);
        while (cursor < last) {
            struct insn insn;
            s64 relative = 0, target;
            bool has_target = false;
            enum whisky_pe_flow_kind flow;

            if (whisky_insn_decode(&insn, (u8 *)image->mapping + cursor,
                                   min_t(u32, MAX_INSN_SIZE, last - cursor),
                                   INSN_MODE_64) || !insn.length)
                break;
            flow = whisky_pe_direct_flow(&insn, &relative, &has_target);
            target = (s64)cursor + insn.length + relative;
            if (has_target && flow != WHISKY_PE_FLOW_FALLTHROUGH &&
                target >= begin && target < end)
                whisky_pe_flow_merge(states, queue, capacity, &tail, &queued,
                                      target - begin, &unknown);
            cursor += insn.length;
        }
    }
    while (queued) {
        u32 offset = queue[head], cursor = begin + offset, next;
        struct whisky_pe_register_state registers = states[offset].registers;
        struct insn insn;
        enum whisky_pe_flow_kind flow;
        s64 relative = 0, target;
        bool has_target = false;

        head = (head + 1) % capacity;
        --queued;
        states[offset].pending = false;
        if (cursor == compare_rva)
            continue;
        if (whisky_insn_decode(&insn, (u8 *)image->mapping + cursor,
                               min_t(u32, MAX_INSN_SIZE, end - cursor),
                               INSN_MODE_64) || !insn.length)
            continue;
        next = cursor + insn.length;
        flow = whisky_pe_direct_flow(&insn, &relative, &has_target);
        whisky_pe_register_transfer(&registers, &insn, flow);
        target = (s64)next + relative;
        if (has_target && (flow == WHISKY_PE_FLOW_JUMP ||
                           flow == WHISKY_PE_FLOW_CONDITIONAL) &&
            target >= begin && target < end)
            whisky_pe_flow_merge(states, queue, capacity, &tail, &queued,
                                  target - begin, &registers);
        if (next < end && flow != WHISKY_PE_FLOW_JUMP &&
            flow != WHISKY_PE_FLOW_TERMINAL)
            whisky_pe_flow_merge(states, queue, capacity, &tail, &queued,
                                  next - begin, &registers);
    }
    equal = states[compare_rva - begin].reached &&
            (states[compare_rva - begin].registers.equal[index] &
             (1U << compared)) &&
            (states[compare_rva - begin].registers.zero_high & (1U << index));
out:
    kvfree(queue);
    kvfree(states);
    return equal;
}

/* Clang's unoptimized switch lowering preserves the pre-subtraction index
 * through one stack slot. Prove every instruction between its dword copy and
 * reload. No stack adjustment, call, intervening store, or extra control-flow
 * instruction can occur in this accepted sequence. */
static bool whisky_pe_switch_spilled_sub_bound(
    struct whisky_nt_image *image, u32 section_begin, u32 dispatch_rva,
    u32 index_register, u32 *maximum_index)
{
    const u8 *mapping = image->mapping;
    u32 first = dispatch_rva > 48 ? dispatch_rva - 48 : 0;

    first = max(first, section_begin);
    for (u32 begin = first; begin < dispatch_rva; ++begin) {
        struct insn sequence[5];
        u32 cursor = begin;
        u32 source, saved, bound;
        u8 rex, modrm;
        s64 target;
        bool decoded = true;

        for (u32 index = 0; index < ARRAY_SIZE(sequence); ++index) {
            if (cursor >= dispatch_rva || whisky_insn_decode(
                    &sequence[index], mapping + cursor,
                    min_t(u32, MAX_INSN_SIZE, dispatch_rva - cursor),
                    INSN_MODE_64) || !sequence[index].length) {
                decoded = false;
                break;
            }
            cursor += sequence[index].length;
        }
        if (!decoded || cursor != dispatch_rva)
            continue;
        struct insn *copy = &sequence[0], *store = &sequence[1];
        struct insn *subtract = &sequence[2], *branch = &sequence[3];
        struct insn *reload = &sequence[4];

        if (copy->opcode.nbytes != 1 || copy->opcode.bytes[0] != 0x89 ||
            copy->opnd_bytes != 4 || X86_MODRM_MOD(copy->modrm.bytes[0]) != 3)
            continue;
        rex = copy->rex_prefix.nbytes ? copy->rex_prefix.bytes[0] : 0;
        modrm = copy->modrm.bytes[0];
        source = X86_MODRM_REG(modrm) | ((rex & 4) ? 8 : 0);
        saved = X86_MODRM_RM(modrm) | ((rex & 1) ? 8 : 0);
        if (saved != index_register || source == saved || saved == 4 || source == 4)
            continue;
        rex = store->rex_prefix.nbytes ? store->rex_prefix.bytes[0] : 0;
        modrm = store->modrm.bytes[0];
        if (store->opcode.nbytes != 1 || store->opcode.bytes[0] != 0x89 ||
            store->opnd_bytes < 4 || !store->sib.nbytes ||
            X86_MODRM_MOD(modrm) == 3 || X86_MODRM_RM(modrm) != 4 ||
            store->sib.bytes[0] != 0x24 || (rex & 3) ||
            (X86_MODRM_REG(modrm) | ((rex & 4) ? 8 : 0)) != saved)
            continue;
        rex = reload->rex_prefix.nbytes ? reload->rex_prefix.bytes[0] : 0;
        modrm = reload->modrm.bytes[0];
        if (reload->opcode.nbytes != 1 || reload->opcode.bytes[0] != 0x8b ||
            reload->opnd_bytes != store->opnd_bytes || !reload->sib.nbytes ||
            X86_MODRM_MOD(modrm) != X86_MODRM_MOD(store->modrm.bytes[0]) ||
            X86_MODRM_RM(modrm) != 4 || reload->sib.bytes[0] != 0x24 ||
            (rex & 3) ||
            (X86_MODRM_REG(modrm) | ((rex & 4) ? 8 : 0)) != saved ||
            reload->displacement.nbytes != store->displacement.nbytes ||
            reload->displacement.value != store->displacement.value)
            continue;
        rex = subtract->rex_prefix.nbytes ? subtract->rex_prefix.bytes[0] : 0;
        modrm = subtract->modrm.bytes[0];
        if (subtract->opcode.nbytes != 1 || subtract->opnd_bytes != 4)
            continue;
        if (subtract->opcode.bytes[0] == 0x2d && source == 0) {
            bound = subtract->immediate.value;
        } else if ((subtract->opcode.bytes[0] == 0x81 ||
                    subtract->opcode.bytes[0] == 0x83) &&
                   X86_MODRM_MOD(modrm) == 3 && X86_MODRM_REG(modrm) == 5 &&
                   (X86_MODRM_RM(modrm) | ((rex & 1) ? 8 : 0)) == source) {
            bound = subtract->immediate.nbytes == 1 ?
                (s32)(s8)subtract->immediate.value : subtract->immediate.value;
        } else {
            continue;
        }
        if (bound >= 4096 ||
            !((branch->opcode.nbytes == 1 && branch->opcode.bytes[0] == 0x77) ||
              (branch->opcode.nbytes == 2 && branch->opcode.bytes[0] == 0x0f &&
               branch->opcode.bytes[1] == 0x87)))
            continue;
        target = (s64)dispatch_rva - reload->length +
                 (branch->immediate.nbytes == 1 ?
                  (s32)(s8)branch->immediate.value :
                  (s32)branch->immediate.value);
        if (target <= dispatch_rva || target >= image->image_size)
            continue;
        *maximum_index = bound;
        return true;
    }
    return false;
}
