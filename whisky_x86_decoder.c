/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Module-local x86 decoder derived from Linux v6.18 arch/x86/lib. */
#include <asm/insn.h>
#include "whisky_x86_decoder.h"

insn_attr_t whisky_inat_get_opcode_attribute(insn_byte_t opcode);
int whisky_inat_get_last_prefix_id(insn_byte_t prefix);
insn_attr_t whisky_inat_get_escape_attribute(insn_byte_t opcode,
                                             int prefix_id,
                                             insn_attr_t escape_attr);
insn_attr_t whisky_inat_get_group_attribute(insn_byte_t modrm, int prefix_id,
                                            insn_attr_t group_attr);
insn_attr_t whisky_inat_get_avx_attribute(insn_byte_t opcode,
                                          insn_byte_t map,
                                          insn_byte_t prefix);
insn_attr_t whisky_inat_get_xop_attribute(insn_byte_t opcode,
                                          insn_byte_t map);
void whisky_insn_init(struct insn *insn, const void *bytes, int length,
                      int x86_64);
int whisky_insn_get_opcode(struct insn *insn);
int whisky_insn_get_modrm(struct insn *insn);
int whisky_insn_rip_relative(struct insn *insn);
int whisky_insn_get_sib(struct insn *insn);
int whisky_insn_get_displacement(struct insn *insn);
int whisky_insn_get_immediate(struct insn *insn);
int whisky_insn_get_length(struct insn *insn);
#include "whisky_x86_inat.c"
#include "whisky_x86_insn.c"

/* Linux inline helpers use these unexported names. Keep aliases local to this
 * translation unit so the module does not depend on kernel exports. */
insn_attr_t inat_get_opcode_attribute(insn_byte_t opcode)
{
    return whisky_inat_get_opcode_attribute(opcode);
}

int inat_get_last_prefix_id(insn_byte_t prefix)
{
    return whisky_inat_get_last_prefix_id(prefix);
}

int insn_get_prefixes(struct insn *insn)
{
    return whisky_insn_get_prefixes(insn);
}
