/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef WHISKY_X86_DECODER_H
#define WHISKY_X86_DECODER_H

#include <asm/insn.h>

int whisky_insn_decode(struct insn *insn, const void *bytes, int length,
                       enum insn_mode mode);
int whisky_insn_translate_gs(struct insn *insn, u8 *bytes, int length);
void whisky_insn_init(struct insn *insn, const void *bytes, int length,
                      int x86_64);
int whisky_insn_get_prefixes(struct insn *insn);

#endif
