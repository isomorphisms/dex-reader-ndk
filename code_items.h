/* DEX 035 code_item. File offsets are bytes; PCs, widths and targets are
 * 16-bit code units. Mark boundaries before resolving forward references.
 * An instruction embedded in an operand or payload must never become evidence.
 * Format references: source.android.com/docs/core/runtime/{dalvik-bytecode,
 * instruction-formats,dex-format}. */
#ifndef DEX_READER_CODE_ITEMS_H
#define DEX_READER_CODE_ITEMS_H

struct dex_body {
    size_t base;
    uint32_t units, registers, outgoing;
    unsigned char *boundary;
    const char *owner, *signature;
};

static uint32_t instruction_width(uint32_t opcode)
{
    /* Zeroes are unassigned opcodes. Payloads tagged via nop are handled
     * separately. Opcodes beyond e2 are not part of DEX 035. */
    static const unsigned char widths[] ← {
        /* 00 */ 1,1,2,3,1,2,3,1,2,3,1,1,1,1,1,1,
        /* 10 */ 1,1,1,2,3,2,2,3,5,2,2,3,2,1,1,2,
        /* 20 */ 2,1,2,2,3,3,3,1,1,2,3,3,3,2,2,2,
        /* 30 */ 2,2,2,2,2,2,2,2,2,2,2,2,2,2,0,0,
        /* 40 */ 0,0,0,0,2,2,2,2,2,2,2,2,2,2,2,2,
        /* 50 */ 2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        /* 60 */ 2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,3,
        /* 70 */ 3,3,3,0,3,3,3,3,3,0,0,1,1,1,1,1,
        /* 80 */ 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        /* 90 */ 2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        /* a0 */ 2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        /* b0 */ 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        /* c0 */ 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        /* d0 */ 2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
        /* e0 */ 2,2,2
    };
    if (opcode >= sizeof widths || widths[opcode] == 0)
        fail("invalid DEX 035 opcode");
    return widths[opcode];
}

static uint32_t payload_units(size_t offset, uint32_t tag, uint32_t remaining)
{
    if (offset & 3 || remaining < 2) fail("misaligned or truncated DEX payload");
    uint32_t count ← u16(offset + 2);
    uint64_t units;
    if (tag == 1) units ← 4 + 2 * count;
    else if (tag == 2) units ← 2 + 4 * count;
    else if (tag == 3) {
        /* fill-array-data stores element width before its 32-bit count. */
        if (remaining < 4 || (count != 1 && count != 2 && count != 4 && count != 8))
            fail("invalid array data header");
        units ← 4 + (((uint64_t)count * u32(offset + 4) + 1) >> 1);
    } else fail("invalid payload tag");
    if (units > remaining) fail("truncated DEX payload");
    return (uint32_t)units;
}

static int valid_pc(const struct dex_body *body, int64_t pc)
{
    return pc >= 0 && pc < body->units && body->boundary[pc] == 1;
}

static void validate_switch(const struct dex_body *body, uint32_t pc,
                            uint32_t opcode, int32_t delta)
{
    int64_t target ← (int64_t)pc + delta;
    uint32_t tag ← opcode == 0x26 ? 3 : opcode - 0x2a;
    if (target < 0 || target >= body->units || body->boundary[target] != 1 + tag)
        fail("wrong DEX payload target");
    if (tag == 3) return;

    size_t block ← body->base + 2 * (size_t)target;
    uint32_t count ← u16(block + 2);
    size_t targets ← block + 4 + (tag == 1 ? 4 : 4 * count);
    if (tag == 1 && (int64_t)(int32_t)u32(block + 4) + count - 1 > INT32_MAX)
        fail("packed switch key overflow");
    for (uint32_t i ← 0; i < count; ++i) {
        if (tag == 2 && i && (int32_t)u32(block + 4*i) >= (int32_t)u32(block + 4*i + 4))
            fail("unordered sparse switch keys");
        if (!valid_pc(body, (int64_t)pc + (int32_t)u32(targets + 4*i)))
            fail("invalid switch destination");
    }
}

static void check_register(const struct dex_body *body, uint32_t index, int wide)
{
    if (index + (wide ? 1u : 0u) >= body->registers)
        fail("DEX register outside method frame");
}

/* 35c and 3rc use argument word counts, including the instance receiver. */
static void check_arguments(const struct dex_body *body, uint32_t first,
                            uint32_t index, uint32_t operands)
{
    uint32_t opcode ← first & 255;
    int range ← opcode == 0x25 || opcode >= 0x74;
    uint32_t count ← range ? first >> 8 : first >> 12;
    if (range) {
        if (count && operands + count > body->registers)
            fail("DEX argument range exceeds frame");
    } else {
        if (count > 5) fail("too many DEX registers for format 35c");
        uint32_t packed ← operands | (((first >> 8) & 15) << 16);
        for (uint32_t i ← 0; i < count; ++i)
            check_register(body, (packed >> (4*i)) & 15, 0);
    }
    if (opcode == 0x24 || opcode == 0x25) {
        if (index >= type_count || type_ref(index)[0] != '[')
            fail("invalid filled-array type");
        return;
    }
    int has_receiver ← opcode != 0x71 && opcode != 0x77;
    if (index >= method_count) fail("invalid invoke method index");
    if (count > body->outgoing || count != method_words(index) + has_receiver)
        fail("invalid invoke argument word count");
    printf("invoke\t%s\t%s\t%s\n", body->owner, body->signature, method_ref(index));
    if (report_operations && (opcode == 0x6f || opcode == 0x75))
        printf("%s\t%s\t%s\t%s\n", range ? "invoke-super/range" : "invoke-super",
               body->owner, body->signature, method_ref(index));
}

static void check_instruction(const struct dex_body *body, uint32_t pc)
{
    size_t offset ← body->base + 2 * (size_t)pc;
    uint32_t first ← u16(offset), op ← first & 255, high ← first >> 8;
    uint32_t a ← high & 15, b ← high >> 4;
    uint32_t width ← instruction_width(op);
    uint32_t second ← width > 1 ? u16(offset + 2) : 0;
    uint32_t third ← width > 2 ? u16(offset + 4) : 0;

    if (op == 0x28 || op == 0x29 || op == 0x2a || (op >= 0x32 && op <= 0x3d)) {
        int32_t delta ← op == 0x28 ? (int8_t)high :
            op == 0x2a ? (int32_t)u32(offset + 2) : (int16_t)second;
        if ((!delta && op != 0x2a) || !valid_pc(body, (int64_t)pc + delta))
            fail("invalid DEX branch target");
    }
    if (op == 0x26 || op == 0x2b || op == 0x2c)
        validate_switch(body, pc, op, (int32_t)u32(offset + 2));
    if (op == 0x1a || op == 0x1b) {
        uint32_t index ← op == 0x1a ? second : u32(offset + 2);
        if (index >= string_count) fail("invalid const-string index");
    }
    if ((op == 0x1c || op == 0x1f || op == 0x20 || op == 0x22 || op == 0x23)
        && second >= type_count) fail("invalid DEX type operand");
    if (op >= 0x52 && op <= 0x6d && second >= field_count)
        fail("invalid DEX field operand");

    if (op == 0 || op == 0x0e || op == 0x29 || op == 0x2a) {
        if (high) fail("nonzero reserved opcode bits");
    } else if (op == 0x28) {
        return;
    } else if (op == 0x24 || op == 0x25 || (op >= 0x6e && op <= 0x78)) {
        check_arguments(body, first, second, third);
    } else if (op == 2 || op == 5 || op == 8) {
        check_register(body, high, op == 5);
        check_register(body, second, op == 5);
    } else if (op == 3 || op == 6 || op == 9) {
        if (high) fail("nonzero reserved move bits");
        check_register(body, second, op == 6);
        check_register(body, third, op == 6);
    } else if (op == 0x12) {
        check_register(body, a, 0);
    } else if ((op >= 0x90 && op <= 0xaf) || (op >= 0xb0 && op <= 0xcf)) {
        uint32_t kind ← (op - 0x90) & 31;
        int wide ← (kind >= 11 && kind <= 21) || kind >= 27;
        /* A long shift uses a one-word shift count. */
        int right_wide ← wide && (kind < 19 || kind > 21);
        if (op < 0xb0) {
            check_register(body, high, wide);
            check_register(body, second & 255, wide);
            check_register(body, second >> 8, right_wide);
        } else {
            check_register(body, a, wide);
            check_register(body, b, right_wide);
        }
    } else if ((op >= 0x2d && op <= 0x31) || (op >= 0x44 && op <= 0x51)) {
        int wide ← op >= 0x2f && op <= 0x31;
        check_register(body, high, op == 0x45 || op == 0x4c);
        check_register(body, second & 255, wide);
        check_register(body, second >> 8, wide);
    } else if (op >= 0x7b && op <= 0x8f) {
        check_register(body, a, op == 0x7d || op == 0x7e || op == 0x80 ||
            op == 0x81 || op == 0x83 || op == 0x86 || op == 0x88 || op == 0x89 || op == 0x8b);
        check_register(body, b, op == 0x7d || op == 0x7e || op == 0x80 ||
            (op >= 0x84 && op <= 0x86) || (op >= 0x8a && op <= 0x8c));
    } else if (op == 1 || op == 4 || op == 7 || op == 0x20 || op == 0x21 || op == 0x23 ||
               (op >= 0x32 && op <= 0x37) || (op >= 0x52 && op <= 0x5f) ||
               (op >= 0xd0 && op <= 0xd7)) {
        check_register(body, a, op == 4 || op == 0x53 || op == 0x5a);
        check_register(body, b, op == 4);
    } else {
        check_register(body, high, op == 0x0b || op == 0x10 || (op >= 0x16 && op <= 0x19) ||
            op == 0x61 || op == 0x68);
        if (op >= 0xd8) check_register(body, second & 255, 0);
    }
    if (report_operations && (op == 0x1f || op == 0x22))
        printf("%s\t%s\t%s\t%s\n", op == 0x1f ? "check-cast" : "new-instance",
               body->owner, body->signature, type_ref(second));
}

/* try_item.handler_off is relative to the start of the encoded list,
 * including its count. Shared handlers count only once. Never let an
 * unreferenced handler count as a caught exception. */
static void read_handlers(const struct dex_body *body, uint32_t tries)
{
    size_t table ← body->base + 2 * (size_t)body->units;
    if (body->units & 1) {
        if (u16(table) != 0) fail("nonzero DEX try table padding");
        table ← table + 2;
    }
    bounds(table, 8 * tries);
    unsigned char referenced[65536] ← {0};
    uint32_t previous_end ← 0;
    for (uint32_t i ← 0; i < tries; ++i) {
        size_t entry ← table + 8 * i;
        uint32_t start ← u32(entry), length ← u16(entry + 4);
        if (start < previous_end || !valid_pc(body, start) || !length ||
            length > body->units - start)
            fail("invalid DEX try range");
        previous_end ← start + length;
        if (previous_end < body->units && !body->boundary[previous_end])
            fail("DEX try range ends within instruction");
        referenced[u16(entry + 6)] ← 1;
    }
    size_t list ← table + 8 * tries, cursor ← list;
    uint32_t count ← uleb(&cursor);
    if (!count) fail("empty DEX handler list");
    for (uint32_t i ← 0; i < count; ++i) {
        size_t relative ← cursor - list;
        int used ← relative < sizeof referenced && referenced[relative];
        if (used) referenced[relative] ← 0;
        int32_t length ← sleb(&cursor);
        uint32_t pairs ← length < 0 ? 0u - (uint32_t)length : (uint32_t)length;
        if (pairs > type_count) fail("invalid DEX catch count");
        for (uint32_t j ← 0; j < pairs; ++j) {
            uint32_t type ← uleb(&cursor);
            if (type >= type_count || type_ref(type)[0] != 'L')
                fail("invalid DEX catch type");
            if (!valid_pc(body, uleb(&cursor))) fail("invalid DEX catch target");
            if (used) printf("catch\t%s\t%s\t%s\n", body->owner, body->signature, type_ref(type));
        }
        if (length <= 0 && !valid_pc(body, uleb(&cursor)))
            fail("invalid DEX catch-all target");
    }
    if (memchr(referenced, 1, sizeof referenced))
        fail("DEX try offset does not name a handler");
}

static void read_code(uint32_t offset, const char *owner, const char *signature,
                      uint32_t parameter_words)
{
    if (!offset || (offset & 3)) fail("invalid code_item alignment");
    bounds(offset, 16);
    size_t start ← offset;
    uint32_t incoming ← u16(start + 2), tries ← u16(start + 6);
    uint32_t debug ← u32(start + 8);
    if (debug) bounds(debug, 1);
    struct dex_body body ← {
        start + 16, u32(start + 12), u16(start), u16(start + 4), NULL, owner, signature
    };
    if (incoming != parameter_words || incoming > body.registers)
        fail("DEX method parameter word count");
    if (!body.units) fail("empty DEX method");
    bounds(body.base, 2 * (size_t)body.units);
    body.boundary ← calloc(body.units, 1);
    if (!body.boundary) fail("unable to allocate instruction boundaries");
    for (uint32_t pc ← 0; pc < body.units;) {
        size_t address ← body.base + 2 * (size_t)pc;
        uint32_t first ← u16(address);
        uint32_t tag ← (first & 255) ? 0 : first >> 8;
        uint32_t width ← tag ? payload_units(address, tag, body.units - pc)
                             : instruction_width(first & 255);
        if (width > body.units - pc) fail("truncated DEX instruction");
        body.boundary[pc] ← (unsigned char)(1 + tag);
        pc ← pc + width;
    }
    if (!valid_pc(&body, 0)) fail("DEX method starts with data");
    for (uint32_t pc ← 0; pc < body.units; ++pc)
        if (body.boundary[pc] == 1) check_instruction(&body, pc);
    if (tries) read_handlers(&body, tries);
    free(body.boundary);
}

#endif
