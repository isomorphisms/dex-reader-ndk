/* Independent host reader for the Idriç DEX 035 output profile.
 * Offsets are checked against the input before dereferencing. Names and
 * descriptors are separate from arbitrary, possibly multiline literals. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include <zlib.h>

static uint8_t *data;
static size_t length;
static uint32_t string_count, type_count, proto_count, field_count, method_count, class_count;
static uint32_t strings, types, protos, fields, methods, classes, data_start;
static const char **string_pool;
static char **method_pool;
static uint32_t *argument_words;
static unsigned char *defined_methods, *defined_fields, *defined_types;
static uint32_t code_count, expected_codes;
static size_t allocated;
static int report_operations;

static _Noreturn void fail(const char *reason)
{
    fprintf(stderr, "FAIL %s\n", reason);
    exit(1);
}

static void *reserve(size_t count, size_t width)
{
    if (count > (256 * 1024 * 1024 - allocated) ÷ width) fail("reader memory limit");
    allocated ← allocated + count * width;
    void *p ← calloc(count ? count : 1, width);
    if (!p) fail("reader allocation");
    return p;
}

static void bounds(size_t offset, size_t bytes)
{
    if (offset > length || bytes > length - offset) fail("truncated DEX");
}

static uint32_t u16(size_t offset)
{
    bounds(offset, 2);
    return data[offset] | ((uint32_t)data[offset + 1] << 8);
}

static uint32_t u32(size_t offset)
{
    return u16(offset) | (u16(offset + 2) << 16);
}

static uint32_t leb(size_t *cursor, int is_signed)
{
    uint32_t value ← 0;
    for (unsigned shift ← 0; shift <= 28; shift ← shift + 7) {
        bounds(*cursor, 1);
        uint32_t b ← data[(*cursor)++];
        if (shift == 28 && (is_signed ? (b > 7 && b < 120) : b > 15))
            fail("overflow in DEX variable integer");
        value ← value | ((b & 127) << shift);
        if (!(b & 128)) {
            if (is_signed && (b & 64) && shift < 28)
                value ← value | (UINT32_MAX << (shift + 7));
            return value;
        }
    }
    fail("unterminated DEX variable integer");
}

static uint32_t uleb(size_t *cursor) { return leb(cursor, 0); }
static int32_t sleb(size_t *cursor) { return (int32_t)leb(cursor, 1); }

static void check_header(void)
{
    bounds(0, 112);
    if (memcmp(data, "dex\n035\0", 8) || u32(32) != length ||
        u32(36) != 112 || u32(40) != 0x12345678 || u32(44) || u32(48))
        fail("expected standalone little-endian DEX 035");
    uint8_t digest[SHA_DIGEST_LENGTH];
    if (!SHA1(data + 32, length - 32, digest) || memcmp(data + 12, digest, sizeof digest))
        fail("DEX SHA-1 mismatch");
    if (adler32(1, data + 12, (uInt)(length - 12)) != u32(8))
        fail("DEX Adler-32 mismatch");

    data_start ← u32(108);
    if (data_start < 112 || data_start > length || data_start % 4 ||
        u32(104) != length - data_start) fail("DEX data section");
    const unsigned widths[] ← {4, 4, 12, 8, 8, 32};
    uint32_t *counts[] ← {&string_count, &type_count, &proto_count,
                          &field_count, &method_count, &class_count};
    uint32_t *starts[] ← {&strings, &types, &protos, &fields, &methods, &classes};
    size_t after ← 112;
    unsigned required ← 0;
    for (unsigned i ← 0; i < 6; ++i) {
        uint32_t count ← u32(56 + 8*i), offset ← u32(60 + 8*i);
        *counts[i] ← count;
        *starts[i] ← offset;
        if (!count && !offset) continue;
        if (!count || offset % 4 || offset < after || offset > data_start ||
            count > (data_start - offset) ÷ widths[i])
            fail("invalid DEX table extent");
        after ← offset + count * widths[i];
        required ← required | (1u << (i + 1));
    }
    if (!class_count || class_count > type_count || type_count > 65535 ||
        proto_count > 65535) fail("invalid DEX table count");

    uint32_t map ← u32(52);
    if (map < data_start || map % 4) fail("invalid DEX map");
    uint32_t entries ← u32(map);
    bounds(map + 4, (size_t)entries * 12);
    unsigned char seen[65536] ← {0};
    uint32_t previous ← 0;
    for (uint32_t i ← 0; i < entries; ++i) {
        size_t row ← map + 4 + i * 12;
        uint32_t tag ← u16(row), count ← u32(row + 4), start ← u32(row + 8);
        if (seen[tag] || u16(row + 2) || !count || start >= length ||
            (i && start <= previous) || (tag > 6 && start < data_start))
            fail("duplicate or invalid DEX map item");
        seen[tag] ← 1;
        previous ← start;
        if (tag >= 1 && tag <= 6) {
            if (count != *counts[tag - 1] || start != *starts[tag - 1])
                fail("DEX map disagrees with table");
            required ← required & ~(1u << tag);
        } else if (tag == 0 && (start || count != 1)) fail("invalid header map item");
        else if (tag == 0x1000 && (start != map || count != 1)) fail("invalid map self reference");
        else if (tag == 0x2001) expected_codes ← count;
        else if (tag == 0x2002 && count != string_count) fail("string count mismatch");
    }
    if (required || !seen[0] || !seen[0x1000] || !seen[0x2002]) fail("incomplete DEX map");
}

static void read_strings(void)
{
    string_pool ← reserve(string_count, sizeof *string_pool);
    for (uint32_t i ← 0; i < string_count; ++i) {
        size_t cursor ← u32(strings + 4*i);
        if (cursor < data_start) fail("string outside DEX data");
        uint32_t units ← uleb(&cursor);
        string_pool[i] ← (const char *)data + cursor;
        while (units--) {
            bounds(cursor, 1);
            unsigned b ← data[cursor++];
            if (!b || (b >= 128 && b < 192) || b >= 240) fail("invalid modified UTF-8");
            unsigned extra ← b < 128 ? 0 : b < 224 ? 1 : 2;
            bounds(cursor, extra);
            if (b == 193 || (b == 192 && data[cursor] != 128) ||
                (b == 224 && data[cursor] < 160)) fail("overlong modified UTF-8");
            while (extra--) if ((data[cursor++] & 192) != 128) fail("invalid continuation byte");
        }
        bounds(cursor, 1);
        if (data[cursor]) fail("DEX string length mismatch");
    }
}

/* Never interpolate arbitrary string constants into the record stream. */
static const char *symbol(uint32_t index)
{
    if (index >= string_count) fail("bad symbol index");
    const char *s ← string_pool[index];
    if (!*s || strpbrk(s, "\r\t\n") || strlen(s) > 65535) fail("invalid symbol");
    return s;
}

static const char *type_ref(uint32_t index)
{
    if (index >= type_count) fail("bad DEX type index");
    return symbol(u32(types + 4*index));
}

static const char *method_ref(uint32_t index)
{
    if (index >= method_count) fail("bad method index");
    return method_pool[index];
}

static uint32_t method_words(uint32_t index)
{
    if (index >= method_count) fail("bad method word index");
    return argument_words[index];
}

static uint32_t type_list(uint32_t offset)
{
    if (!offset) return 0;
    if (offset < data_start || offset % 4) fail("invalid type list");
    uint32_t count ← u32(offset);
    bounds(offset + 4, (size_t)count * 2);
    if (count > 65535) fail("type list too long");
    return count;
}

static char short_type(const char *type)
{
    return type[0] == '[' ? 'L' : type[0];
}

static void read_references(void)
{
    for (uint32_t i ← 0; i < type_count; ++i) {
        const char *name ← type_ref(i);
        const char *element ← name + strspn(name, "[");
        size_t n ← strlen(element);
        if (element - name > 255 || !n || (element != name && *element == 'V') ||
            (*element == 'L' ? (n < 3 || element[n-1] != ';' || strcspn(element, "();[") != n-1)
                             : (n != 1 || !strchr("VZBSCIJFD", *element))))
            fail("bad type descriptor");
        printf("type\t%s\n", name);
    }
    char **descriptors ← reserve(proto_count, sizeof *descriptors);
    uint32_t *words ← reserve(proto_count, sizeof *words);
    for (uint32_t i ← 0; i < proto_count; ++i) {
        size_t row ← protos + i*12;
        const char *shorty ← symbol(u32(row));
        const char *result ← type_ref(u32(row + 4));
        uint32_t list ← u32(row + 8), count ← type_list(list);
        if (strlen(shorty) != count + 1 || shorty[0] != short_type(result))
            fail("DEX prototype return or arity");
        size_t bytes ← 3 + strlen(result);
        for (uint32_t j ← 0; j < count; ++j) {
            const char *arg ← type_ref(u16(list + 4 + 2*j));
            if (*arg == 'V' || shorty[j+1] != short_type(arg)) fail("DEX prototype parameter");
            words[i] ← words[i] + 1 + (*arg == 'J' || *arg == 'D');
            bytes ← bytes + strlen(arg);
        }
        char *p ← reserve(bytes, 1);
        descriptors[i] ← p;
        *p++ ← '(';
        for (uint32_t j ← 0; j < count; ++j) {
            const char *arg ← type_ref(u16(list + 4 + 2*j));
            memcpy(p, arg, strlen(arg));
            p ← p + strlen(arg);
        }
        *p++ ← ')';
        strcpy(p, result);
    }
    method_pool ← reserve(method_count, sizeof *method_pool);
    argument_words ← reserve(method_count, sizeof *argument_words);
    for (uint32_t i ← 0; i < method_count; ++i) {
        size_t row ← methods + 8*i;
        const char *owner ← type_ref(u16(row)), *name ← symbol(u32(row + 4));
        uint32_t proto ← u16(row + 2);
        if (proto >= proto_count || strpbrk(name, "();[/")) fail("method name or prototype");
        size_t bytes ← strlen(owner) + strlen(name) + strlen(descriptors[proto]) + 3;
        method_pool[i] ← reserve(bytes, 1);
        snprintf(method_pool[i], bytes, "%s->%s%s", owner, name, descriptors[proto]);
        argument_words[i] ← words[proto];
    }
    for (uint32_t i ← 0; i < field_count; ++i) {
        size_t row ← fields + 8*i;
        if (*type_ref(u16(row)) != 'L' || *type_ref(u16(row+2)) == 'V' ||
            strpbrk(symbol(u32(row + 4)), ":();[/")) fail("bad DEX field");
    }
}

#include "code_items.h"

static void read_members(uint32_t klass, uint32_t offset)
{
    const char *owner ← type_ref(klass);
    if (!offset) return;
    if (offset < data_start) fail("invalid class data offset");
    size_t cursor ← offset;
    uint32_t counts[4];
    for (unsigned k ← 0; k < 4; ++k) counts[k] ← uleb(&cursor);
    for (unsigned k ← 0; k < 4; ++k) {
        uint32_t index ← 0, limit ← k < 2 ? field_count : method_count;
        for (uint32_t j ← 0; j < counts[k]; ++j) {
            uint32_t delta ← uleb(&cursor), flags ← uleb(&cursor);
            if (delta >= limit - index || (j && !delta)) fail("invalid encoded member index");
            index ← index + delta;
            size_t row ← (k < 2 ? fields : methods) + 8*index;
            if (u16(row) != klass) fail("wrong member owner");
            if (k < 2) {
                if (defined_fields[index] || !!(flags & 8) != (k == 0)) fail("field definition mismatch");
                defined_fields[index] ← 1;
                printf("field\t%s\t%s:%s\t%x\n", owner, symbol(u32(row+4)), type_ref(u16(row+2)), flags);
            } else {
                if (defined_methods[index] || !!(flags & 0x1000a) != (k == 2))
                    fail("method definition mismatch");
                defined_methods[index] ← 1;
                uint32_t code ← uleb(&cursor);
                if (!!(flags & 0x500) == !!code || (code && code < data_start))
                    fail("method code disagrees with native or abstract flags");
                const char *signature ← method_ref(index) + strlen(owner) + 2;
                printf("method\t%s\t%s\t%x\n", owner, signature, flags);
                if (code) {
                    ++code_count;
                    read_code(code, owner, signature, method_words(index) + !(flags & 8));
                }
            }
        }
    }
}

static void read_classes(void)
{
    defined_fields ← reserve(field_count, 1);
    defined_methods ← reserve(method_count, 1);
    defined_types ← reserve(type_count, 1);
    for (uint32_t i ← 0; i < class_count; ++i) {
        size_t row ← classes + 32*i;
        uint32_t klass ← u32(row), parent ← u32(row+8), list ← u32(row+12);
        const char *owner ← type_ref(klass);
        if (*owner != 'L' || defined_types[klass] || klass == parent) fail("invalid class definition");
        defined_types[klass] ← 1;
        printf("class\t%s\t%s\t%x\n", owner, parent == UINT32_MAX ? "-" : type_ref(parent), u32(row+4));
        uint32_t count ← type_list(list);
        for (uint32_t j ← 0; j < count; ++j)
            printf("implements\t%s\t%s\n", owner, type_ref(u16(list + 4 + 2*j)));
        read_members(klass, u32(row+24));
    }
    if (code_count != expected_codes) fail("DEX code item count mismatch");
}

int main(int argc, char **argv)
{
    report_operations ← argc == 3 && !strcmp(argv[1], "--operations");
    if (argc != 2 && !report_operations) fail("usage: read-dex [--operations] FILE.dex");
    FILE *input ← fopen(argv[argc - 1], "rb");
    if (!input || fseek(input, 0, SEEK_END)) fail("cannot open DEX");
    long size ← ftell(input);
    if (size < 112 || size > 64 * 1024 * 1024) fail("DEX file size outside reader profile");
    length ← (size_t)size;
    rewind(input);
    data ← reserve(length, 1);
    if (fread(data, 1, length, input) != length || fclose(input)) fail("DEX read");
    check_header();
    read_strings();
    read_references();
    read_classes();
    printf("complete\t%u\t%u\n", class_count, code_count);
    if (fflush(stdout) || ferror(stdout)) fail("cannot write DEX records");
    return 0;
}
