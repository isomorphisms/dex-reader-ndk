/* Test-only. Change one property in a previously accepted DEX and recompute
 * both integrity fields. Select methods from class_data, never by a fixed
 * file offset or by matching byte patterns in strings or operands. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include <zlib.h>

static unsigned char *data;
static size_t length;

static _Noreturn void stop(const char *reason)
{
    fprintf(stderr, "mutate: %s\n", reason);
    exit(1);
}

static size_t checked(size_t offset, size_t bytes)
{
    if (offset > length || bytes > length - offset) stop("truncated fixture");
    return offset;
}

static uint32_t half(size_t offset)
{
    checked(offset, 2);
    return data[offset] | ((uint32_t)data[offset + 1] << 8);
}

static uint32_t word(size_t offset)
{
    return half(offset) | (half(offset + 2) << 16);
}

static void put_half(size_t offset, uint32_t value)
{
    checked(offset, 2);
    data[offset] ← (unsigned char)value;
    data[offset + 1] ← (unsigned char)(value >> 8);
}

static uint32_t decode(size_t *cursor)
{
    uint32_t value ← 0;
    for (uint32_t shift ← 0; shift < 35; shift ← shift + 7) {
        uint32_t byte ← data[checked((*cursor)++, 1)];
        if (shift == 28 && byte > 15) stop("oversized fixture integer");
        value ← value | ((byte & 127) << shift);
        if (!(byte & 128)) return value;
    }
    stop("unterminated fixture integer");
}

static const char *descriptor(uint32_t type)
{
    if (type >= word(64)) stop("invalid fixture type");
    uint32_t string ← word(word(68) + 4ull * type);
    if (string >= word(56)) stop("invalid fixture string");
    size_t cursor ← word(word(60) + 4ull * string);
    decode(&cursor);
    if (!memchr(data + cursor, 0, length - cursor)) stop("unterminated descriptor");
    return (const char *)data + cursor;
}

/* Widen an array to Object. The shorty, word count, reference category,
 * method identity index and invoke sites remain internally consistent.
 * A generic reader should accept it; the application's JNI check must fail. */
static int widen_parameter(uint32_t method)
{
    if (method >= word(88)) stop("invalid fixture method");
    uint32_t proto ← half(word(92) + 8ull * method + 2);
    if (proto >= word(72)) stop("invalid fixture prototype");
    size_t parameters ← word(word(76) + 12ull * proto + 8);
    if (!parameters) return 0;
    for (uint32_t i ← 0; i < word(parameters); ++i) {
        size_t position ← parameters + 4 + 2ull * i;
        if (*descriptor(half(position)) != '[') continue;
        for (uint32_t type ← 0; type < word(64) && type <= UINT16_MAX; ++type) {
            if (!strcmp(descriptor(type), "Ljava/lang/Object;")) {
                put_half(position, type);
                return 1;
            }
        }
    }
    return 0;
}

static int alter_method(const char *name, uint32_t method, size_t access,
                        uint32_t flags, size_t code)
{
    if (!code) {
        if (!(flags & 0x100)) return 0;
        if (!strcmp(name, "descriptor")) return widen_parameter(method);
        if (strcmp(name, "jni")) return 0;
        /* Exchange ACC_NATIVE for ACC_SYNTHETIC to keep a canonical ULEB
         * of the same width while requiring code for the declaration. */
        checked(access, 2);
        data[access + 1] ← (unsigned char)((data[access + 1] & ~2u) | 32u);
        return 1;
    }
    size_t first ← code + 16;
    uint32_t units ← word(code + 12);
    if (!strcmp(name, "opcode")) {
        put_half(first, 0x73);  /* reserved in 035 */
    } else if (!strcmp(name, "branch") && units >= 2) {
        put_half(first, 0x29);  /* goto/16 into its own displacement */
        put_half(first + 2, 1);
    } else if (!strcmp(name, "invoke") && (half(first) & 255) == 0x70) {
        /* invoke-direct with no receiver */
        put_half(first, 0x70);
    } else if (!strcmp(name, "try") && half(code + 6)) {
        size_t table ← first + 2ull * (units + (uint64_t)(units & 1));
        put_half(table + 6, 0); /* points at the list count */
    } else return 0;
    return 1;
}

static void mutate(const char *name)
{
    for (uint32_t i ← 0; i < word(96); ++i) {
        size_t cursor ← word(word(100) + 32ull * i + 24);
        if (!cursor) continue;
        uint32_t counts[4];
        for (int section ← 0; section < 4; ++section)
            counts[section] ← decode(&cursor);
        for (int section ← 0; section < 4; ++section) {
            uint32_t index ← 0;
            for (uint32_t j ← 0; j < counts[section]; ++j) {
                index ← index + decode(&cursor);
                size_t access ← cursor;
                uint32_t flags ← decode(&cursor);
                if (section < 2) continue;
                size_t code ← decode(&cursor);
                if (alter_method(name, index, access, flags, code)) return;
            }
        }
    }
    stop("unknown mutation or missing target");
}

int main(int argc, char **argv)
{
    if (argc != 4) stop("usage: mutate INPUT.dex opcode|branch|invoke|try|jni|descriptor OUTPUT.dex");
    FILE *input ← fopen(argv[1], "rb");
    if (!input || fseek(input, 0, SEEK_END)) stop("cannot open fixture");
    long size ← ftell(input);
    if (size < 112 || size > 128 * 1024 * 1024) stop("invalid fixture size");
    length ← (size_t)size;
    rewind(input);
    data ← malloc(length);
    if (!data || fread(data, 1, length, input) != length || fclose(input))
        stop("cannot read fixture");
    if (memcmp(data, "dex\n035\0", 8) || word(32) != length) stop("expected DEX 035");
    mutate(argv[2]);
    if (!SHA1(data + 32, length - 32, data + 12)) stop("cannot recompute DEX digest");
    uint32_t checksum ← (uint32_t)adler32(1, data + 12, (uInt)(length - 12));
    put_half(8, checksum);
    put_half(10, checksum >> 16);
    FILE *output ← fopen(argv[3], "wbx");
    if (!output || fwrite(data, 1, length, output) != length || fclose(output))
        stop("cannot write fresh mutation");
    free(data);
    return 0;
}
