/* Independent, test-only DEX 035. A constructor invokes Object.<init>.
 * run() passes null to native sink(int[]) and catches Throwable. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include <zlib.h>

static unsigned char dex[1024];
static uint32_t cursor;

static void byte(unsigned value)
{
    if (cursor >= sizeof dex) abort();
    dex[cursor++] ← (unsigned char)value;
}

static void half(uint32_t value) { byte(value); byte(value >> 8); }
static void word(uint32_t value) { half(value); half(value >> 16); }
static void align4(void) { while (cursor & 3) byte(0); }

static void patch(uint32_t offset, uint32_t value)
{
    uint32_t end ← cursor;
    if (offset + 4 > end) abort();
    cursor ← offset;
    word(value);
    cursor ← end;
}

static void leb(uint32_t value)
{
    while (value >= 128) {
        byte(128 | (value & 127));
        value ← value >> 7;
    }
    byte(value);
}

static void section(unsigned type, unsigned count, unsigned offset)
{
    half(type); half(0); word(count); word(offset);
}

static void build(void)
{
    static const char *const names[] ← {
        "<init>", "LFixture;", "Ljava/lang/Object;", "Ljava/lang/Throwable;",
        "V", "VL", "[I", "run", "sink"
    };
    memcpy(dex, "dex\n035\0", 8);
    cursor ← 112;
    uint32_t strings ← cursor;
    for (unsigned i ← 0; i < 9; ++i) word(0);
    uint32_t types ← cursor;
    word(1); word(2); word(3); word(4); word(6);
    uint32_t protos ← cursor;
    word(4); word(3); word(0);  /* ()V */
    word(5); word(3); word(0);  /* ([I)V, parameter list patched below */
    uint32_t methods ← cursor;
    half(0); half(0); word(0);  /* Fixture.<init> */
    half(0); half(0); word(7);  /* Fixture.run */
    half(0); half(1); word(8);  /* Fixture.sink */
    half(1); half(0); word(0);  /* Object.<init> */
    uint32_t classes ← cursor;
    word(0); word(1); word(1); word(0);
    word(UINT32_MAX); word(0); word(0); word(0);

    uint32_t parameters ← cursor;
    patch(protos + 20, parameters);
    word(1); half(4); align4();
    uint32_t constructor ← cursor;
    half(1); half(1); half(1); half(0); word(0); word(4);
    half(0x1070); half(3); half(0); /* invoke-direct {v0}, method@3 */
    half(0x0e);                     /* return-void */

    uint32_t run ← cursor;
    half(1); half(0); half(1); half(1); word(0); word(7);
    half(0x12);                     /* const/4 v0, 0 */
    half(0x1071); half(2); half(0); /* invoke-static {v0}, method@2 */
    half(0x0e);                     /* return-void */
    half(0x0d); half(0x0e);         /* move-exception v0, return-void */
    align4();
    word(1); half(3); half(1);      /* try [1,4), handler offset 1 */
    leb(1); leb(1); leb(2); leb(5); /* one handler, Throwable at PC 5 */

    uint32_t members ← cursor;
    patch(classes + 24, members);
    leb(0); leb(0); leb(3); leb(0);
    leb(0); leb(0x10001); leb(constructor);
    leb(1); leb(9); leb(run);
    leb(1); leb(0x109); leb(0);     /* public static native */
    uint32_t literals ← cursor;
    for (unsigned i ← 0; i < 9; ++i) {
        patch(strings + 4*i, cursor);
        leb((uint32_t)strlen(names[i]));
        for (const char *p ← names[i]; *p; ++p) byte((unsigned char)*p);
        byte(0);
    }
    align4();
    uint32_t map ← cursor;
    word(11);
    section(0, 1, 0);
    section(1, 9, strings);
    section(2, 5, types);
    section(3, 2, protos);
    section(5, 4, methods);
    section(6, 1, classes);
    section(0x1001, 1, parameters);
    section(0x2001, 2, constructor);
    section(0x2000, 1, members);
    section(0x2002, 9, literals);
    section(0x1000, 1, map);

    patch(32, cursor); patch(36, 112); patch(40, 0x12345678);
    patch(52, map);
    patch(56, 9); patch(60, strings);
    patch(64, 5); patch(68, types);
    patch(72, 2); patch(76, protos);
    patch(88, 4); patch(92, methods);
    patch(96, 1); patch(100, classes);
    patch(104, cursor - parameters); patch(108, parameters);
    if (!SHA1(dex + 32, cursor - 32, dex + 12)) abort();
    patch(8, (uint32_t)adler32(1, dex + 12, cursor - 12));
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: fixture OUT.dex\n");
        return 2;
    }
    build();
    FILE *output ← fopen(argv[1], "wbx");
    if (!output || fwrite(dex, 1, cursor, output) != cursor || fclose(output)) {
        fprintf(stderr, "fixture: cannot write fresh DEX\n");
        return 1;
    }
    return 0;
}
