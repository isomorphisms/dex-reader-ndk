# DEX reader for android-NDK

Read the DEX 035 bytes produced by Idriç independently of the emitter.
The host command writes tab-separated records for
classes, members, instructions that call methods, and exception handlers.
Applications own their expected contracts. The reader does not generate DEX,
execute app code or require Java.

The first consumer is [SURFER](https://github.com/isomorphismes/algebraic-variety-explorer-mobile).
The [Android backend](https://github.com/isomorphisms/android-NDK) owns emission
and APK packaging. Keep compiler output and decoded facts separate.

## Usage

Set `ICK` to the absolute path of the qualified Linux x86-64 host ICK
driver. With OpenSSL and zlib development packages available, `make check`
builds the reader and runs the independent fixture. Run
`build/read-dex classes.dex > records.tsv`. Require a zero exit status
before consuming records. A truncated file or a bad reference can fail
after earlier records have already been written.

[The example output](expected.tsv) describes a constructor, a call to a
native method and a catch handler. Field and method declarations carry
hexadecimal access flags. Invoke and catch rows name the actual containing
method. The last row gives class and code item counts. A symbol in the
string table alone cannot establish a call or a definition.

Use `build/read-dex --operations classes.dex` for Activity checks that
distinguish a superclass dispatch from another call to the same target.
The [additional rows](operations.tsv) have four columns. The opcode name
is followed by the containing class, method signature and referenced type
(`new-instance`, `check-cast`) or method (`invoke-super`, `invoke-super/range`).
Super calls also retain their ordinary `invoke` row. Only decoded instructions
are reported. The fixture places a matching literal in an operand as a control.

## Scope

This is a bounded structural reader for standalone DEX 035, with a 64 MiB
input limit and 256 MiB pool budget. It checks header integrity, section and
reference bounds, prototypes, declared members, instruction widths, register
and branch operands, invoke argument counts, payloads and exception
handler addresses. It skips annotation and debug semantics and does not
perform ART register type inference, prove reachability or verify runtime
behavior. No app names or required callbacks are built into the reader.

The fixture is assembled in memory from an independent description.
The mutation program changes real method data and recomputes both integrity
fields. A reserved opcode, a jump inside an operand, a missing receiver,
a bad handler offset and missing native flag must each fail for their own
reason. Widening an array parameter to Object must be visible in the output.
It is the consumer's job to reject the changed signature when it breaks JNI.
