# DEX reader for android-NDK

Read the DEX 035 bytes produced by Idriç independently of the emitter.
The intended interface is a host command that writes tab-separated records for
classes, members, instructions that call methods, and exception handlers.
Applications own their expected contracts. The reader does not generate DEX,
execute app code or require Java.

The first consumer is [SURFER](https://github.com/isomorphismes/algebraic-variety-explorer-mobile).
The [Android backend](https://github.com/isomorphisms/android-NDK) owns emission
and APK packaging. Keep compiler output and decoded facts separate.
