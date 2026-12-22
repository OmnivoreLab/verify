# DEV-ONLY build of the caphub binary for x86_64 hosts without arm64 emulation: a static
# x86_64-unknown-linux-musl executable of the same commit, built with the SAME pinned toolchain the gate tests
# (rust:1.94-bookworm, rustc 1.94.1). The Rust target's std comes from the immutable 1.94.1 dist
# channel (rustup checks it against the channel manifest's SHA-256). aws-lc-rs compiles C, so the
# x86_64 musl C cross toolchain (gcc 12.4, binutils, musl libc) is copied in, and only that, from a
# digest-pinned image; no Rust from that image is used.
FROM messense/rust-musl-cross@sha256:3f1010eb48311dfde5d51f011163451940af34bd317355c4a8652ce6b4b61051 AS cc
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55
COPY --from=cc /usr/local/musl /usr/local/musl
ENV PATH=/usr/local/musl/bin:$PATH \
    CC_x86_64_unknown_linux_musl=x86_64-unknown-linux-musl-gcc \
    AR_x86_64_unknown_linux_musl=x86_64-unknown-linux-musl-ar \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-unknown-linux-musl-gcc
RUN rustup target add --toolchain 1.94.1 x86_64-unknown-linux-musl \
 && rustc --version && x86_64-unknown-linux-musl-gcc --version | head -1 \
 && chmod -R a+rX "$RUSTUP_HOME"
LABEL pb.purpose="musl-x86_64" pb.toolchain="1.94.1"
