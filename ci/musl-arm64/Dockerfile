# Release build of the caphub binary for AWS Lambda (provided.al2023, arm64): a static
# aarch64-unknown-linux-musl executable, built with the SAME pinned toolchain the gate tests
# (rust:1.94-bookworm, rustc 1.94.1). The Rust target's std comes from the immutable 1.94.1 dist
# channel (rustup checks it against the channel manifest's SHA-256). aws-lc-rs compiles C, so the
# aarch64 musl C cross toolchain (gcc 12.4, binutils, musl libc) is copied in, and only that, from a
# digest-pinned image; no Rust from that image is used.
FROM messense/rust-musl-cross@sha256:02e790506c5f15a533bc05b3af8719b16a8a2314480f6f0fdc0166432035d9b4 AS cc
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55
COPY --from=cc /usr/local/musl /usr/local/musl
ENV PATH=/usr/local/musl/bin:$PATH \
    CC_aarch64_unknown_linux_musl=aarch64-unknown-linux-musl-gcc \
    AR_aarch64_unknown_linux_musl=aarch64-unknown-linux-musl-ar \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-unknown-linux-musl-gcc
RUN rustup target add --toolchain 1.94.1 aarch64-unknown-linux-musl \
 && rustc --version && aarch64-unknown-linux-musl-gcc --version | head -1 \
 && chmod -R a+rX "$RUSTUP_HOME"
LABEL pb.purpose="musl-arm64" pb.toolchain="1.94.1"
