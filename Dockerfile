# The proxy as a Virtax host service: one static binary and nothing else, as a
# worker runs it on the host's own files with no libc of an image's.
FROM rust:1.100-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked --bin zerokeys

FROM scratch
COPY --from=build /src/target/release/zerokeys /zerokeys
ENTRYPOINT ["/zerokeys", "proxy"]
