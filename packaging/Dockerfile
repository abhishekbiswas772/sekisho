# docker build -f packaging/Dockerfile -t sekisho .
# docker run --rm --network none --read-only -v "$PWD:/work:ro" sekisho scan all . --no-report
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev gcc g++ make cmake perl
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p sekisho

FROM scratch
COPY --from=build /src/target/release/sekisho /sekisho
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE /LICENSE
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/sekisho"]
