# Builds the demo image: two copies of test/fixtures/testbin/reader (the same
# source, built twice -- see that file's comment on why kubeattest's
# dev/inode-based policy makes "approved" vs "rogue" purely a matter of which
# file is registered, not what code it runs) plus entrypoint.sh, which drives
# the actual demo sequence inside the pod. busybox, not distroless, because
# entrypoint.sh needs a real shell (sleep + sequencing two execs) -- this is
# a demo convenience image, not the hardened target the real credential
# consumer would be.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/fixtures/testbin/reader ./test/fixtures/testbin/reader
RUN CGO_ENABLED=0 go build -o /out/approved-reader ./test/fixtures/testbin/reader && \
    CGO_ENABLED=0 go build -o /out/rogue-reader ./test/fixtures/testbin/reader

FROM busybox:1.36
COPY --from=build /out/approved-reader /approved-reader
COPY --from=build /out/rogue-reader /rogue-reader
COPY demo/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
