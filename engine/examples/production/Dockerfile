FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS builder
WORKDIR /work
COPY . ./
RUN test "$HOME" = /root && test -c /dev/ptmx \
    && test ! -e ignored/secret && test -e ignored/retained \
    && mkdir -p /out/node_modules/runtime-only /out/usr/share/sbom /build-deps/node_modules/builder-only \
    && printf '{"name":"builder-only","version":"9.9.9"}\n' > /build-deps/node_modules/builder-only/package.json \
    && cp runtime-package.json /out/node_modules/runtime-only/package.json \
    && cp bundled.cdx.json /out/usr/share/sbom/bundled.cdx.json \
    && printf 'builder-only\n' > /builder-only \
    && sed -i 's/^nobody:x:65534:65534:/nobody:x:65532:65531:/' /etc/passwd

FROM builder AS development
RUN false
HEALTHCHECK --interval=30s --timeout=3s CMD false

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS production
RUN --mount=type=cache,id=bomscan-smoke,target=/build-cache,sharing=locked \
    printf 'cache-only\n' > /build-cache/content \
    && printf 'deleted\n' > /removed
RUN rm /removed
COPY --from=builder /out/ /app/
COPY --from=builder /out/usr/share/sbom /usr/share/sbom
COPY --from=builder --chown=10001 /out/node_modules/runtime-only/package.json /owned-package.json
COPY --from=builder --chown=nobody:nogroup /out/node_modules/runtime-only/package.json /named-package.json
COPY --from=builder --chown=nobody /out/node_modules/runtime-only/package.json /primary-group-package.json
USER nobody:nogroup
RUN test "$(id -u)" = 65534 && test "$(id -g)" = 65533 \
    && test "$(stat -c %u:%g /named-package.json)" = 65534:65533 \
    && test "$(stat -c %u:%g /primary-group-package.json)" = 65534:65534
USER nobody
RUN test "$(id -u)" = 65534 && test "$(id -g)" = 65534
USER 0:0
RUN --mount=type=bind,from=builder,source=/out,target=/verify \
    test -f /verify/node_modules/runtime-only/package.json \
    && ! touch /verify/should-be-read-only
USER 10001:10001
RUN ["/bin/sh", "-c", "test $(id -u) = 10001 && test $(stat -c %u:%g /owned-package.json) = 10001:10001 && test ! -e /builder-only && test ! -e /removed && test ! -e /build-cache/content && test ! -e /verify"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD false
CMD ["/bin/true"]
