# Each RUN checks what BuildKit does with the instructions above it, so this file
# builds only where the engine agrees. The test adds archive.tar.gz and serves it.
ARG BASE=alpine:3.22
ARG FLAVOR=triggered
FROM ${BASE} AS base
ARG NONCE
RUN adduser -D -u 1234 app

FROM base AS with-triggered
ONBUILD COPY --chown=app triggered.txt /trigger
ONBUILD RUN echo "ran in $(pwd)" >> /trigger

FROM with-${FLAVOR} AS heredocs
RUN <<EOF
set -eu
printf 'triggered\nran in /\n' | cmp - /trigger
test "$(stat -c %U /trigger)" = app
echo "$0" > /shell
EOF
RUN <<-SCRIPT
	#!/bin/sh -eu
	echo "$0" > /script
	SCRIPT
RUN cat <<'ONE' > /one && cat <<TWO > /two
$HOME stays
ONE
$HOME expands
TWO
ENV WHO=world
COPY <<greeting <<'raw' <<-tabs /files/
hello "$WHO"
greeting
hello "$WHO"
raw
	hello
	tabs
COPY --chmod=0700 --chown=1234:1234 <<EOF /files/renamed
renamed
EOF
SHELL ["/bin/sh", "-eu", "-c"]
RUN test "$(cat /shell)" = /bin/sh; \
    test "$(cat /script)" = /dev/pipes/SCRIPT; \
    test ! -e /dev/pipes; \
    test "$(cat /one)" = '$HOME stays'; \
    test "$(cat /two)" = '/root expands'; \
    test "$(cat /files/greeting)" = 'hello "world"'; \
    test "$(cat /files/raw)" = 'hello "$WHO"'; \
    test "$(cat /files/tabs)" = hello; \
    test "$(stat -c '%a %u %g' /files/raw)" = '644 0 0'; \
    test "$(stat -c '%a %u %g' /files/renamed)" = '700 1234 1234'
SHELL ["/bin/sh", "-c", "touch /wrapped; exec \"$0\""]
RUN <<SCRIPT
#!/bin/sh -eu
test -f /wrapped
SCRIPT

FROM base AS variables
ENV FIRST=env INHERITED=env FLAVOR=env
ARG FIRST=arg
ARG LAST=arg
ARG DERIVED=$INHERITED
ARG FLAVOR
ENV LAST=env
RUN test "$FIRST $LAST $DERIVED $FLAVOR" = 'arg env env triggered' && touch /variables

FROM base AS add
ARG URL
ARG SHA256
SHELL ["/bin/sh", "-eu", "-c"]
WORKDIR /work
ADD archive.tar.gz docs/guide.md mixed/
ADD --chown=1234:1234 archive.tar.gz /owned
ADD --unpack=false archive.tar.gz packed.tar.gz
ADD --checksum=sha256:${SHA256} ${URL}/archive.tar.gz .
ADD --unpack ${URL}/archive.tar.gz /remote
ADD docs guides
ADD --chmod=0700 --chown=1234 archive.tar.gz /new/parent/
RUN test "$(cat mixed/tree/file)" = content; \
    test "$(cat mixed/guide.md)" = guide; \
    test "$(readlink mixed/tree/link)" = file; \
    test "$(stat -c '%a %u %g' mixed/tree/file)" = '640 1234 1234'; \
    test "$(stat -c '%a %u %g' mixed/tree)" = '750 0 0'; \
    test ! -e mixed/pax_global_header; \
    test "$(stat -c '%a %u %g' /owned /owned/tree | xargs)" = '755 1234 1234 750 1234 1234'; \
    test -f /owned/tree/.wh.file; \
    cmp packed.tar.gz archive.tar.gz; \
    test "$(stat -c %a archive.tar.gz)" = 600; \
    test -f /remote/tree/file; \
    test -f guides/guide.md; \
    test "$(stat -c '%a %u %g' /new /new/parent | xargs)" = '755 1234 1234 755 1234 1234'

FROM base AS copy
SHELL ["/bin/sh", "-eu", "-c"]
WORKDIR /work
COPY --exclude=**/*.map --exclude=docs --exclude=apps/api . all
COPY --chown=app --parents ./apps/*/package.json apps/**/deep docs/nothing* parents/
COPY --parents apps/./web/src/*.txt /pivot
COPY --exclude=guide.md docs/guide.md docs excluded/
COPY triggered.txt docs/guide.* missing* /work
COPY missing* /nowhere/
COPY docs/ /tmp/
COPY --chown=1234 docs/guide.md /new/parent/
RUN mkdir /target; ln -s /target /link
COPY --from=alpine:3.22 /etc/apk /link
COPY --exclude=web --exclude=!web/src --chown=1234 apps /reincluded
COPY --from=alpine:3.22 /etc/alpine-release /
RUN test -f all/apps/web/src/page.txt; \
    test ! -e all/apps/web/src/page.txt.map; \
    test ! -e all/docs; \
    test ! -e all/apps/api; \
    test ! -e all/ignored.txt; \
    test "$(cd parents && find . -type f | sort | xargs)" = './apps/api/deep/package.json ./apps/web/package.json'; \
    test "$(stat -c %U parents/apps/web)" = app; \
    test "$(cd /pivot && find . -type f)" = ./web/src/page.txt; \
    test "$(ls excluded)" = guide.md; \
    test -f triggered.txt; \
    test -f guide.md; \
    test ! -e /nowhere; \
    test "$(stat -c '%a %u' /tmp)" = '1777 0'; \
    test "$(stat -c '%a %u %g' /new /new/parent | xargs)" = '755 1234 1234 755 1234 1234'; \
    test "$(stat -c '%a %u' /reincluded/web all/apps | xargs)" = '750 1234 711 0'; \
    test ! -e /reincluded/web/package.json; \
    test -s /alpine-release; \
    test -d /target/keys; \
    test -L /link

FROM base AS mounts
ARG OWNER=1234
ARG WRITABLE=true
SHELL ["/bin/sh", "-eu", "-c"]
RUN --mount=type=secret,id=token --mount=type=secret,id=token,env=TOKEN --mount=type=ssh \
    test ! -e /run/secrets/token; \
    test "${TOKEN-unset}" = ""; \
    test "$SSH_AUTH_SOCK" = /run/buildkit/ssh_agent.0
WORKDIR /work
RUN --mount=target=. \
    test -f apps/web/package.json; \
    test ! -e ignored.txt; \
    if touch new 2>/dev/null; then exit 1; fi
RUN --mount=target=.,rw=$WRITABLE touch new; rm triggered.txt
RUN --mount=source=apps/web,target=web test "$(stat -c %a web)" = 750
RUN --mount=type=bind,source=docs/guide.md,target=guide.md test "$(cat guide.md)" = guide
RUN --mount=from=copy,source=/work,target=/copy,rw rm /copy/triggered.txt
RUN --mount=from=copy,source=/work,target=/copy test -f /copy/triggered.txt
RUN --mount=type=bind,from=copy,source=/,target=/image test -x /image/bin/busybox
RUN --mount=type=cache,target=/tree/cache,uid=$OWNER,gid=1234,mode=0750,sharing=private \
    --mount=type=tmpfs,target=/tree \
    test "$(stat -c '%a %u %g' /tree/cache)" = '750 1234 1234'; \
    grep -q ' /tree tmpfs ' /proc/mounts; \
    echo content > /tree/file
RUN --mount=type=tmpfs,target=/tree,ro if touch /tree/file 2>/dev/null; then exit 1; fi
RUN --mount=type=tmpfs,target=/tree,size=64m df -m /tree | grep -q ' 64 '
RUN --mount=type=cache,id=shared,target=/cache touch /cache/root
RUN --mount=type=cache,target=cached touch cached/file
RUN --mount=type=cache,target=./cached/ test -f cached/file
RUN ln -s /absent /alias
RUN --mount=type=tmpfs,target=/alias touch /alias/file
USER app
RUN --mount=type=cache,id=shared,uid=1234,target=/cache touch /cache/app; test ! -e /cache/root
USER root
RUN test -z "$(ls -A /work)"; \
    test ! -e /copy; \
    test ! -e /absent; \
    test ! -e /tree

FROM base
COPY --from=heredocs /files /files
COPY --from=variables /variables /
COPY --from=add /work /add
COPY --from=copy /work /copy
COPY --from=mounts /work /mounts
CMD exec sleep "$SECONDS"
