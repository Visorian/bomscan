# Builds on a worker without capabilities, setuid helpers or the newer mount API.
# See "Restricted workers" in docs/engine.md.
ARG BASE=alpine:3.22
FROM ${BASE}
COPY package.json /input/package.json
RUN set -eu; \
  test "$$" = 1; \
  test "$(id -u)" = 0; \
  test "$(grep -c : /proc/net/dev)" = 1; \
  mkdir -p /app/node_modules /old/directory; \
  mv /old/directory /renamed; \
  rm -r /renamed; \
  mkdir /renamed; \
  mv /input /app/node_modules/restricted-example; \
  test ! -e /input; \
  echo 'restricted example: RUN finished'
