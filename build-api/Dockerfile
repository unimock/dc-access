FROM alpine:3.22.2

# Lean HTTP API in front of the dc-broker: checks Bearer tokens and forwards requests
# to the broker via the Unix socket. NO SSH keys, NO access to the nodes.
RUN apk add --no-cache python3 py3-yaml tini \
    && adduser -D -H -u 10001 api

COPY api.py  /app/api.py
COPY HELP.md /app/HELP.md

USER 10001
EXPOSE 8080
ENTRYPOINT ["/sbin/tini", "--", "python3", "/app/api.py"]
