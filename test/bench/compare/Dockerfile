# Runtime image of the comparison: the four servers, the clients (Xray,
# sing-box) and the cmp tool; with REVS, the Citrus revisions instead of the
# servers. The build context is .build/ (run.sh fills
# .build/bin).
FROM alpine:3.24.2
# TOOLS: packages for NETEM (run.sh), none by default.
ARG TOOLS=
RUN [ -z "$TOOLS" ] || apk add --no-cache $TOOLS
COPY bin/ /opt/bin/
