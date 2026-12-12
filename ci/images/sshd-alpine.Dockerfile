# Integration-test sshd (busybox userland), built by scripts/integration.sh.
# OpenSSH is installed at build time so runs need no network; host keys are
# generated at container start, never in the image.
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache openssh
