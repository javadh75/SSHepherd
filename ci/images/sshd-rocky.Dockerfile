# Integration-test sshd: bash as /bin/sh, GNU coreutils, RHEL sshd + PAM.
# Built by scripts/integration.sh; host keys are generated at container start.
# Without a login session manager pam_loginuid fails the session in a
# container, so it is made optional (the standard container fix).
FROM rockylinux/rockylinux:10.3@sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8
RUN dnf -y install openssh-server shadow-utils && dnf clean all \
 && rm -f /etc/ssh/ssh_host_* \
 && sed -i 's/^session[[:space:]]\{1,\}required[[:space:]]\{1,\}pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd
