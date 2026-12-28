# Container stand of an anchor (tests/join-bundle-test): a clean Ubuntu 24.04 (default) with systemd and sshd -
# nothing of the core. Differences from a VM: no /dev/watchdog, /proc/sys read-only except net.* - sysctl/modprobe are
# shims (the host loads wireguard; watchdog and panic are checked by clean-install-test on a real VM).
ARG BASE=ubuntu:24.04
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive container=docker
RUN apt-get -q update && apt-get -q -y install --no-install-recommends systemd systemd-sysv dbus openssh-server \
      python3 iproute2 ca-certificates curl kmod procps && \
    systemctl mask systemd-logind getty.target console-getty.service systemd-udevd.service systemd-udev-trigger.service \
      systemd-remount-fs.service sys-kernel-config.mount sys-kernel-debug.mount systemd-sysctl.service && \
    mkdir -p /root/.ssh && chmod 700 /root/.ssh && rm -f /etc/ssh/ssh_host_* && systemctl enable ssh.service && \
    apt-get clean
COPY shim-sysctl /usr/local/sbin/sysctl
COPY shim-modprobe /usr/local/sbin/modprobe
COPY stand-init /usr/local/sbin/stand-init
RUN chmod 0755 /usr/local/sbin/sysctl /usr/local/sbin/modprobe /usr/local/sbin/stand-init
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/usr/local/sbin/stand-init"]
