# Stand firmware of OpenWrt (tests/openwrt-package-test): the official rootfs with procd as PID 1, a LAN bridge without
# ports and eth0 of docker as the WAN of netifd (stand-boot). Nothing of anchormesh and no python: like a fresh image.
ARG BASE=openwrt/rootfs:aarch64_generic-25.12.5
FROM ${BASE}
COPY stand-boot /stand-boot
COPY network /etc/config/network
RUN mkdir -p /var/lock /var/run && for s in dnsmasq odhcpd; do /etc/init.d/$s disable; done
CMD ["/stand-boot"]
