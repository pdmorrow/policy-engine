FROM debian:trixie-slim

# Accept any of the four engine variants: policy-engine, policy-engine-ips,
# policy-engine-ipfix, policy-engine-ips-ipfix.
ARG DEB=policy-engine_0.1.0_amd64.deb

COPY ${DEB} /tmp/pkg.deb
# Install with apt rather than dpkg so that each variant pulls in its own
# dependencies (iproute2, and for the ips variants suricata and polkitd). The
# ips variants also get suricata-update, which the engine runs to install and
# update the ruleset. The maintainer scripts also call adduser and
# deb-systemd-helper (init-system-helpers).
# policy-rc.d prevents postinst from trying to start the service.
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod +x /usr/sbin/policy-rc.d \
    && apt-get update \
    && case "${DEB}" in *-ips[_-]*) extra=suricata-update ;; *) extra= ;; esac \
    && apt-get install -y --no-install-recommends \
        adduser \
        init-system-helpers \
        /tmp/pkg.deb \
        ${extra} \
    && rm -rf /tmp/pkg.deb /usr/sbin/policy-rc.d /var/lib/apt/lists/*

# Config, state and log directories must be provided via bind mounts at runtime;
# they are intentionally not bundled in the image.
RUN mkdir -p /etc/policy-engine /var/lib/policy-engine /var/log/policy-engine

EXPOSE 8080

ENTRYPOINT ["/usr/bin/policy-engine"]
