# Policy Engine — Container Deployment

This document covers building and running all three components as containers using the
pre-built Debian packages. Configuration files, certificates, and persistent state are
always provided via bind mounts — nothing environment-specific is baked into the images.

---

## Overview

| Container | Image | Network mode | Linux capabilities |
|---|---|---|---|
| `policy-engine` | `policy-engine:x.y.z` | `host` (mandatory) | `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN` |
| `policy-node-agent` | `policy-node-agent:x.y.z` | `host` | _(none)_ |
| `policy-controller` | `policy-controller:x.y.z` | bridge (standard) | _(none)_ |

`policy-engine` **must** run in the host network namespace. XDP and TC programs attach
to specific host NICs; a container-private network namespace would not see real traffic.
`policy-node-agent` also uses `host` networking so it can reach `policy-engine` on
`localhost:8080`.

`policy-engine-client` and `policy-controller-client` are intended to be installed
directly on the host via their respective `.deb` packages. They do not have container
images.

---

## Prerequisites

### Host requirements

- Linux kernel ≥ 5.8 (provides `CAP_BPF` separately from `CAP_SYS_ADMIN`)
- `bpffs` mounted at `/sys/fs/bpf` (standard on any modern distribution; verify with
  `mount | grep bpf`)
- Docker Engine ≥ 20.10 or Podman ≥ 3.0

### Build requirements

The Debian packages must be built before building the container images. Building the
packages requires:

| Tool | Version | Purpose |
|---|---|---|
| `cargo` / `rustc` | stable | Rust workspace compilation |
| `clang` / `llvm` | ≥ 19 | BPF program compilation |
| `libbpf-dev` | — | BPF header files |
| `linux-headers` | matching host kernel | BPF vmlinux BTF |
| `protobuf-compiler` | — | gRPC code generation |
| `nodejs` / `npm` | — | Web UI assets |
| `dpkg-dev` / `debhelper` | ≥ 13 | Debian package build |

Build the packages (from the `policy-engine/` workspace root):

```bash
# Base engine
dpkg-buildpackage -us -uc -b

# With Suricata IPS/IDS
DEB_BUILD_PROFILES=pkg.policy-engine.suricata dpkg-buildpackage -us -uc -b

# With IPFIX flow export
DEB_BUILD_PROFILES=pkg.policy-engine.ipfix dpkg-buildpackage -us -uc -b

# With both
DEB_BUILD_PROFILES="pkg.policy-engine.suricata pkg.policy-engine.ipfix" dpkg-buildpackage -us -uc -b
```

The resulting `.deb` files are written to the repository root (parent of `policy-engine/`).

---

## Building the container images

All Dockerfiles live under `docker/` inside the `policy-engine/` repository. The build
context must be the parent directory (where `dpkg-buildpackage` writes the `.deb` files),
so all commands below are run from within `policy-engine/`.

### policy-engine

```bash
# Base variant
docker build \
  --build-arg DEB=policy-engine_0.1.0_amd64.deb \
  -f docker/policy-engine/Dockerfile \
  -t policy-engine:0.1.0 ..

# Suricata (IPS/IDS) variant
docker build \
  --build-arg DEB=policy-engine-ips_0.1.0_amd64.deb \
  -f docker/policy-engine/Dockerfile \
  -t policy-engine:0.1.0-ips ..

# IPFIX variant
docker build \
  --build-arg DEB=policy-engine-ipfix_0.1.0_amd64.deb \
  -f docker/policy-engine/Dockerfile \
  -t policy-engine:0.1.0-ipfix ..

# Suricata + IPFIX variant
docker build \
  --build-arg DEB=policy-engine-ips-ipfix_0.1.0_amd64.deb \
  -f docker/policy-engine/Dockerfile \
  -t policy-engine:0.1.0-ips-ipfix ..
```

In a container the `-ips` variants run Suricata themselves, as there is no systemd: the
engine starts it when IPS or IDS is enabled, starts it again if it exits, and stops it when
inspection is disabled. Its messages appear in the container's log.

The engine also runs `suricata-update` when the ruleset is missing or more than a day old.
Mount a volume at `/var/lib/suricata` to keep the ruleset, and at
`/etc/suricata/rules/policy-engine` to keep your own rules, when the container is replaced.

### policy-node-agent

```bash
docker build \
  --build-arg DEB=policy-node-agent_0.1.0_amd64.deb \
  -f docker/policy-node-agent/Dockerfile \
  -t policy-node-agent:0.1.0 ..
```

### policy-controller

The image includes the web UI, so it needs two packages.

```bash
docker build \
  --build-arg DEB=policy-controller_0.1.0_amd64.deb \
  --build-arg WEB_DEB=policy-controller-web_0.1.0_all.deb \
  -f docker/policy-controller/Dockerfile \
  -t policy-controller:0.1.0 ..
```

---

## Configuration

No configuration is bundled in any image. The expected host paths for bind mounts are
the same paths used by the Debian package installations.

### policy-engine — `/etc/policy-engine/config.toml`

```toml
[server]
host = "0.0.0.0"
port = 8080
```

The compose file passes `--host` and `--port`, which override these two settings. With
plain `docker run`, the engine listens on `127.0.0.1:8080` unless this file or the flags
say otherwise.

See the main README and `docs/tls.md` for TLS options. To require an API token, set the
`POLICY_ENGINE_API_TOKEN` environment variable. `policy-node-agent` needs the same token in
the same variable; the compose file passes it to both. **Without a token, anyone who can
reach the port can change the rules**: set one, listen on `127.0.0.1`, or firewall the port.

### policy-node-agent — `/etc/policy-node-agent/config.toml`

```toml
local_server_url = "http://127.0.0.1:8080/graphql"
enrollment_url   = "https://controller.example.com:7776"
controller_url   = "https://controller.example.com:7777"
```

To enrol, the agent needs a bootstrap bundle. Create one on the controller and save it on
the node as `/etc/policy-node-agent/bootstrap.bundle` before starting the container:

```bash
policy-controller-client enroll-token create \
  --controller-url https://controller.example.com:7777 \
  --bundle-only > bootstrap.bundle
install -m 0600 bootstrap.bundle /etc/policy-node-agent/bootstrap.bundle
```

The agent deletes the bundle once it has enrolled, so mount `/etc/policy-node-agent`
read-write. Without a bundle, a node that isn't enrolled yet exits with
`No bootstrap bundle on disk`.

The identity key and mTLS certificates are written to `/var/lib/policy-node-agent/`.
**Always mount this directory from the host.** If it is lost, the node gets a new
identity and has to enrol again.

### policy-controller — `/etc/policy-controller/config.toml`

```toml
[server]
http_bind = "0.0.0.0:8443"

[grpc]
enrollment_bind = "0.0.0.0:7776"
management_bind = "0.0.0.0:7777"
```

The CA key and certificate are generated automatically on first run and written to
`/var/lib/policy-controller/`, next to the database. Mount that directory read-write so
they persist: if the CA is lost, every node has to enrol again. `/etc/policy-controller`
can be mounted read-only.

---

## Running with Docker Compose

Two Compose files are provided under `docker/`. All commands are run from within
`policy-engine/`.

### Node-side (policy-engine + policy-node-agent)

Run on every host that enforces network policy:

```bash
docker compose -f docker/docker-compose.node.yml up -d
```

The engine listens on `0.0.0.0:8080` by default. Set `POLICY_ENGINE_BIND_ADDR` or
`POLICY_ENGINE_BIND_PORT` to change that, for example to allow only local access:

```bash
POLICY_ENGINE_BIND_ADDR=127.0.0.1 docker compose -f docker/docker-compose.node.yml up -d
```

If you change the port, change `local_server_url` in the agent's config to match.

To require an API token, put it in `docker/.env`, which compose reads automatically. Both
the engine and the agent get it:

```bash
(umask 077; echo "POLICY_ENGINE_API_TOKEN=$(openssl rand -hex 32)" > docker/.env)
docker compose -f docker/docker-compose.node.yml up -d
```

With plain `docker run`, add `-e POLICY_ENGINE_API_TOKEN` to both commands below.

### Controller

Run once on the central management host:

```bash
docker compose -f docker/docker-compose.controller.yml up -d
```

---

## Running with plain Docker

### policy-engine

```bash
docker run -d \
  --name policy-engine \
  --network host \
  --cap-add CAP_BPF \
  --cap-add CAP_NET_ADMIN \
  --cap-add CAP_SYS_ADMIN \
  -v /sys/fs/bpf:/sys/fs/bpf \
  -v /etc/policy-engine:/etc/policy-engine:ro \
  -v /var/lib/policy-engine:/var/lib/policy-engine \
  -v /var/log/policy-engine:/var/log/policy-engine \
  -e RUST_LOG=info \
  --restart unless-stopped \
  policy-engine:0.1.0
```

### policy-node-agent

```bash
docker run -d \
  --name policy-node-agent \
  --network host \
  -v /etc/policy-node-agent:/etc/policy-node-agent \
  -v /var/lib/policy-node-agent:/var/lib/policy-node-agent \
  -e RUST_LOG=info \
  --restart unless-stopped \
  policy-node-agent:0.1.0
```

### policy-controller

```bash
docker run -d \
  --name policy-controller \
  -p 8443:8443 \
  -p 7776:7776 \
  -p 7777:7777 \
  -v /etc/policy-controller:/etc/policy-controller:ro \
  -v /var/lib/policy-controller:/var/lib/policy-controller \
  -e RUST_LOG=info \
  --restart unless-stopped \
  policy-controller:0.1.0
```

---

## Client tools on the host

The CLI clients are thin binaries with no BPF dependencies. Install them directly on
any host — no container required.

```bash
# Query a policy-engine running in a container on the same host
dpkg -i policy-engine-client_0.1.0_amd64.deb
policy-client status

# Query a remote policy-engine
policy-client --server http://10.0.0.5:8080/graphql status

# Manage the fleet controller
dpkg -i policy-controller-client_0.1.0_amd64.deb
policy-controller-client nodes list
```

---

## Enforcement across container restarts

Rules and attachments are saved in `/var/lib/policy-engine`, which is bind-mounted from
the host, so they survive container restarts and image upgrades.

By default the engine detaches its programs when the container stops, and traffic is not
filtered until the new container is up. To keep rules enforced in between, set the stop
behavior to `preserve-state`: the programs then stay attached, and the new container
replaces them once it has loaded the saved rules. See
[restart-behavior.md](restart-behavior.md).

When decommissioning a node that uses `preserve-state`, detach the BPF programs before stopping the container:

```bash
policy-client detach ingress --interface eth0
policy-client detach egress  --interface eth0
docker stop policy-engine
```

---

## Troubleshooting

**`dpkg: error: requested operation requires superuser privilege`**
The container needs `CAP_SYS_ADMIN` in addition to `CAP_BPF` on kernels older than 5.8.
Both are included in the compose file and the `docker run` examples above.

**`libbpf: failed to pin map`**
`/sys/fs/bpf` is not mounted on the host. Check with `mount | grep bpf`. On systemd
hosts run `systemctl start sys-fs-bpf.mount`.

**`policy-node-agent: connection refused on localhost:8080`**
The agent container started before the engine was ready. The compose file has
`depends_on: policy-engine` but that only waits for the container to start, not for
the HTTP server to be up. Restart the agent container after the engine is fully
initialised, or add a healthcheck to `docker-compose.node.yml`.
