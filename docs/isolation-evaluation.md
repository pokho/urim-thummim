# Container Isolation Evaluation

## Overview

This document evaluates enhanced isolation options for Urim ✠ Thummim, analyzing trade-offs between security, complexity, and usability.

## Current Architecture

```
HOST (Fedora/SELinux)
  └── Thummim (guardian process, privileged)
      └── Podman (rootless)
          └── Urim (container, isolated)
```

**Security properties:**
- Rootless containers (user namespace isolation)
- SELinux enforcement (MCS categories)
- cgroup v2 resource limits
- Seccomp filtering

## Option 1: Kata Containers

### Architecture
```
HOST
  └── Kata Runtime
      └── Lightweight VM (qemu/cloud-hypervisor)
          └── Urim (container in VM)
```

### Pros
- **Hardware-level isolation**: VM boundary provides defense-in-depth
- **Kernel isolation**: Each container has its own kernel
- **CVE containment**: Kernel exploits in container don't affect host
- **Industry standard**: Used in regulated environments (FedRAMP, PCI-DSS)

### Cons
- **Resource overhead**: ~100MB+ per VM, slower startup
- **Compatibility issues**: Some Podman features not supported
- **Complexity**: Additional runtime configuration required
- **Performance**: Network/storage throughput impact
- **Not transparent**: Requires workload changes for some apps

### Use Case
- High-security environments (defense, finance)
- Running untrusted AI workloads at scale
- Compliance requirements mandating VM isolation

### Implementation
```bash
# Install Kata Containers on Fedora
sudo dnf install kata-containers

# Configure Podman to use Kata
# /etc/containers/containers.conf
[engine.runtimes]
kata = ["/usr/bin/kata-runtime"]

# Run Urim with Kata
podman run --runtime kata -t urim-thummim:latest
```

## Option 2: Podman Machine (VM Bundle)

### Architecture
```
HOST
  └── Podman Machine (Fedora CoreOS VM)
      ├── Thummim (inside VM)
      └── Urim (container inside same VM)
```

### Pros
- **Complete isolation**: Entire framework in separate VM
- **Batteries included**: Podman Machine handles VM lifecycle
- **Snapshot capability**: Easy to snapshot/restore entire environment
- **Portability**: Consistent environment across hosts

### Cons
- **Less visibility**: Host can't directly monitor VM internals
- **Resource overhead**: Full VM overhead for all components
- **Thummim placement**: Security watchdog inside same VM reduces effectiveness
- **Complexity**: Nested virtualization issues on some platforms

### Use Case
- Development/testing environments
- Cross-platform consistency
- Full environment isolation for demos

### Implementation
```bash
# Create Podman Machine
podman machine init --memory 4096 --cpus 2 urim-machine
podman machine start urim-machine

# Connect to machine
podman machine ssh urim-machine

# Inside machine: deploy Thummim + Urim
```

## Option 3: gVisor (runsc)

### Architecture
```
HOST
  └── runsc runtime
      └── Sentry (userspace kernel)
          └── Urim (container with intercepted syscalls)
```

### Pros
- **Low overhead**: ~2-5% performance impact
- **Application kernel**: Sentry implements Linux ABI in userspace
- **Transparency**: No workload changes required
- **Quick startup**: Faster than Kata

### Cons
- **Compatibility**: Not all syscalls implemented
- **AMD64 only**: Limited architecture support
- **No GPU**: Doesn't support GPU passthrough
- **Podman support**: Less mature than Docker integration

### Use Case
- General-purpose container hardening
- Workloads with high syscall attack surface

### Implementation
```bash
# Install gVisor on Fedora
sudo dnf install gvisor

# Configure Podman runtime
# /etc/containers/containers.conf
[engine.runtimes]
runsc = ["/usr/bin/runsc"]

# Run Urim with gVisor
podman run --runtime runsc -t urim-thummim:latest
```

## Option 4: Enhanced SELinux + Namespace Isolation (Current)

### Architecture
```
HOST (SELinux enforcing)
  └── Thummim (monitoring process)
      └── Podman (rootless + SELinux MCS)
          └── Urim (container with strict policy)
```

### Pros
- **Low overhead**: Native performance
- **Mandatory Access Control**: SELinux enforces policy
- **MCS Categories**: Process isolation through labels
- **Simplicity**: No additional runtime needed

### Cons
- **Kernel shared**: Container kernel = host kernel
- **SELinux complexity**: Requires policy expertise
- **Escape risk**: Kernel vulnerabilities affect host

### Use Case
- Development environments
- Trusted AI workloads
- Systems with strong baseline security

## Recommendation Matrix

| Criteria | Current | Kata | Podman Machine | gVisor |
|----------|---------|------|----------------|--------|
| Security | ★★★☆☆ | ★★★★★ | ★★★★☆ | ★★★★☆ |
| Performance | ★★★★★ | ★★★☆☆ | ★★☆☆☆ | ★★★★☆ |
| Complexity | ★★★★★ | ★★☆☆☆ | ★★★☆☆ | ★★★★☆ |
| Compatibility | ★★★★★ | ★★★☆☆ | ★★★★★ | ★★★☆☆ |
| Setup effort | ★★★★★ | ★★☆☆☆ | ★★★★☆ | ★★★☆☆ |

## Recommended Approach

### For Development (Current)
Keep current architecture with enhanced SELinux policies:
- Rootless Podman + SELinux MCS
- Thummim on host for visibility
- Seccomp profiles for syscall filtering

### For Production (High Security)
Add Kata Containers as optional runtime:
- Thummim on host (outside VM)
- Urim runs in Kata VM
- Defense-in-depth against container escapes

### Configuration
```yaml
# thummim/config/runtime.yaml
runtime:
  default: runc  # Current behavior
  high_security: kata  # For untrusted workloads
  fallback: runc  # If Kata unavailable
```

## Implementation Path

1. **Phase 1 (Current)**: SELinux + seccomp hardening
2. **Phase 2**: gVisor evaluation for syscall filtering
3. **Phase 3**: Kata support for high-security mode
4. **Phase 4**: Runtime selection in Thummim config

## References

- [Kata Containers Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture.md)
- [gVisor Documentation](https://gvisor.dev/docs/)
- [Podman Machine](https://docs.podman.io/en/latest/markdown/podman-machine.1.html)
- [SELinux Coloring](https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/9/html/using_selinux/proc_controlling-selinux-context-for-file-transfer_using-selinux)
