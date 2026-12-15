# Podman recovery networking

Design guidance for `NET-002` and `OPS-001`. These are network fragments, not complete units. [RFC-011](../research/RFC-011.md) checked generated flags and exercised port 19090 in isolation. Examples use the proposed recovery port 9090; match it to the configured listener. Publish the backend port separately only when needed.

## Standalone

Prefer a rootless user Quadlet:

```ini
[Container]
Network=pasta
PublishPort=9090:9090
```

Use a dual-stack listener inside the container. Restrict host exposure with the firewall. Verify external connectivity for each enabled family; a host-local probe may traverse a different forwarding path.

For a rootful system Quadlet, use a previously created dual-stack bridge (named `dual` in the experiment) with non-overlapping IPv4 and IPv6 subnets:

```ini
[Container]
Network=dual
PublishPort=9090:9090
```

Verify that the named network exists, has IPv6 enabled and that host forwarding and firewall policy permit both families. A rootful engine does not require the service process to run as root.

`Network=host` also preserved addresses. Omit `PublishPort` entirely in this mode. The listener binds directly on the host and shares its network namespace, including access to host-local services. Check port collisions and bind addresses. Avoid using it merely to skip testing the forwarding path.

## Optional HTTPS proxy

Apply the preservation check to the proxy's incoming peer first. Isolate the HTTP origin and restrict it to the verified proxy peer. The proxy must replace, not append to, the source field. Reject ambiguous metadata. Loopback is private to a network namespace, not to an application: trusting `127.0.0.1` trusts other processes able to connect from that address. Do not publish the origin to untrusted clients.

## Commissioning checklist

Use a disposable registration and two independent **external** sources with known, distinct egress addresses. Repeat for IPv4 and IPv6 wherever enabled. Avoid logging endpoint URLs, recovery bodies or action IDs.

1. Compare the host ingress peer with the canonical peer observed inside the service. In proxy mode compare the edge peer to the effective client and separately verify the origin sees only the configured proxy. Check the actual initramfs source too.
2. Allow only A's `/32` or `/128`. A must fetch the advertisement and B must be denied, even with client-supplied forwarding headers. In proxy mode verify neither external client can reach the private origin.
3. On a protected test registration permitting both sources, authorize A. B must not consume A's grant. A should consume it once; a repeat must need new approval. Verify the decision, not just TCP availability.
4. If either source is rewritten unexpectedly, stop commissioning. Fix forwarding or use a verified proxy topology. Never allowlist the relay as a substitute. Retest after runtime, network, proxy or firewall changes.
