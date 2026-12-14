# ADR-0007: Quadlet first

Accepted · 2026-12-14

## Context

The target environment already uses Podman and systemd.

## Decision

Ship Quadlet deployment examples as the reference for a portable OCI image.

## Consequences

Test rootless ownership, SELinux, secret mounts and unit lifecycle. Other runtimes need separate validation.
