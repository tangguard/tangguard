# ADR-0034: Portable installations with a pinned identity

Accepted · 2026-12-16 · [TG-003](https://github.com/tangguard/tangguard/issues/11)

## Context

An administrator should be able to manage one directory with Ansible and back it up with Borgmatic. The service must not replace configuration, initialize an empty mount or accept an unrelated valid installation by accident.

## Decision

Initialize offline. Put administrator-managed `config.yaml` and deployment definitions alongside private `data/`. Mount configuration read-only and only the data directory read-write. Generate a random UUIDv4 once in SQLite. Require `TANGGUARD_INSTANCE_ID` outside the writable mount on daemon startup. Obtain it at commissioning, never by reading the current database in a startup script. An existing healthy installation is a no-op on repeated initialization. Never repair missing state by regenerating it.

Support rootful system Quadlets in `/etc/containers/systemd` and rootless user Quadlets as first-class deployments. Keep the process unprivileged in both. Following Alpha 1 onboarding feedback (#123), generate both Quadlets and Compose on fresh `init` by default, with `--no-deployment` for managed installations. Use the commissioning pin, preserve existing definitions and print next steps. Default to the working directory. For Quadlet use identical absolute host/container paths during initialization or an explicit `--host-directory` mapping; for Compose prefer relative paths. Mount only a dedicated directory and verify UID mapping, SELinux and client address preservation. Provide a reference native systemd service for downstream packaging without maintaining distribution packages.

## Consequences

One host directory does not make live file-by-file copying consistent. Follow [coordinated backup and fenced restore](../deployment/backup-and-restore.md). Restoring the whole installation including its pin cannot detect a coherent rollback or prevent two hosts running copies. Record identity and revision independently.
