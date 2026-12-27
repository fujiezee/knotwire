# 003: Start at boot

## Goal

A device reconnects by itself after a restart, without anyone logging in or typing a password.

## In scope

- `knotwire install`: start now and at every boot, through launchd on macOS and systemd on Linux.
- `knotwire uninstall`: stop and remove the service. The device stays joined.
- Running `install` again updates the installed program.

## Out of scope

Automatic updates, packages, installing the coordination server as a service.

## Acceptance

1. After `install` the device is connected, and the service is registered to start at boot.
2. The service comes back after its process is killed.
3. The program that runs as root is in a folder that only root can change.
4. `uninstall` removes the service and program, and keeps the device file.
5. `install` changes nothing if the device has not joined or `knotwire up` is already running.
