# Thumbturn
A relatively secure way to let AI agents work on your remote hosts via SSH on-demand.

## Why
It is really easy to create pre-shared SSH keys and to thus enable password-less SSH access from machine A to machine B. The problem is that, once created, it is not easy to safely remove it and put it back on-demand. This application aims to resolve that problem by enabling relatively secure way of enabling and disabling the SSH access on demand. The application is designed to be controlled by a human, the administrator, while the password-less SSH access it controls is meant for tools, scripts, and AI agents.

So, on-demand SSH remote access without leaving permanent wormholes behind. That's the whole point.

## How
By enabling the local machine (originator) to resolve the public-to-private SSH key from a separate Linux account, otherwise unreachable from the regular desktop/AI account. The private key is not held in your home directory.

## Intended use
As a desktop application running on Debian 13 KDE Plasma Linux distribution.

When you set it to ON, it allows password-less SSH access to configured hosts.
When you set it to OFF, the password-less SSH access becomes unavailable.
Reboot always resets it to OFF.
ON state can be timer-based as well, so it automatically closes the gate after N minutes.

