# NetKaaval documentation

- [Setup guide](setup-guide.md) (NK-111): one-device trial, fixed addresses, Deco router vs. access point mode, IPv4/IPv6 DHCP setup, and restoring prior DNS settings.
- [Packaging and service setup](packaging.md) (NK-112): native target matrix, port 53 conflicts, `systemd` and `launchd` templates, and clean removal.
- [Network activity vs. screen time](activity-vs-screen-time.md) (NK-209): definitions, idle thresholds, overlapping devices, and why DNS counts are never reported as screen time.
- [Offline recovery guide](recovery.md) (NK-307): recovering when one or all DNS nodes are down, fallback warnings, and lost password recovery.
- [Linux gateway topology specification](gateway-topology.md) (NK-401, NK-410): routed gateway architecture, `nftables` boundaries, failure behavior, and rollback.
- [Compatibility, sizing, and troubleshooting](compatibility.md) (NK-504, NK-505): platform matrix, hardware sizing targets, and quick troubleshooting.
- [Securing LAN dashboard access with HTTPS](lan-https.md) (NK-109): optional TLS configuration for managing NetKaaval from a phone on home Wi-Fi.
- [Bypass paths and coverage gaps](bypass-paths.md) (NK-407): alternative DNS, encrypted DNS, VPNs, guest Wi-Fi, and cellular limits without TLS interception.
- [Evaluations and research notes](evaluations.md) (NK-602, NK-603, NK-604, NK-605): router integrations, Linux VM/Windows notes, privacy budgets, and extensible policy providers.
- [Security review](security-review.md) (NK-502): DNS parsing, auth/CSRF, peer trust, local storage, feed path guards, and privileged adapter review.
- [Third-party notices](THIRD_PARTY_NOTICES.md) and [release checklist](release-checklist.md) (NK-501): direct dependencies, attribution, SBOM commands, and reproducible `--locked` builds.
- [Raspberry Pi setup guide](raspberry-pi.md) (NK-504, NK-112): ARM64/ARMv7 hardware sizing, least-privilege `systemd` install (`CAP_NET_BIND_SERVICE`), router DHCP DNS, SD-card notes, and clean uninstall.
