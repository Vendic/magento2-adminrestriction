# Magento 2 Admin Restriction

Protect your Magento backend by restricting access based on IP addresses.

This module provides comprehensive admin security by working with Magento's Two-Factor Authentication (2FA) system:

- **Without 2FA enabled**: Access is only allowed from whitelisted IPs
- **With 2FA enabled**: 
  - Users on whitelisted IPs can login without using 2FA
  - Users from non-whitelisted IPs are prompted for 2FA verification

*Originally forked from [magespecialist/m2-MSP_AdminRestriction](https://github.com/magespecialist/m2-MSP_AdminRestriction)*

## Why this fork?

This fork is maintained by Vendic to:
1. Add compatibility with Magento's Two-Factor Authentication
2. Provide ongoing maintenance and updates
3. Ensure the module continues to work with recent Magento 2 versions

## Installation

**1. Install using composer**

```bash
composer require vendic/magento2-adminrestriction
```

**2. Enable and configure from your Magento backend config**

<img src="https://raw.githubusercontent.com/magespecialist/m2-MSP_AdminRestriction/master/screenshots/config.png" />

## Configuration

The module allows you to:
- Enable/disable IP restrictions
- Define a comma-separated list of allowed IPv4 or IPv6 addresses or CIDR ranges (e.g., `127.0.0.1,192.168.0.0/24,2001:db8::/32`)
- Fail closed whenever the module is disabled (for 2FA bypass) or the authorized IP list is empty

## Client IP address

The module checks only the address the web server reports in `REMOTE_ADDR`. It does not use Magento's
`RemoteAddress`, so it ignores `X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP` and every other header the client
can set. Since Magento 2.4.9, `RemoteAddress` returns the first `X-Forwarded-For` IP, and modules can add more headers
to it, so a request could otherwise pass the IP list by sending an allowed IP in one of those headers.

Behind a proxy, load balancer or CDN, the web server has to resolve the real client into `REMOTE_ADDR` from the
proxies you trust, for example with Apache `mod_remoteip` or the nginx `real_ip` module. Otherwise the module sees
the proxy's address.

## Two-Factor Authentication Integration

This module intelligently integrates with Magento's 2FA capabilities:

| IP Status | 2FA Status | Behavior |
|-----------|------------|----------|
| On whitelist | 2FA disabled | Access granted |
| On whitelist | 2FA enabled | Access granted without 2FA prompt |
| Not on whitelist | 2FA disabled | Access denied |
| Not on whitelist | 2FA enabled | 2FA verification required |

## Application Modes

- **`production` and `default` modes:** IP matching and admin restriction are active when enabled in configuration.
- **`developer` mode:** `Restrict::isAllowed()` returns `false` (fail-closed for 2FA bypass), and `CheckAdminRestriction` skips lockdown so local development is not blocked.

## Command Line Management

All CLI commands validate IPv4, IPv6, and CIDR inputs before writing and clean the `config` cache after updating configuration.

**Disable IP restrictions completely** (sets `enabled = 0`, keeps existing IP list):

```bash
php bin/magento msp:security:admin_restriction:ip disable
```

**Replace the entire IP whitelist and enable restriction** (overwrites existing entries and sets `enabled = 1`):

```bash
php bin/magento msp:security:admin_restriction:ip 127.0.0.1,192.168.0.0/24,2001:db8::/32
```

**Append IP addresses or CIDR ranges to the existing whitelist** (preserves existing entries and does not change `enabled`):

```bash
php bin/magento msp:security:admin_restriction:add_ip 203.0.113.10,2001:db8::/32
```

## Testing

This public repository does not ship a private CI workflow because Magento framework packages require authenticated Composer repositories. Run unit tests against any Magento 2.4.8+ or 2.4.9 project:

```bash
vendor/bin/phpunit vendor/vendic/magento2-adminrestriction/Test/Unit
```

Integration tests live under `Test/Integration/` and run through Magento's standard integration test framework.

## Maintenance

This module is actively maintained by [Vendic](https://www.vendic.nl/). Issues and pull requests are welcome on our GitHub repository.
