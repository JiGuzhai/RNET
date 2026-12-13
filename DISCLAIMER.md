# Disclaimer

## Only for authorized testing

rnet is a penetration-testing agent framework intended **only** for:

- systems you own, or
- targets for which you have explicit, written authorization from the owner.

Using it against any target without authorization is illegal in most jurisdictions.
The maintainers do not condone, support, or take responsibility for unauthorized use.

## No warranty / user bears responsibility

The software is provided "as is", without warranty of any kind. You are solely
responsible for:

- the scope you configure,
- every command/tool the agent executes,
- the legal and operational consequences of your testing.

Tool switches (``weap config``) exist to reduce accidental impact, not to grant permission.

## Third-party tools are not distributed

The repository does **not** include third-party weapon binaries. ``weap/bin/`` is
ignored by git and must be installed locally. If you install them, their own
licenses apply, including but not limited to:

| tool | license |
| --- | --- |
| nmap | Nmap Public Source License (NPSL) / GPLv2 |
| impacket | Apache License 2.0 |
| ffuf | MIT |
| masscan | AGPLv3 |
| hydra | AGPLv3 |
| naabu | MIT |

Check each upstream project for the exact terms before redistribution.