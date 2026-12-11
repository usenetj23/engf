# Security policy

eNGF decides which connections leave your Mac, so security reports get priority over everything else.

## Reporting a vulnerability

Please do not open a public issue. Report privately through **Security > Report a vulnerability** on this repository.

Include the eNGF version, macOS version, and the steps or proof of concept that show the problem.

## What happens next

- You should hear back within a few days.
- Confirmed issues are handled in a release as soon as possible, and users are told once they can update.
- You are credited in the advisory unless you ask not to be.

## Supported versions

Only the latest release is supported, so please update before reporting.

## In scope

- The content filter extension (`Extension/ENGFFilter`): flows that should be blocked but are allowed, rules that can be bypassed, crashes that fail open.
- The XPC connection between the app and the filter: any way for another process to push configuration or read data.
- The update path: anything that lets an update be replaced or downgraded.
- Local data: rules, history and settings readable or writable by other users or processes.

## Out of scope

- Traffic that macOS itself exempts from content filters.
- Builds signed by someone other than the official team (see [TRADEMARKS.md](TRADEMARKS.md)).
- Problems that need an attacker who already has root on the Mac.

## Verifying a download

Official builds are notarized by Apple and signed by the Developer ID team `2A2899WYBX`. Release notes give the SHA-256 of the disk image. See [Verify your download](README.md#verify-your-download).
