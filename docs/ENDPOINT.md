# Packet capture access (Endpoint Security extension)

Status 2026-12-13: prepared, not active. Nothing here is part of the app build. `App/eNGF.xcodeproj` and the entitlements
of the existing targets are untouched. The Endpoint Security entitlement is not granted yet.

## What it does

A second system extension (`<app id>.endpoint`) is an Endpoint Security client. It sees only opens of `/dev/bpf*` and
allows or denies each one. Programs that read raw traffic (Wireshark, tcpdump, custom tools) use these devices.

- Policy: `ENGFCore/Backend/CaptureAccessPolicy.swift`, pure and tested. Modes: Off, Monitor Only, Enforce.
- Order: Off allows all. Then the user's rules (first match wins; a signing identifier needs the team, or a platform
  binary). Then eNGF's own programs (same team, identifier equal to the app id or below it, so the filter extension's Layer 2
  discovery works). Then Apple platform binaries (the system, and the `tcpdump` that eNGF's capture starts). Everything
  else is unknown: Enforce denies, Monitor Only allows and reports.
- Development builds without a team id do not match "own", so under Enforce they are treated as unknown.
- Decisions never wait for the user. An unknown program gets the mode's default and the app is told afterwards
  (`CaptureAccessEvent`, one notice per program per 60 s, queue bounded to 500, dedup table to 256).
- Contract: `ENGFCore/Backend/EndpointIPC.swift` (XPC, JSON as `Data`, both sides check the signing team, like `FilterIPC`).
  The app pushes `CaptureAccessConfig`; the extension persists it in `/Library/Application Support/<id>` and reports events.
- Sources: `Extension/ENGFEndpoint/` (`main.swift`, `ESClient.swift`, `IPCServer.swift`, `Info.plist`, `ENGFEndpoint.entitlements`).
- App: Settings, Protection, "Packet Capture Access". The mode picker is disabled and the section says "Needs the Endpoint
  Security extension, not installed" while the extension is not inside the app bundle. Detection is by the file in
  `Contents/Library/SystemExtensions`; it does not prove the extension is approved or running.

## What was confirmed, and where

Confirmed in Apple's Endpoint Security documentation (Context7, `developer.apple.com/documentation/endpointsecurity`) and the
macOS SDK headers (`usr/include/EndpointSecurity/ESClient.h`, `ESTypes.h`, `ESMessage.h`):

- `es_new_client` needs the `com.apple.developer.endpoint-security.client` entitlement, root, and the user's TCC approval
  (Full Disk Access). Results: `ERR_NOT_ENTITLED`, `ERR_NOT_PRIVILEGED`, `ERR_NOT_PERMITTED` (no Full Disk Access, recoverable).
- `ES_EVENT_TYPE_AUTH_OPEN` is the only AUTH event answered with `es_respond_flags_result` (0 denies, `UINT32_MAX` allows).
  The `cache` argument is ignored for some events; we pass false so a policy change applies at once.
- `es_mute_path` with `ES_MUTE_PATH_TYPE_TARGET_PREFIX` supports OPEN ("the file being opened"). With
  `es_invert_muting(ES_MUTE_INVERSION_TYPE_TARGET_PATH)` only events whose target is under the prefix are delivered.
  The header warns that inversion selects the default mute set, so `es_unmute_all_target_paths` is called first
  (`es_mute_path` and `es_invert_muting` are macOS 12 and 13+, the app targets 15).
  Muting is by the path VFS sees (the header notes hard links and symlinks are not resolved); check on a real Mac that
  `/dev/bpf0` opens are delivered.
  The extension also checks the prefix in the handler.
- `es_message_t.deadline` is Mach absolute time. Missing it may terminate the client (a system extension is restarted); repeated
  misses can make ES refuse new clients. The handler is synchronous and allows at once when under 5 ms remain.
- Packaging: Apple says to package the extension in an app that uses the SystemExtensions framework to install and upgrade it.

Not confirmed from a source I could read in this session (check against Apple's "Configuring the system extension" page
before the first build): the Info.plist keys `NSEndpointSecurityEarlyBoot` and `NSEndpointSecurityMachServiceName`, and
whether the Mach service name must be prefixed with an app group (the filter extension requires it, so the entitlements
file lists the same group). Early boot is set to false: the extension starts after login-time activation, and BPF opens
before it starts are not controlled (a gap, acceptable for this feature).

## Typecheck done

`xcrun swiftc -typecheck -swift-version 6 -target arm64-apple-macos15.0 -sdk <MacOSX SDK> -I .build/debug/Modules -I .build/debug
-framework EndpointSecurity Extension/ENGFEndpoint/*.swift` after `swift build`: no errors, no warnings. The extension has not been
linked, signed or run: that is impossible without the entitlement.

## Requesting the entitlement (you do this yourself)

Requested on 2026-12-13, request ID 7URWWWQGP9, status: waiting for Apple.

1. Sign in to the Apple Developer account.
2. Open https://developer.apple.com/contact/request/system-extension/ ("Request a System Extension or DriverKit
   Entitlement"; the old developer.apple.com/system-extensions/ page now redirects to the DriverKit documentation) and
   choose "Endpoint Security Entitlement".
3. Describe the use: a network firewall that lets the user decide which programs may open packet capture devices.
   State that the extension only subscribes to `AUTH_OPEN` of `/dev/bpf*` and collects no data off the Mac.
4. After approval, register the App ID `<prefix>.app.endpoint`, enable Endpoint Security for it, and create a Developer ID
   provisioning profile that includes the entitlement. Also add the app group that the filter uses.

## What to add to the Xcode project once granted

1. New target: System Extension (macOS), product `<prefix>.app.endpoint`, sources `Extension/ENGFEndpoint/*.swift` plus the
   ENGFCore package product, `Info.plist` and `ENGFEndpoint.entitlements` from that folder, `ENGF_BUNDLE_PREFIX` and the
   build number settings as for the filter target. Link `EndpointSecurity.framework`.
2. Embed it in the app: a Copy Files phase with destination "System Extensions" (`Contents/Library/SystemExtensions`), like the
   filter. Then `EndpointIPC.isEmbedded` becomes true and the Settings picker turns on.
3. Signing: Developer ID Application, hardened runtime, the provisioning profile above, the same team as the app.
4. Activation: from the app, an `OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier:queue:)` with
   `EndpointIPC.extensionBundleID`, started by a button the user presses (never at launch). The user approves in System
   Settings, Privacy and Security.
5. Full Disk Access: the user adds the extension in System Settings, Privacy and Security, Full Disk Access. Until then
   `es_new_client` returns `ERR_NOT_PERMITTED`, `register` replies false, and the section should say so.
6. App side XPC client (not written yet, needs the running extension to test): connect to the Mach service, send
   `model.captureAccessConfig(ownTeamID:)` on every change of mode or rules and on reconnect, raise findings from events.
7. Add the Endpoint Security extension to the release notes and the README privacy list (no network use).

## Risks

- Every BPF open waits for this client. A crash, a hang or a slow answer can block packet capture for all programs, and a
  missed deadline can get the client killed. The handler does no I/O, no XPC, no waiting; keep it that way.
- Enforce can stop a tool the user needs (Wireshark, a VPN or monitoring agent). Start with Monitor Only, read the notices,
  add Allow rules, then switch.
- If the extension cannot start (no Full Disk Access) it sees nothing, so nothing is blocked (fail open).
- Opens before the extension starts at boot are not seen (no early boot).
- Rule by path alone can be bypassed by whoever can write that path; prefer team id plus signing identifier.

## How to switch it off

1. Settings, Protection, Packet Capture Access: Off. The policy is pushed and every open is allowed at once.
2. If the app cannot be opened: deactivate the extension in System Settings (General, Login Items and Extensions, Endpoint
   Security Extensions) or remove the app; the system stops the client and opens are allowed.

## How to test

On a test Mac, from `/Applications`, with Full Disk Access granted:
1. Monitor Only. Run `sudo tcpdump -i en0 -c 5` (an Apple platform binary: allowed, no notice). Start Wireshark: it opens
   `/dev/bpf*`; a notice for Wireshark should arrive once per minute at most.
2. Enforce. Wireshark should fail to open the interface ("You don't have permission"); `tcpdump` and eNGF's own capture
   (Captures, Layer 2 discovery) still work.
3. Add an Allow rule for Wireshark (team and signing identifier): it works again. Add a Deny rule for `com.apple.tcpdump`:
   `tcpdump` is refused, which proves rules beat the platform default.
4. Quit the app: the saved policy keeps applying. Switch to Off: all allowed.
