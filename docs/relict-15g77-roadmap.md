<!-- coderabbit-ai-generated:v1 -->

# Relict roadmap: usable iOS 11.4.1 on iPhone9,1 profile

## Implementation brief

Use the original D10AP `15G77` System tree. Keep Relict's own Darwin ABI and Android integrations, and study iDroid's component boundaries without copying its code or carrying over firmware-specific behavior. Keep evidence for each gate. A failed gate should report the first unverified operation and stop there.

[iDroid's architecture](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/docs/architecture.md) is a useful reference for separating the loader, kernel-shaped services, network state, sound and rendering. Relict targets older firmware and uses GLES for its present graphics path.

## Gates in order

| Gate | Evidence required |
| --- | --- |
| **Firmware inventory** | The original System version, ARM64 dyld, cache, launchd, and SpringBoard are identifiable and structurally readable under the guest root. The matching local IPSW lists iPhone9,1 / D10AP. Record this independently from trust or boot. |
| **Darwin process startup** | Use an authorized process-trust path and preserve signing enforcement before answering the current process's `CS_OPS_STATUS`. Trace the real next operation. Then verify cache acceptance and startup of one authenticated executable before adding broader runtime behavior. |
| **Usable SpringBoard** | Start legitimate launchd and SpringBoard from the same System tree, obtain a frame and verify a real guest interaction across repeated launches. The static sample and the current APK fixture do not satisfy this gate. |
| **Graphics** | Use the existing Metal-to-GLES reference and prove present and blur paths preserve pixel orientation, restart correctly, and avoid new frame stalls. Measure frame pacing on the target Android/GPU with the same real scene and workload before claiming smoother output. |
| **Network** | First test bounded host forwarding with local fixtures. Once a guest network path exists, prove a guest DNS lookup and TCP/TLS request over Android's connected Wi-Fi. Host Wi-Fi egress and guest Wi-Fi association are separate capabilities. |
| **Speaker audio** | Verify host PCM format, partial writes, sink lifecycle and bounded latency first. Then trace an actual guest audio stream to Android output and check playback and underruns on the reference device. A host sink alone is not guest sound. |

Graphics, network, and audio groundwork can proceed independently. Their guest integration depends on a legitimate userspace launch and on discovering the real interfaces exercised by this 15G77 firmware. No physical phone is required for the host unit and fixture checks, but the final display, connectivity, and audio gates require Android evidence.

## Run the input inventory

From the repository root:

```sh
python3 tools/relict-firmware-preflight.py /path/to/15G77/system-root --ipsw /path/to/15G77.ipsw
```

The IPSW argument is optional and reads its `BuildManifest.plist` metadata only. The tool does not extract firmware, authenticate signatures, or start a guest. See [the observed dyld stop](relict-dyld-first-trap.md#signing-status-evidence) and [the current APK launch path](relict-shim-phase4.md).
