<!-- coderabbit-ai-generated:v1 -->

# Relict native CI

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e1205df92d730f68ee4bdab25d57ec117e4db7e3b12e46b8a41bd0928e4b75e2 -->

The **Relict Build & Test (x86_64 + ARM64)** workflow builds the native sources and runs the host suite on both Linux architectures. The x86_64 runner also builds ARM64 Android libraries against API 28. The ARM64 runner executes Relict's own Mach-O guest fixture and verifies child recovery. Neither job builds an APK.

Both hosts exercise `FrameMailbox` with a padded BGRA buffer and check dimensions, row stride, frame ordering, and stream replacement. The ARM64 artifact `relict-arm64-synthetic-frame` contains a 750 × 1334 PPM capture of the test pattern read back from the RAM mailbox. This path needs neither EGL nor an Android display. The headless test uses the same snapshot operation as the GLES presenter. It copies the latest accepted frame to caller-owned storage and returns its sequence without consuming the pending frame. The capture token is scoped to one stream; a stop or restart invalidates it. The pattern demonstrates the capture path only.

## Check the stock inputs on ARM64

Dispatch **Relict Build & Test (x86_64 + ARM64)** with `audit_stock=true`. A push that matches the workflow paths also runs this check when the head commit message contains `[relict-stock-audit]`. The job fetches the pinned Apple iPhone 7 IPSW with up to eight concurrent aria2c connections to its CDN. It logs the time to download and verify the complete archive against its pinned SHA-256 before extracting the System DMG. It fetches the Apple root certificate separately with curl and builds the loader from the selected Git revision. It maps the original dyld, cache and each launch target without execute permission. It then audits the embedded signatures. The artifact `relict-stock-signature-audit` contains the mapping and signature logs. Exit status 2 means the stock input passed integrity checks but embedded signing evidence is incomplete. The job does not launch any firmware. The pinned D10AP manifest describes 33 components for each of Erase and Update. Its digest matches the stock System image, but the component descriptors do not establish process authorization.

## iDroid reference and remaining boot gate

[iDroid's architecture at 6071077](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/docs/architecture.md) separates the loader, one Linux process per guest task, Darwin services, and a host panel. Its CPU panel receives frames from the guest process owning the framebuffer, through a private Unix socket on Android. The same separation is useful for Relict: the guest display owner submits a completed surface, the mailbox copies it, and a host consumer captures or presents it. The reference [firmware and host requirements](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/README.md#requirements) differ from D10AP 15G77 on Android 9, and its cache and signing choices are outside the [15G77 roadmap](relict-15g77-roadmap.md).

The separate ARM64 Launchd Trace workflow diagnoses guest progress. A successful diagnostic job is not proof of boot or authorized execution. [Run 51249778805](https://github.com/tVet2548/symmetrical-guide/actions/runs/51249778805) reported a signal 5 stop and produced no SpringBoard frame. A boot result requires independently verified process authorization and a frame produced by the actual 15G77 display service, with guest input causing a follow-up frame. Android 9 app validation requires its own device run.

On a native ARM64 Linux host with Clang, a C compiler, Python 3 and Rust, run `bash tools/test-relict-native-arm64.sh` to reproduce guest fixture execution. Run `bash tools/relict-build-test.sh --require-cms --with-rust` on either host for the shared suite.

<!-- /coderabbit-ai-generated:v1 -->
