# DZL1 Read-Only Gate Checker

[![Build APK](https://github.com/ohitsahmad/dzl1-gate-checker/actions/workflows/build-apk.yml/badge.svg)](https://github.com/ohitsahmad/dzl1-gate-checker/actions/workflows/build-apk.yml)

A read-only Android checker for the Samsung Galaxy A07 (SM-A075F) on build `A075FXXS8DZL1` — it verifies the exact device/build/kernel first, then checks bundled prerequisites, and stops instead of guessing when anything is missing or mismatched.

## What it does

The app runs a short gate, in order, and stops at the first failure:

1. **Exact identity check** — model `SM-A075F`, incremental build `A075FXXS8DZL1`, kernel release `6.12.69-android16-6-abA075FXXS8DZL1-4k`, and security patch `2026-11-05`. Any mismatch or unreadable value is a STOP.
2. **Bundled CVE-2026-98260 verdict** — checks the bundled off-device static verdict for that exact kernel release. A missing, mismatched, or not-vulnerable verdict is a STOP.
3. **Prerequisite completeness** — checks for a bundled exact-kernel profile, bundled ko-syms, and the exact `.ko` with a verified SHA-256. Anything missing or mismatched is a STOP.

It also shows the off-device static findings as information (including the secondary CVE-2026-99491 notes) so the verdict can be read in context.

## What it does not do

This project is intentionally read-only:

- No Android permissions are declared, and there is no network use.
- No files are written, nothing is elevated, and no native library or kernel module is loaded.
- The try-root button is **disabled** in the layout and in code. A future try-root step would not be read-only and is not part of this build.
- No `.ko`, payload, profile, or ko-syms asset is included in this repository or in the built APK.
- It does **not** prove vulnerability presence on-device. Step 2 only gates on the exact identity plus a bundled off-device static verdict compiled into the app as data.
- Manager-package detection is informational only; package visibility can hide it, and an unprivileged app cannot prove live root.

## Current status

> **STOP — incomplete prerequisites**

For the current build, the exact-kernel profile, ko-syms, and exact `.ko` are missing, so the correct verdict is `STOP - incomplete prerequisites`. That stop is by design: this repository does not download a `.ko`, generate ko-syms, measure runtime slab sizes, build a payload, try root, or test anything on a phone.

## Build locally

Prerequisites:

- JDK 17
- Android SDK platform 35 and build-tools 35.0.0
- Gradle 8.7 (or Android Studio with the same SDK)

```sh
git clone https://github.com/ohitsahmad/dzl1-gate-checker.git
cd dzl1-gate-checker

# Only if gradlew / gradle-wrapper.jar are absent:
gradle wrapper --gradle-version 8.7

./gradlew assembleDebug
# Output: app/build/outputs/apk/debug/app-debug.apk
```

You can also open the folder in Android Studio and build the `app` configuration. The app has no runtime dependencies beyond the Android platform.

Building an APK only produces the debug APK — it does not install or run anything on a device.

## CI build (GitHub Actions)

Pushing to `main`, or running the workflow manually, executes `.github/workflows/build-apk.yml`:

1. Sets up JDK 17 and Android SDK 35 / build-tools 35.0.0.
2. Runs the pure-JVM gate tests and the source checks.
3. Builds with `./gradlew assembleDebug`.
4. Uploads the APK as the `dzl1-gate-debug-apk` artifact.

To get the APK from CI: open the [Actions](https://github.com/ohitsahmad/dzl1-gate-checker/actions) tab, open the latest successful **Build APK** run, scroll to **Artifacts**, download `dzl1-gate-debug-apk`, and unzip it to find `app-debug.apk`.

## Tests

Without an Android SDK, only a JDK 17+ is needed for the gate-logic tests:

```sh
sh tools/compile_test.sh            # GateLogic tests: 16/16
python3 tools/verify/check_source.py  # source checks (permissions, disabled try-root, no bundled assets, ...)
```

CI runs both checks before building the APK.

## Project structure

```text
app/src/main/java/com/ahmad/dzl1gate/
  GateLogic.java      Pure-JVM gate decisions, bundled verdict, and findings text
  MainActivity.java   Read-only Android reads (Build, uname, package query, asset presence/hash) and display
app/src/main/AndroidManifest.xml   No permissions; queries only the KernelSU manager package
app/src/main/res/                  Layout and strings
tools/verify/GateLogicTest.java    Plain-JVM tests for the gate logic
tools/verify/check_source.py       Source checks for the read-only guarantees
tools/compile_test.sh              Compile + run the gate-logic tests
.github/workflows/build-apk.yml    GitHub Actions APK build
VERIFICATION.txt                   Notes from the original source verification
```

## Limitations and responsible use

- The gate is hardcoded to one exact device/build/kernel/patch combination. Success or failure on any other model, build, or kernel proves nothing about this one, and vice versa.
- The bundled CVE-2026-98260 verdict comes from off-device static analysis of the exact DZL1 kernel image. The app cannot re-derive kernel ordering/offsets on-device and cannot prove that a device is rootable.
- Runtime values such as `TASK_ALLOC_BYTES` have not been measured, and live reachability questions (for example for CVE-2026-99491 under SELinux Enforcing) remain unproven.
- Use this only on a device you own and are authorised to inspect. Kernel-exploitation work can panic or reboot a device; treat any future non-read-only step as a separate, explicitly approved undertaking.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 ohitsahmad.
