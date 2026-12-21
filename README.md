# DZL1 Readonly Gate (SM-A075F) — source only, no APK built here

Approved step implemented here: **build the readonly gate app source project**.
Nothing was installed or run on a phone. No `.ko` or payload was downloaded.
No ko-syms was generated. No runtime slab measurement, payload build, or
phone test was done. Those each still need separate explicit approval.

## Flow (in this order, stop at the first failure)

1. Exact identity: model `SM-A075F`, incremental `A075FXXS8DZL1`,
   kernel uname release `6.12.69-android16-6-abA075FXXS8DZL1-4k`,
   security patch `2026-11-05`. Any mismatch/unreadable = STOP.
2. Bundled exact-kernel vulnerability verdict for CVE-2026-98260 on that
   exact kernel release. Missing/mismatched/not-vulnerable = STOP.
   Important limit: the app cannot prove vulnerability presence on-device
   by itself. This step only gates on identity plus the bundled off-device
   static verdict compiled into the app as data.
3. Prerequisite completeness: bundled profile, bundled ko-syms, and the
   exact `.ko` with verified SHA256. Any missing/mismatched = STOP/incomplete.

Correct result for this build: **STOP - incomplete prerequisites**, listing
the missing profile, ko-syms, and exact `.ko` hash. That is by design,
because downloading the `.ko` / generating ko-syms was not approved here.

## What the app does / does not do

Does: read Build fields and uname (readonly), check whether the
`me.weishu.kernelsu` manager package is detectable via a package query,
check the bundled completeness items in assets (none are bundled here),
then show the verdict and the off-device static findings as information.

Does not: request any permission (manifest declares none), use the network,
write files, attempt elevation/root, load any module/native library, edit
kernel files or partitions, or enable a try-root action. The try-root
button is disabled in the layout and in code.

Already-root: reported as unknown. An unprivileged app cannot prove live
root, and this app does not try. Manager presence is not proof of live root.

Try-root (future, not in this build): would NOT be readonly. It would patch
live kernel RAM and/or load a `.ko` for the current boot, with no on-disk
kernel-file edits, can panic/reboot, and needs separate explicit approval
plus a complete ko-syms/candidate profile. Never run it while prerequisites
are missing.

## Static findings shown in-app (information only)

CVE-2026-98260 on exact DZL1: fix/backport absent and vulnerable ordering
present in the off-device boot.img analysis (no `posixtimer_exec`;
`begin_new_exec` ordering; `posix_cpu_timer_del` queued-timer path), with
derived offsets already reported in `GateLogic.staticFindings()`.
CVE-2026-99491: wacom/uhid static prerequisites present and fix markers
absent, but live shell (uid 2000) `/dev/uhid` reachability under SELinux
Enforcing remains unproven. The app cannot re-derive ordering/offsets or
prove fix status on-device (kallsyms is zeroed for the app domain and BTF
has layout, not function bodies) and cannot prove rootability.
`TASK_ALLOC_BYTES` runtime size has not been measured.

No other device/model success counts as DZL1 proof. Exact model, build,
kernel, and patch only.

## Code map

- `GateLogic.java` — pure-JVM gate decisions + bundled verdict + findings text.
- `MainActivity.java` — readonly Android reads (Build, uname, package query,
  asset presence/hash) and display. Try-root stays disabled.
- `AndroidManifest.xml` — no permissions; `<queries>` only for the manager package.
- `tools/verify/GateLogicTest.java` — plain-JVM tests for the gate logic.
- `tools/verify/check_source.py` — XML/forbidden-API/completeness source checks.

## Verify without an Android SDK (JDK 17 only)

```sh
sh tools/compile_test.sh          # compiles GateLogic + runs 16 logic tests
python3 tools/verify/check_source.py
```

## Build an APK (needs a real Android toolchain; not done on this Computer)

This Computer had no Java/Gradle/Android SDK initially. A JDK 17 headless
was installed only to compile/run the pure-JVM logic tests above. No
Android SDK platform/build-tools or Gradle/AGP toolchain was available
here, so no APK was built in this step and `MainActivity` was not compiled
against android.jar. On a machine with JDK 17 + Android SDK 35 + Gradle 8.7:

```sh
gradle wrapper --gradle-version 8.7   # only if gradlew/gradle-wrapper.jar is absent
./gradlew assembleDebug
# output: app/build/outputs/apk/debug/app-debug.apk
```

Or open the folder in Android Studio and run the `app` configuration.
Building an APK here would still not approve installing/running it on the phone.

## Still needs separate explicit approval

1. Download `lkm-aarch64-android16-6.12_kernelsu.ko` (diabl0w samsung-v2.2),
   verify its SHA256 `c2ea374da7456e9b5a413edd4c1b773ccb62ee5939d2887ff467359576337533`,
   and generate ko-syms for the exact DZL1 kernel.
2. Complete the exact-kernel profile (including runtime `TASK_ALLOC_BYTES`).
3. Bundle profile/ko-syms/.ko into the app and re-check completeness.
4. Install/run this gate app on the A07.
5. Any payload build or phone test (first run can panic/reboot).

## GitHub Actions build

Pushing to `main` (or manual dispatch) runs `.github/workflows/build-apk.yml`:
JDK 17 + Android SDK 35 + Gradle 8.7, runs the pure-JVM tests above, then
`./gradlew assembleDebug`. The artifact is named `dzl1-gate-debug-apk`
containing `app-debug.apk`.

This CI build still does not download any `.ko`, generate ko-syms, try root,
or install/run anything on a phone. Installing/testing the APK on the A07
still needs separate explicit approval.
