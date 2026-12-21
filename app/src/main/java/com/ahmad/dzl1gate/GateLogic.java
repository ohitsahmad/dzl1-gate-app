package com.ahmad.dzl1gate;
import java.util.ArrayList;
import java.util.List;
/** Pure-JVM gate logic. No Android imports. Any mismatch/unreadable = STOP.
 * Missing profile/ko-syms/.ko or hash mismatch = STOP. Pass never enables root. */
public final class GateLogic {
    public static final String EXPECTED_MODEL = "SM-A075F";
    public static final String EXPECTED_INCREMENTAL = "A075FXXS8DZL1";
    public static final String EXPECTED_KERNEL_RELEASE =
        "6.12.69-android16-6-abA075FXXS8DZL1-4k";
    public static final String EXPECTED_SECURITY_PATCH = "2026-11-05";
    public static final String MANAGER_PACKAGE = "me.weishu.kernelsu";
    public static final String PROFILE_FILE =
        "6.12.69-android16-6-abA075FXXS8DZL1-4k.h";
    public static final String KO_SYMS_FILE =
        "ko-syms-6.12.69-android16-6-abA075FXXS8DZL1-4k.txt";
    public static final String KO_FILE =
        "lkm-aarch64-android16-6.12_kernelsu.ko";
    // Listed (unverified here) SHA256 of diabl0w samsung-v2.2 .ko asset.
    public static final String EXPECTED_KO_SHA256 =
        "c2ea374da7456e9b5a413edd4c1b773ccb62ee5939d2887ff467359576337533";
    // Bundled off-device static verdict (derived from exact DZL1 boot.img,
    // compiled in here as data). The app does NOT prove presence on-device.
    public static final String BUNDLED_VERDICT_KERNEL_RELEASE = EXPECTED_KERNEL_RELEASE;
    public static final boolean BUNDLED_VERDICT_98260_VULNERABLE = true;

    public static final class Input {
        public String model, incremental, kernelRelease, securityPatch;
        public Boolean managerDetected; // null = unknown from unprivileged app
        public boolean profilePresent, koSymsPresent, koHashMatches;
        public String bundledVerdictKernelRelease;
        public boolean bundledVerdictVulnerable;
    }
    public static final class Result {
        public final List<String> lines = new ArrayList<String>();
        public final List<String> missing = new ArrayList<String>();
        public String verdict;
        public boolean identityPass, completenessPass, verdictPass;
    }
    private static String shown(String v) {
        return (v == null || v.trim().isEmpty()) ? "<unreadable>" : v.trim();
    }
    private static boolean check(Result r, String name, String got, String want) {
        String g = shown(got);
        boolean ok = g.equals(want);
        r.lines.add((ok ? "PASS " : "STOP ") + name + ": got=" + g + " expected=" + want);
        return ok;
    }

    public static Result evaluate(Input in) {
        if (in == null) in = new Input();
        Result r = new Result();
        boolean id = true;
        id &= check(r, "model", in.model, EXPECTED_MODEL);
        id &= check(r, "incremental/build", in.incremental, EXPECTED_INCREMENTAL);
        id &= check(r, "kernel uname release", in.kernelRelease, EXPECTED_KERNEL_RELEASE);
        id &= check(r, "security patch", in.securityPatch, EXPECTED_SECURITY_PATCH);
        r.identityPass = id;
        if (in.managerDetected == null) {
            r.lines.add("INFO manager " + MANAGER_PACKAGE +
                ": unknown (package visibility may prevent certainty)");
        } else if (in.managerDetected.booleanValue()) {
            r.lines.add("INFO manager " + MANAGER_PACKAGE + ": detected via package query");
        } else {
            r.lines.add("INFO manager " + MANAGER_PACKAGE +
                ": not detected via package query (absence may be visibility filtering)");
        }
        r.lines.add("INFO already-root: unknown from an unprivileged app; " +
            "this app does not attempt elevation and manager presence is not proof of live root");
        r.verdictPass = EXPECTED_KERNEL_RELEASE.equals(in.bundledVerdictKernelRelease)
            && in.bundledVerdictVulnerable;
        r.lines.add((r.verdictPass ? "PASS" : "STOP") +
            " bundled CVE-2026-98260 verdict for exact kernel " +
            EXPECTED_KERNEL_RELEASE + ": " +
            (r.verdictPass ? "bundled static verdict says vulnerable (fix absent)"
                           : "missing/mismatched/not-vulnerable bundled verdict"));
        r.lines.add("INFO vulnerability presence is NOT proven on-device by this app; " +
            "it only gates on identity + the bundled off-device verdict above");
        if (!in.profilePresent) r.missing.add("profile " + PROFILE_FILE);
        if (!in.koSymsPresent) r.missing.add("ko-syms " + KO_SYMS_FILE);
        if (!in.koHashMatches) r.missing.add("exact .ko with verified SHA256 " + KO_FILE);
        r.completenessPass = r.missing.isEmpty();
        r.lines.add((in.profilePresent ? "PASS" : "STOP") + " bundled profile: " + PROFILE_FILE);
        r.lines.add((in.koSymsPresent ? "PASS" : "STOP") + " bundled ko-syms: " + KO_SYMS_FILE);
        StringBuilder sb = new StringBuilder("STOP bundled .ko hash");
        if (in.koHashMatches) sb = new StringBuilder("PASS bundled .ko hash");
        sb.append(": ").append(KO_FILE).append(" expected SHA256 ").append(EXPECTED_KO_SHA256);
        if (!in.koHashMatches) sb.append(" (file missing or hash not verified in this build)");
        r.lines.add(sb.toString());
        if (!id) {
            r.verdict = "STOP - exact identity mismatch or unreadable value (see above)";
        } else if (!r.verdictPass) {
            r.verdict = "STOP - bundled exact-kernel CVE-2026-98260 verdict missing/mismatched";
        } else if (!r.completenessPass) {
            r.verdict = "STOP - incomplete prerequisites, missing: " + join(r.missing);
        } else {
            r.verdict = "IDENTITY+COMPLETENESS PASS in gate logic only - " +
                "root is NOT proven and try-root remains disabled/separate";
        }
        return r;
    }
    private static String join(List<String> xs) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < xs.size(); i++) {
            if (i > 0) b.append("; ");
            b.append(xs.get(i));
        }
        return b.toString();
    }

    public static String flowText() {
        return "Flow: 1 exact identity -> 2 bundled exact-kernel CVE-2026-98260 verdict " +
            "-> 3 profile/ko-syms/.ko completeness. Any missing/mismatched step = STOP. " +
            tryRootText();
    }
    public static String tryRootText() {
        return "A future try-root step would NOT be readonly: it would patch live kernel RAM " +
            "and/or load a .ko for the current boot (no on-disk kernel-file edits), can panic/reboot, " +
            "and needs separate explicit approval plus a complete ko-syms/candidate profile. " +
            "It must never run while prerequisites are missing. This build has no enabled try-root path.";
    }
    public static String staticFindings() {
        return "Off-device static findings for exact DZL1 (information only, not proven here):\n" +
        "CVE-2026-98260: fix/backport absent, vulnerable ordering present. No posixtimer_exec " +
        "symbol in DZL1 kallsyms/BTF. begin_new_exec: unshare_files/set_mm_exe_file/exec_mmap/" +
        "exec_task_namespaces before posix_cpu_timers_exit/exit_itimers/flush_itimer_signals. " +
        "posix_cpu_timer_del NULL pid_task path returns without timerqueue_del (timer stays queued).\n" +
        "Derived sites: timer return offset 0x1f556c (link 0xffffffc0801f556c), task return offset " +
        "0xdca90 (link 0xffffffc0800dca90). Data: selinux_state 0xffffffc082889ba8, panic_on_warn " +
        "0xffffffc0825dade0, root_user 0xffffffc0826021e0, init_user_ns 0xffffffc082601f68, " +
        "init_ucounts 0xffffffc082603ba0, init_groups 0xffffffc0826036a8.\n" +
        "Layouts: task_struct.cred=2304 real_cred=2296 cred.uid=8 gid=12 euid=24 egid=28; " +
        "sizeof task_struct=5184 cred=184 k_itimer=256; TIMER_ALLOC=0x100 CRED_REQ=0xb8 " +
        "CRED_ALLOC=0xc0 SELinux cred blob offset=8. TASK_ALLOC_BYTES runtime size NOT measured.\n" +
        "CVE-2026-99491: CONFIG_HID_WACOM=y CONFIG_UHID=y built-in; fix markers absent " +
        "(no synchronize_rcu in wacom_remove_shared_data call set, no wacom_report_touch_mute); " +
        "live shell uid 2000 /dev/uhid access under SELinux Enforcing remains unproven.\n" +
        "Limits: this app cannot re-derive ordering/offsets or prove fix status on-device " +
        "(/proc/kallsyms zeroed for app domain, BTF has layout not function bodies) and cannot prove rootability.";
    }
}
