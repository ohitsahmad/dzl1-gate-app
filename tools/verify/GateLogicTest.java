package com.ahmad.dzl1gate;
public class GateLogicTest {
    static int passed = 0, failed = 0;
    static void expect(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static GateLogic.Input exact() {
        GateLogic.Input in = new GateLogic.Input();
        in.model = GateLogic.EXPECTED_MODEL;
        in.incremental = GateLogic.EXPECTED_INCREMENTAL;
        in.kernelRelease = GateLogic.EXPECTED_KERNEL_RELEASE;
        in.securityPatch = GateLogic.EXPECTED_SECURITY_PATCH;
        in.managerDetected = Boolean.TRUE;
        in.bundledVerdictKernelRelease = GateLogic.BUNDLED_VERDICT_KERNEL_RELEASE;
        in.bundledVerdictVulnerable = GateLogic.BUNDLED_VERDICT_98260_VULNERABLE;
        return in; // completeness booleans default false = this build's state
    }
    static boolean has(GateLogic.Result r, String needle) {
        for (String l : r.lines) if (l.contains(needle)) return true;
        if (r.verdict != null && r.verdict.contains(needle)) return true;
        for (Object m : r.missing) if (String.valueOf(m).contains(needle)) return true;
        return false;
    }
    public static void main(String[] args) {
        GateLogic.Result r;
        r = GateLogic.evaluate(exact());
        expect("exact+this-build: identityPass", r.identityPass);
        expect("exact+this-build: verdictPass (bundled)", r.verdictPass);
        expect("exact+this-build: completeness fails", !r.completenessPass);
        expect("exact+this-build: STOP incomplete", r.verdict.startsWith("STOP - incomplete"));
        expect("missing lists profile", has(r, GateLogic.PROFILE_FILE));
        expect("missing lists ko-syms", has(r, GateLogic.KO_SYMS_FILE));
        expect("missing lists .ko", has(r, GateLogic.KO_FILE));

        GateLogic.Input in = exact(); in.incremental = "A075FXXS8DZK1";
        r = GateLogic.evaluate(in);
        expect("wrong incremental: STOP identity", !r.identityPass && r.verdict.startsWith("STOP - exact identity"));

        in = exact(); in.kernelRelease = null;
        r = GateLogic.evaluate(in);
        expect("null kernel: STOP identity", !r.identityPass);

        in = exact(); in.securityPatch = "2026-12-05";
        r = GateLogic.evaluate(in);
        expect("wrong patch: STOP identity", !r.identityPass);

        in = exact(); in.model = "SM-A075M";
        r = GateLogic.evaluate(in);
        expect("other model SM-A075M: STOP identity", !r.identityPass);

        in = exact(); in.bundledVerdictKernelRelease = "6.12.69-android16-6-other-4k";
        r = GateLogic.evaluate(in);
        expect("mismatched verdict kernel: STOP verdict",
            r.identityPass && !r.verdictPass && r.verdict.startsWith("STOP - bundled"));

        in = exact(); in.bundledVerdictVulnerable = false;
        r = GateLogic.evaluate(in);
        expect("verdict not vulnerable: STOP verdict", !r.verdictPass);

        in = exact(); in.profilePresent = true; in.koSymsPresent = true; in.koHashMatches = true;
        r = GateLogic.evaluate(in);
        expect("all present (logic only): pass, still not root-proven",
            r.identityPass && r.verdictPass && r.completenessPass
            && r.verdict.contains("root is NOT proven"));
        expect("static findings mention 99491 limits",
            GateLogic.staticFindings().contains("/dev/uhid"));
        expect("try-root text says not readonly",
            GateLogic.tryRootText().contains("NOT be readonly"));
        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
