package com.ahmad.dzl1gate;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.system.Os;
import android.widget.Button;
import android.widget.TextView;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.MessageDigest;

/** Readonly gate only. No permissions, no network, no elevation attempt,
 * no file writes, no native loading, no enabled try-root action. */
public class MainActivity extends Activity {
    private TextView verdictText, resultsText;
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_main);
        verdictText = (TextView) findViewById(R.id.verdictText);
        resultsText = (TextView) findViewById(R.id.resultsText);
        ((TextView) findViewById(R.id.flowText)).setText(GateLogic.flowText());
        ((TextView) findViewById(R.id.findingsText)).setText(GateLogic.staticFindings());
        Button tryRoot = (Button) findViewById(R.id.tryRootButton);
        tryRoot.setEnabled(false);
        tryRoot.setText("Try root - DISABLED (separate non-readonly step)");
        ((Button) findViewById(R.id.runButton)).setOnClickListener(v -> runCheck());
    }

    private void runCheck() {
        GateLogic.Input in = new GateLogic.Input();
        in.model = Build.MODEL;
        in.incremental = Build.VERSION.INCREMENTAL;
        in.securityPatch = Build.VERSION.SECURITY_PATCH;
        in.kernelRelease = kernelRelease();
        in.managerDetected = managerDetected();
        in.bundledVerdictKernelRelease = GateLogic.BUNDLED_VERDICT_KERNEL_RELEASE;
        in.bundledVerdictVulnerable = GateLogic.BUNDLED_VERDICT_98260_VULNERABLE;
        in.profilePresent = assetExists(GateLogic.PROFILE_FILE);
        in.koSymsPresent = assetExists(GateLogic.KO_SYMS_FILE);
        in.koHashMatches = assetExists(GateLogic.KO_FILE)
            && GateLogic.EXPECTED_KO_SHA256.equalsIgnoreCase(assetSha256(GateLogic.KO_FILE));
        GateLogic.Result r = GateLogic.evaluate(in);
        verdictText.setText(r.verdict);
        StringBuilder sb = new StringBuilder();
        for (String line : r.lines) sb.append(line).append("\n");
        sb.append("\nApp uid: ").append(android.os.Process.myUid())
          .append(" (unprivileged; already-root remains unknown)\n");
        if (!r.missing.isEmpty()) {
            sb.append("\nMissing prerequisites:\n");
            for (String m : r.missing) sb.append("- ").append(m).append("\n");
        }
        sb.append("\n").append(GateLogic.tryRootText());
        resultsText.setText(sb.toString());
    }
    private String kernelRelease() {
        try { return Os.uname().release; } catch (Exception e) { /* fall through */ }
        try {
            FileInputStream f = new FileInputStream("/proc/sys/kernel/osrelease");
            byte[] buf = new byte[256]; int n = f.read(buf); f.close();
            return n > 0 ? new String(buf, 0, n).trim() : null;
        } catch (Exception e) { return null; }
    }
    private Boolean managerDetected() {
        try {
            getPackageManager().getPackageInfo(GateLogic.MANAGER_PACKAGE, 0);
            return Boolean.TRUE;
        } catch (PackageManager.NameNotFoundException e) {
            return Boolean.FALSE;
        } catch (Exception e) { return null; }
    }
    private boolean assetExists(String name) {
        InputStream is = null;
        try { is = getAssets().open(name); return true; }
        catch (Exception e) { return false; }
        finally { try { if (is != null) is.close(); } catch (Exception ignored) { } }
    }
    private String assetSha256(String name) {
        try {
            InputStream is = getAssets().open(name);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192]; int n;
            while ((n = is.read(buf)) > 0) md.update(buf, 0, n);
            is.close();
            StringBuilder hex = new StringBuilder();
            for (byte b : md.digest()) hex.append(String.format("%02x", b & 0xff));
            return hex.toString();
        } catch (Exception e) { return ""; }
    }
}
