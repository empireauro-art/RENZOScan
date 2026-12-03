package com.renzo.idscanner;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Collections;
import java.util.regex.Pattern;

/** Local root-assisted scan of attribution preferences and bounded app-private fallback files. */
final class RootAttributionScanner {
    private static final Pattern PACKAGE_NAME = Pattern.compile("[A-Za-z0-9_.]+");
    private static final String ROOT_MARKER = "RENZO_ROOT_OK";

    static final class Report {
        final boolean rootAvailable;
        final Map<String, Set<String>> providersByPackage;
        final Map<String, Map<String, String>> recordsByPackage;
        final int scannedPackages;
        final String diagnostic;

        Report(boolean rootAvailable, Map<String, Set<String>> providersByPackage,
               Map<String, Map<String, String>> recordsByPackage,
               int scannedPackages, String diagnostic) {
            this.rootAvailable = rootAvailable;
            this.providersByPackage = providersByPackage;
            this.recordsByPackage = recordsByPackage;
            this.scannedPackages = scannedPackages;
            this.diagnostic = diagnostic;
        }
    }

    private RootAttributionScanner() {}

    /** Performs a real UID 0 check rather than relying on the presence of a su binary. */
    static boolean checkRoot() {
        Process process = null;
        try {
            process = new ProcessBuilder("su", "-c", "id -u").redirectErrorStream(true).start();
            final Process running = process;
            StringBuilder result = new StringBuilder();
            Thread reader = new Thread(() -> {
                try (BufferedReader buffered = new BufferedReader(new InputStreamReader(
                        running.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = buffered.readLine()) != null) result.append(line.trim());
                } catch (IOException ignored) {
                    // A timed-out root check closes the stream.
                }
            }, "renzo-root-check");
            reader.setDaemon(true);
            reader.start();
            if (!waitForProcess(process, 8000)) {
                process.destroy();
                reader.interrupt();
                return false;
            }
            reader.join(500);
            return process.exitValue() == 0 && "0".contentEquals(result);
        } catch (IOException | InterruptedException | SecurityException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            if (process != null) process.destroy();
            return false;
        }
    }

    static Report scan(List<String> packageNames) throws IOException, InterruptedException {
        Process process = new ProcessBuilder("su", "-c", buildCommand(packageNames))
                .redirectErrorStream(true).start();
        StringBuilder output = new StringBuilder();
        Thread reader = new Thread(() -> {
            try (BufferedReader buffered = new BufferedReader(new InputStreamReader(
                    process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = buffered.readLine()) != null) output.append(line).append('\n');
            } catch (IOException ignored) {
                // The process may close its stream when a scan times out.
            }
        }, "renzo-root-output");
        reader.setDaemon(true);
        reader.start();

        boolean finished;
        try {
            finished = waitForProcess(process, 25000);
        } catch (InterruptedException e) {
            process.destroyForcibly();
            reader.interrupt();
            throw e;
        }
        if (!finished) {
            process.destroyForcibly();
            reader.interrupt();
            return new Report(false, Collections.emptyMap(), Collections.emptyMap(),
                    0, "Root scan timed out after 25 seconds");
        }
        reader.join(1000);
        return parseOutput(output.toString(), process.exitValue());
    }

    private static boolean waitForProcess(Process process, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (true) {
            try {
                process.exitValue();
                return true;
            } catch (IllegalThreadStateException stillRunning) {
                if (System.currentTimeMillis() >= deadline) return false;
                Thread.sleep(50);
            }
        }
    }

    static String buildCommand(List<String> packageNames) {
        StringBuilder safePackages = new StringBuilder();
        if (packageNames != null) {
            for (String pkg : packageNames) {
                if (pkg == null || !PACKAGE_NAME.matcher(pkg).matches()) continue;
                if (safePackages.length() > 0) safePackages.append(' ');
                safePackages.append(pkg);
            }
        }

        StringBuilder sh = new StringBuilder(13000);
        sh.append("if [ \"$(id -u)\" != \"0\" ]; then echo RENZO_ROOT_DENIED; exit 77; fi\n");
        sh.append("echo ").append(ROOT_MARKER).append('\n');
        sh.append("scanned=0\n");
        sh.append("PACKAGES='").append(safePackages).append("'\n");
        sh.append("clean_value() { printf '%s' \"$1\" | tr '\\t\\r\\n|' '    '; }\n");
        sh.append("xml_value() { f=\"$1\"; k=\"$2\"; [ -f \"$f\" ] || return; sed -n \"s/.*name=\\\"$k\\\">\\\\([^<]*\\\\)<.*/\\\\1/p\" \"$f\" 2>/dev/null | head -n 1; }\n");
        sh.append("first_value() { f=\"$1\"; shift; v=''; for k in \"$@\"; do v=$(xml_value \"$f\" \"$k\"); [ -n \"$v\" ] && break; done; printf '%s' \"$v\"; }\n");
        sh.append("grep_key_value() { d=\"$1\"; keys=\"$2\"; [ -d \"$d\" ] || return; pat=\"($keys)[^[:alnum:]]{0,24}[A-Za-z0-9._:-]{8,128}\"; find \"$d\" -maxdepth 4 -type f -size -8M \\( -name '*.xml' -o -name '*.json' -o -name '*.txt' -o -name '*.db' -o -name '*.sqlite' \\) -exec grep -haoE \"$pat\" {} + 2>/dev/null | head -n 1 | sed -E \"s/^($keys)[^[:alnum:]]*//\"; }\n");
        sh.append("for pkg in $PACKAGES; do\n");
        sh.append("  data='/data/data/'\"$pkg\"; user_data='/data/user/0/'\"$pkg\"\n");
        sh.append("  if [ -d \"$data/shared_prefs\" ] || [ -d \"$user_data/shared_prefs\" ]; then scanned=$((scanned+1)); fi\n");

        // AppsFlyer: search every preference XML because SDK versions/wrappers
        // do not all persist the installation ID in appsflyer-data.xml.
        sh.append("  af_found=0; af_id=''; af_cached=''; app_android_id=''; ua=''\\n");
        sh.append("  for prefdir in \"$data/shared_prefs\" \"$user_data/shared_prefs\"; do\\n");
        sh.append("    [ -d \"$prefdir\" ] || continue\\n");
        sh.append("    for af in \"$prefdir\"/*.xml; do\\n");
        sh.append("      [ -f \"$af\" ] || continue\\n");
        sh.append("      case \"$af\" in *appsflyer*) af_found=1 ;; esac\\n");
        sh.append("      [ -n \"$af_id\" ] || af_id=$(first_value \"$af\" AF_INSTALLATION uid appsflyer_id appsFlyerId af_uid)\\n");
        sh.append("      [ -n \"$af_cached\" ] || af_cached=$(first_value \"$af\" androidIdCached android_id_cached)\\n");
        sh.append("      [ -n \"$ua\" ] || ua=$(grep -hoE 'Mozilla/5\\\\.0[^<\\\"]*' \"$af\" 2>/dev/null | head -n 1)\\n");
        sh.append("      [ -n \"$af_id\" ] && af_found=1\\n");
        sh.append("    done\\n");
        sh.append("  done\\n");
        sh.append("  if [ \"$af_found\" = 1 ]; then printf 'RENZO_PROVIDER\\\\t%s\\\\tappsflyer\\\\n' \"$pkg\"; fi\\n");
        sh.append("  if [ -n \"$af_id\" ]; then app_android_id=$(grep \"package=\\\\\\\"$pkg\\\\\\\"\" /data/system/users/0/settings_ssaid.xml 2>/dev/null | sed -n 's/.*value=\\\\\\\"\\\\\\\\([^\\\\\\\"]*\\\\\\\\)\\\\\\\".*/\\\\\\\\1/p' | head -n 1); record=\"$(clean_value \"$af_id\")|$(clean_value \"$af_cached\")|$(clean_value \"$app_android_id\")|$(clean_value \"$ua\")\"; printf 'RENZO_DATA\\\\t%s\\\\tappsflyer\\\\t%s\\\\n' \"$pkg\" \"$record\"; fi\\n");

        // Singular: inspect every XML preference file, not just files named after the SDK.
        sh.append("  singular_found=0; singular_sdid=''; singular_install=''; singular_gaid=''\n");
        sh.append("  for prefdir in \"$data/shared_prefs\" \"$user_data/shared_prefs\"; do\n");
        sh.append("    [ -d \"$prefdir\" ] || continue\n");
        sh.append("    for sf in \"$prefdir\"/*.xml; do\n");
        sh.append("      [ -f \"$sf\" ] || continue\n");
        sh.append("      case \"$sf\" in *singular*|*Singular*) singular_found=1 ;; esac\n");
        sh.append("      [ -n \"$singular_sdid\" ] || singular_sdid=$(first_value \"$sf\" sdid singular-id singular_device_id singularDeviceId singular_sdid)\n");
        sh.append("      [ -n \"$singular_install\" ] || singular_install=$(first_value \"$sf\" install_id singular_install_id singularInstallId installId siid)\n");
        sh.append("      [ -n \"$singular_gaid\" ] || singular_gaid=$(first_value \"$sf\" aifa gaid)\n");
        sh.append("      if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi\n");
        sh.append("    done\n");
        sh.append("  done\n");
        // Some SDK wrappers persist text records outside shared_prefs. Keep the fallback
        // bounded by directory depth and file size so one selected game cannot stall the UI.
        sh.append("  for datadir in \"$data/files\" \"$data/databases\" \"$user_data/files\" \"$user_data/databases\"; do\n");
        sh.append("    if [ -z \"$singular_sdid\" ]; then singular_sdid=$(grep_key_value \"$datadir\" 'sdid|singular-id|singular_device_id|singularDeviceId|singular_sdid'); fi\n");
        sh.append("    if [ -z \"$singular_install\" ]; then singular_install=$(grep_key_value \"$datadir\" 'install_id|singular_install_id|singularInstallId|installId|siid'); fi\n");
        sh.append("  done\n");
        sh.append("  if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi\n");
        sh.append("  if [ \"$singular_found\" = 1 ]; then printf 'RENZO_PROVIDER\\t%s\\tsingular\\n' \"$pkg\"; fi\n");
        sh.append("  if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then record=\"$(clean_value \"$singular_sdid\")|$(clean_value \"$singular_install\")|$(clean_value \"$singular_gaid\")\"; printf 'RENZO_DATA\\t%s\\tsingular\\t%s\\n' \"$pkg\" \"$record\"; fi\n");

        // Adjust: check both known preference filenames and then any 32-char hex token.
        sh.append("  adjust_found=0; adjust_id=''\n");
        sh.append("  for prefdir in \"$data/shared_prefs\" \"$user_data/shared_prefs\"; do\n");
        sh.append("    for afile in \"$prefdir/adjust_preferences.xml\" \"$prefdir/AdjustIoPreferences.xml\"; do\n");
        sh.append("      [ -f \"$afile\" ] || continue; adjust_found=1\n");
        sh.append("      [ -n \"$adjust_id\" ] || adjust_id=$(first_value \"$afile\" gps_adid adid)\n");
        sh.append("      if [ -z \"$adjust_id\" ]; then adjust_id=$(grep -hoE '[0-9A-Fa-f]{32}' \"$afile\" 2>/dev/null | head -n 1); fi\n");
        sh.append("    done\n");
        sh.append("  done\n");
        sh.append("  if [ \"$adjust_found\" = 1 ]; then printf 'RENZO_PROVIDER\\t%s\\tadjust\\n' \"$pkg\"; fi\n");
        sh.append("  if [ -n \"$adjust_id\" ]; then printf 'RENZO_DATA\\t%s\\tadjust\\t%s\\n' \"$pkg\" \"$(clean_value \"$adjust_id\")\"; fi\n");
        sh.append("done\n");
        sh.append("printf 'RENZO_SCANNED\\t%s\\n' \"$scanned\"\n");
        return sh.toString();
    }

    static Report parseOutput(String output, int exitCode) {
        Map<String, Set<String>> providers = new LinkedHashMap<>();
        Map<String, Map<String, String>> records = new LinkedHashMap<>();
        boolean root = false;
        int scanned = 0;
        String diagnostic = "";

        if (output != null) {
            for (String line : output.split("\\r?\\n")) {
                if (ROOT_MARKER.equals(line)) { root = true; continue; }
                if (line.startsWith("RENZO_ROOT_DENIED")) {
                    diagnostic = "Root permission denied";
                    continue;
                }
                String[] fields = line.split("\\t", 4);
                if (fields.length >= 2 && "RENZO_SCANNED".equals(fields[0])) {
                    try { scanned = Integer.parseInt(fields[1]); }
                    catch (NumberFormatException ignored) { scanned = 0; }
                } else if (fields.length >= 3 && "RENZO_PROVIDER".equals(fields[0])
                        && Provider.isSupported(fields[2])) {
                    providers.computeIfAbsent(fields[1], k -> new LinkedHashSet<>()).add(fields[2]);
                } else if (fields.length == 4 && "RENZO_DATA".equals(fields[0])
                        && Provider.isSupported(fields[2]) && !fields[3].isEmpty()) {
                    providers.computeIfAbsent(fields[1], k -> new LinkedHashSet<>()).add(fields[2]);
                    records.computeIfAbsent(fields[1], k -> new LinkedHashMap<>()).put(fields[2], fields[3]);
                }
            }
        }
        if (!root && diagnostic.isEmpty()) {
            diagnostic = exitCode == 0 ? "Root shell did not confirm UID 0" : "Root command failed";
        }
        return new Report(root && exitCode == 0, providers, records, scanned, diagnostic);
    }
}
