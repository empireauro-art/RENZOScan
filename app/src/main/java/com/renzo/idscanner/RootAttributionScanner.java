package com.renzo.idscanner;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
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
        final String deviceGaid;
        final boolean timedOut;
        final boolean commandSucceeded;
        Report(boolean rootAvailable, Map<String, Set<String>> providersByPackage,
               Map<String, Map<String, String>> recordsByPackage,
               int scannedPackages, String diagnostic, String deviceGaid,
               boolean timedOut, boolean commandSucceeded) {
            this.rootAvailable = rootAvailable;
            this.providersByPackage = providersByPackage;
            this.recordsByPackage = recordsByPackage;
            this.scannedPackages = scannedPackages;
            this.diagnostic = diagnostic;
            this.deviceGaid = deviceGaid;
            this.timedOut = timedOut;
            this.commandSucceeded = commandSucceeded;
        }
    }
    private RootAttributionScanner() {}
    /** Performs a real UID 0 check rather than relying on the presence of a su binary. */
    static boolean checkRoot() {
        Process process = null;
        try {
            process = new ProcessBuilder("su", "-c", "id -u").redirectErrorStream(false).start();
            final Process running = process;
            StringBuilder result = new StringBuilder();
            Thread reader = new Thread(() -> {
                try (BufferedReader buffered = new BufferedReader(new InputStreamReader(
                        running.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = buffered.readLine()) != null) {
                        if (!line.trim().isEmpty()) result.append(line.trim());
                    }
                } catch (IOException ignored) {
                    // A root manager may close the stream after denial.
                }
            }, "renzo-root-check");
            Thread errorDrainer = new Thread(() -> {
                try (InputStream errors = running.getErrorStream()) {
                    byte[] buffer = new byte[512];
                    while (errors.read(buffer) != -1) { /* Drain stderr without mixing it with UID. */ }
                } catch (IOException ignored) { }
            }, "renzo-root-check-stderr");
            reader.setDaemon(true);
            errorDrainer.setDaemon(true);
            reader.start();
            errorDrainer.start();
            // Root managers may show an approval prompt. Wait for the user's decision;
            // don't reject a valid Root grant because an arbitrary 8-second timer expired.
            process.waitFor();
            reader.join();
            errorDrainer.join();
            return process.exitValue() == 0 && "0".equals(result.toString().trim());
        } catch (IOException | InterruptedException | SecurityException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            if (process != null) process.destroy();
            return false;
        }
    }
    static Report scan(List<String> packageNames) throws IOException, InterruptedException {
        return scan(packageNames, "all", false);
    }
    static Report scan(List<String> packageNames, String onlyProvider)
            throws IOException, InterruptedException {
        return scan(packageNames, onlyProvider, false);
    }
    static Report scan(List<String> packageNames, String onlyProvider, boolean deepScan)
            throws IOException, InterruptedException {
        String script = buildCommand(packageNames, onlyProvider, deepScan);
        // Keep su's -c argument short; stream the complete shell script through stdin.
        RootShellExecutor.Result result = RootShellExecutor.execute(script, 6000L);
        return parseOutput(result.stdout, result.stderr, result.exitCode, result.timedOut);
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
        return buildCommand(packageNames, "all", true);
    }
    static String buildCommand(List<String> packageNames, String onlyProvider) {
        return buildCommand(packageNames, onlyProvider, true);
    }
    static String buildCommand(List<String> packageNames, String onlyProvider, boolean deepScan) {
        return buildCommandForPaths(packageNames, "/data/data", "/data/user/0",
                "/data/system/users/0/settings_ssaid.xml",
                "/data/data/com.google.android.gms",
                "/data/system/users/0/settings_secure.xml", true, onlyProvider, deepScan);
    }
    /** Path-injectable command builder used by CI fixtures; production enforces UID 0. */
    static String buildCommandForPaths(List<String> packageNames, String dataRoot,
                                       String userDataRoot, String ssaidFile,
                                       boolean enforceRoot) {
        return buildCommandForPaths(packageNames, dataRoot, userDataRoot, ssaidFile,
                "/data/data/com.google.android.gms", "/data/system/users/0/settings_secure.xml",
                enforceRoot);
    }
    static String buildCommandForPaths(List<String> packageNames, String dataRoot,
                                       String userDataRoot, String ssaidFile,
                                       String gmsDataRoot, String secureSettingsFile,
                                       boolean enforceRoot) {
        return buildCommandForPaths(packageNames, dataRoot, userDataRoot, ssaidFile,
                gmsDataRoot, secureSettingsFile, enforceRoot, "all");
    }
    static String buildCommandForPaths(List<String> packageNames, String dataRoot,
                                       String userDataRoot, String ssaidFile,
                                       String gmsDataRoot, String secureSettingsFile,
                                       boolean enforceRoot, String onlyProvider) {
        return buildCommandForPaths(packageNames, dataRoot, userDataRoot, ssaidFile,
                gmsDataRoot, secureSettingsFile, enforceRoot, onlyProvider, true);
    }
    static String buildCommandForPaths(List<String> packageNames, String dataRoot,
                                       String userDataRoot, String ssaidFile,
                                       String gmsDataRoot, String secureSettingsFile,
                                       boolean enforceRoot, String onlyProvider, boolean deepScan) {
        return buildCommandForPaths(packageNames, dataRoot, userDataRoot, "/data/user_de/0",
                ssaidFile, gmsDataRoot, secureSettingsFile, enforceRoot, onlyProvider, deepScan);
    }
    static String buildCommandForPaths(List<String> packageNames, String dataRoot,
                                       String userDataRoot, String userDeRoot, String ssaidFile,
                                       String gmsDataRoot, String secureSettingsFile,
                                       boolean enforceRoot, String onlyProvider, boolean deepScan) {
        StringBuilder safePackages = new StringBuilder();
        if (packageNames != null) {
            for (String pkg : packageNames) {
                if (pkg == null || !PACKAGE_NAME.matcher(pkg).matches()) continue;
                if (safePackages.length() > 0) safePackages.append(' ');
                safePackages.append(pkg);
            }
        }
        StringBuilder sh = new StringBuilder(13000);
        if (enforceRoot) {
            sh.append("root_uid=$(id -u 2>&1); if [ \"$root_uid\" != \"0\" ]; then printf 'RENZO_ROOT_DENIED\\t%s\\n' \"$root_uid\"; exit 77; fi\n");
        } else {
            sh.append("true\n");
        }
        sh.append("printf '%s\\n' ").append(shellQuote(ROOT_MARKER)).append('\n');
        sh.append("scanned=0\n");
        sh.append("DATA_ROOT=").append(shellQuote(dataRoot)).append('\n');
        sh.append("USER_DATA_ROOT=").append(shellQuote(userDataRoot)).append('\n');
        sh.append("USER_DATA_BASE=").append(shellQuote(parentPath(userDataRoot))).append('\n');
        sh.append("USER_DE_ROOT=").append(shellQuote(userDeRoot)).append('\n');
        sh.append("USER_DE_BASE=").append(shellQuote(parentPath(userDeRoot))).append('\n');
        sh.append("SSAID_FILE=").append(shellQuote(ssaidFile)).append('\n');
        sh.append("GMS_DATA_ROOT=").append(shellQuote(gmsDataRoot)).append('\n');
        sh.append("SECURE_SETTINGS_FILE=").append(shellQuote(secureSettingsFile)).append('\n');
        sh.append("PACKAGES='").append(safePackages).append("'\n");
        String providerFilter = Provider.isSupported(onlyProvider) ? onlyProvider : "all";
        sh.append("ONLY_PROVIDER='").append(providerFilter).append("'\n");
        sh.append("clean_value() { printf '%s' \"$1\" | tr '\\t\\r\\n|' '    '; }\n");
        sh.append("xml_value() { f=\"$1\"; k=\"$2\"; [ -f \"$f\" ] || return; c=$(tr '\\r\\n' '  ' < \"$f\" 2>/dev/null | sed -e 's/&quot;/\"/g' -e 's/&amp;/\\&/g'); json_pat='\"?'$k'\"?[[:space:]]*:[[:space:]]*\"?[A-Za-z0-9._:-]{8,128}'; v=$(printf '%s' \"$c\" | sed -nE \"s/.*<(string|long|int|float|boolean)[^>]*name=[\\\"']$k[\\\"'][^>]*>([^<]*)<.*/\\\\2/p\" | head -n 1); [ -n \"$v\" ] || v=$(printf '%s' \"$c\" | sed -nE \"s/.*<(long|int|float|boolean)[^>]*name=[\\\"']$k[\\\"'][^>]*value=[\\\"']([^\\\"']*)[\\\"'][^>]*\\\\/>.*/\\\\2/p\" | head -n 1); if [ -n \"$v\" ]; then embedded=$(printf '%s' \"$v\" | grep -aoE \"$json_pat\" | head -n 1 | sed -E 's/^[^:]*:[[:space:]]*\"?//'); [ -n \"$embedded\" ] && v=$embedded; fi; [ -n \"$v\" ] || v=$(printf '%s' \"$c\" | grep -aoE \"$json_pat\" | head -n 1 | sed -E 's/^[^:]*:[[:space:]]*\"?//'); printf '%s' \"$v\"; }\n");
        sh.append("first_value() { f=\"$1\"; shift; v=''; for k in \"$@\"; do v=$(xml_value \"$f\" \"$k\"); [ -n \"$v\" ] && break; done; printf '%s' \"$v\"; }\n");
        sh.append("file_value() { f=\"$1\"; [ -f \"$f\" ] || return; tr -d '\\r\n' < \"$f\" | head -c 256; }\n");
        sh.append("read_ua_dir() { d=\"$1\"; [ -d \"$d\" ] || return; find \"$d\" -maxdepth 4 -type f -size -16M -exec grep -ahoE 'Mozilla/5\\.0[^<\"]*' {} + 2>/dev/null | head -n 1; }\n");
        sh.append("grep_key_value() { d=\"$1\"; keys=\"$2\"; [ -d \"$d\" ] || return; pat=\"(\\\"?($keys)\\\"?|name=[\\\"']?($keys)[\\\"']?)[[:space:]]*[=:>][[:space:]]*[\\\"']?[A-Za-z0-9._:-]{8,128}\"; find \"$d\" -maxdepth 4 -type f -size -16M -exec grep -ahoE \"$pat\" {} + 2>/dev/null | head -n 1 | sed -E \"s/^(\\\"?($keys)\\\"?|name=[\\\"']?($keys)[\\\"']?)[[:space:]]*[=:>][[:space:]]*[\\\"']?//\"; }\n");
        sh.append("sqlite_column_value() { db=\"$1\"; keys=\"$2\"; command -v sqlite3 >/dev/null 2>&1 || return; [ -f \"$db\" ] || return; tables=$(sqlite3 \"$db\" \"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';\" 2>/dev/null); for table in $tables; do printf '%s' \"$table\" | grep -qE '^[A-Za-z0-9_]+$' || continue; cols=$(sqlite3 \"$db\" \"PRAGMA table_info(\\\"$table\\\");\" 2>/dev/null | cut -d '|' -f 2); for col in $cols; do printf '%s' \"$col\" | grep -qE '^[A-Za-z0-9_]+$' || continue; lower=$(printf '%s' \"$col\" | tr '[:upper:]' '[:lower:]'); case \"|$keys|\" in *\"|$lower|\"*) ;; *) continue ;; esac; if [ \"$lower\" = 'device_id' ]; then case \"$db/$table\" in *singular*|*Singular*|*session*|*Session*) ;; *) continue ;; esac; fi; value=$(sqlite3 \"$db\" \"SELECT CAST(\\\"$col\\\" AS TEXT) FROM \\\"$table\\\" WHERE \\\"$col\\\" IS NOT NULL AND CAST(\\\"$col\\\" AS TEXT) != '' LIMIT 1;\" 2>/dev/null | head -n 1); [ -n \"$value\" ] && { printf '%s' \"$value\"; return; }; done; done; }\n");
        sh.append("grep_singular_device_id() { d=\"$1\"; [ -d \"$d\" ] || return; pat='(device_id)[[:space:]]*[=:>][[:space:]]*\"?[A-Za-z0-9._:-]{8,128}'; find \"$d\" -maxdepth 4 -type f -iname '*singular*' -size -16M -exec grep -ahoE \"$pat\" {} + 2>/dev/null | head -n 1 | sed -E 's/^[^:=>]*[=:>][[:space:]]*\"?//'; }\n");
        sh.append("device_gaid=$(first_value \"$GMS_DATA_ROOT/shared_prefs/adid_settings.xml\" adid_key advertising_id)\n");
        sh.append("if [ -z \"$device_gaid\" ]; then device_gaid=$(first_value \"$USER_DATA_ROOT/com.google.android.gms/shared_prefs/adid_settings.xml\" adid_key advertising_id); fi\n");
        sh.append("if [ -z \"$device_gaid\" ]; then device_gaid=$(settings get secure advertising_id 2>/dev/null | tr -d '\\r\\n'); fi\n");
        sh.append("if printf '%s' \"$device_gaid\" | grep -qE '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'; then printf 'RENZO_DEVICE_GAID\\t%s\\n' \"$(clean_value \"$device_gaid\")\"; fi\n");
        sh.append("for pkg in $PACKAGES; do\n");
        sh.append("  data=\"$DATA_ROOT/$pkg\"; user_data=\"$USER_DATA_ROOT/$pkg\"; user_de=\"$USER_DE_ROOT/$pkg\"\n");
        sh.append("  extra_user_dirs=''; for candidate in \"$USER_DATA_BASE\"/*/\"$pkg\" \"$USER_DE_BASE\"/*/\"$pkg\"; do [ -d \"$candidate\" ] || continue; extra_user_dirs=\"$extra_user_dirs $candidate\"; done\n");
        sh.append("  dumpsys_dir=''; if [ ! -d \"$data\" ] && [ ! -d \"$user_data\" ] && [ ! -d \"$user_de\" ] && [ -z \"$extra_user_dirs\" ]; then dumpsys_dir=$(dumpsys package \"$pkg\" 2>/dev/null | sed -n 's/.*dataDir=//p' | head -n 1); fi; [ -d \"$dumpsys_dir\" ] || dumpsys_dir=''\n");
        sh.append("  APP_DIRS=\"$data $user_data $user_de $extra_user_dirs $dumpsys_dir\"\n");
        sh.append("  external_files=\"/sdcard/Android/data/$pkg/files /storage/emulated/0/Android/data/$pkg/files\"\n");
        sh.append("  app_dirs_found=0; for app_dir in $APP_DIRS; do [ -d \"$app_dir\" ] && app_dirs_found=1; done; for ext_dir in $external_files; do [ -d \"$ext_dir\" ] && app_dirs_found=1; done; [ \"$app_dirs_found\" = 1 ] && scanned=$((scanned+1))\n");
        sh.append("if [ \"$ONLY_PROVIDER\" = 'all' ] || [ \"$ONLY_PROVIDER\" = 'appsflyer' ]; then\n");
        // AppsFlyer: exact XML paths, raw AF_INSTALLATION files, and requested fallbacks.
        sh.append("  af_found=0; af_id=''; af_cached=''; app_android_id=''; ua=''\n");
        sh.append("  for af in \"$data/shared_prefs/appsflyer-data.xml\" \"$user_data/shared_prefs/appsflyer-data.xml\" \"$data/no_backup/appsflyer-data.xml\" \"$user_data/no_backup/appsflyer-data.xml\" \"$data/shared_prefs/\"*.xml \"$user_data/shared_prefs/\"*.xml \"$data/no_backup/\"*.xml \"$user_data/no_backup/\"*.xml; do\n");
        sh.append("    [ -f \"$af\" ] || continue\n");
        sh.append("    case \"$af\" in *appsflyer*|*AppsFlyer*) af_found=1 ;; esac\n");
        sh.append("    [ -n \"$af_id\" ] || af_id=$(first_value \"$af\" AF_INSTALLATION uid appsflyer_id)\n");
        sh.append("    [ -n \"$af_cached\" ] || af_cached=$(first_value \"$af\" androidIdCached android_id_cached)\n");
        sh.append("    [ -n \"$ua\" ] || ua=$(grep -ahoE 'Mozilla/5\\.0[^<\"]*' \"$af\" 2>/dev/null | head -n 1)\n");
        sh.append("    [ -n \"$af_id\" ] && af_found=1\n");
        sh.append("  done\n");
        sh.append("  for app_dir in \"$user_de\" $extra_user_dirs \"$dumpsys_dir\"; do [ -d \"$app_dir\" ] || continue;\n");
        sh.append("    for af in \"$app_dir/shared_prefs/\"*.xml \"$app_dir/no_backup/\"*.xml; do [ -f \"$af\" ] || continue;\n");
        sh.append("      case \"$af\" in *appsflyer*|*AppsFlyer*|*AF_*) af_found=1 ;; esac;\n");
        sh.append("      [ -n \"$af_id\" ] || af_id=$(first_value \"$af\" AF_INSTALLATION uid appsflyer_id appsFlyerId af_id af_uid);\n");
        sh.append("      [ -n \"$af_cached\" ] || af_cached=$(first_value \"$af\" androidIdCached android_id_cached);\n");
        sh.append("      [ -n \"$ua\" ] || ua=$(grep -ahoE 'Mozilla/5\\.0[^<\"]*' \"$af\" 2>/dev/null | head -n 1);\n");
        sh.append("    done;\n");
        sh.append("    [ -n \"$af_id\" ] || af_id=$(file_value \"$app_dir/files/AF_INSTALLATION\");\n");
        sh.append("    [ -n \"$af_id\" ] || af_id=$(file_value \"$app_dir/no_backup/AF_INSTALLATION\");\n");
        sh.append("    [ -n \"$af_id\" ] || af_id=$(grep_key_value \"$app_dir/files\" 'AF_INSTALLATION|appsflyer_id|appsFlyerId|af_id|af_uid|uid');\n");
        sh.append("    [ -n \"$af_id\" ] || af_id=$(grep_key_value \"$app_dir/databases\" 'AF_INSTALLATION|appsflyer_id|appsFlyerId|af_id|af_uid|uid');\n");
        sh.append("  done;\n");
        sh.append("  for ext_dir in $external_files; do [ -d \"$ext_dir\" ] || continue; [ -n \"$af_id\" ] || af_id=$(file_value \"$ext_dir/AF_INSTALLATION\"); [ -n \"$af_id\" ] || af_id=$(grep_key_value \"$ext_dir\" 'AF_INSTALLATION|appsflyer_id|appsFlyerId|af_id|af_uid|uid'); done\n");
        sh.append("  if [ -z \"$af_id\" ]; then af_id=$(file_value \"$data/files/AF_INSTALLATION\"); fi\n");
        sh.append("  if [ -z \"$af_id\" ]; then af_id=$(file_value \"$user_data/files/AF_INSTALLATION\"); fi\n");
        sh.append("  if [ -n \"$af_id\" ]; then af_found=1; fi\n");
        // Only collect AID and WebView fingerprint after an AppsFlyer ID is actually found.
        sh.append("  if [ \"$af_found\" = 1 ] || [ -n \"$af_id\" ]; then printf 'RENZO_PROVIDER\\t%s\\tappsflyer\\n' \"$pkg\"; fi\n");
        sh.append("  if [ -n \"$af_id\" ]; then\n");
        // FULL EXPORT AID: only this app's SSAID or its own androidIdCached value.
        sh.append("    for ssaid_path in \"$SSAID_FILE\" /data/system/users/*/settings_ssaid.xml; do [ -f \"$ssaid_path\" ] || continue; app_android_id=$(grep -F \"package=\\\"$pkg\\\"\" \"$ssaid_path\" 2>/dev/null | sed -n 's/.*value=\\\"\\([^\"]*\\)\\\".*/\\1/p' | head -n 1); [ -n \"$app_android_id\" ] && break; done\n");
        sh.append("    [ -n \"$app_android_id\" ] || app_android_id=$(clean_value \"$af_cached\")\n");
        // WebView/cache traversal and dumpsys are reserved for the fallback pass.
        // Emit the direct AppsFlyer result before slow fallback traversal so timeouts retain it.
        sh.append("    if [ -n \"$af_id\" ]; then record=\"$(clean_value \"$af_id\")|$(clean_value \"$af_cached\")|$(clean_value \"$app_android_id\")|$(clean_value \"$ua\")\"; printf 'RENZO_DATA\\t%s\\tappsflyer\\t%s\\n' \"$pkg\" \"$record\"; fi\n");
        if (deepScan) {
            sh.append("    for app_dir in $APP_DIRS; do [ -n \"$ua\" ] || ua=$(read_ua_dir \"$app_dir/app_webview\"); [ -n \"$ua\" ] || ua=$(read_ua_dir \"$app_dir/cache\"); done\n");
        }
        sh.append("    record=\"$(clean_value \"$af_id\")|$(clean_value \"$af_cached\")|$(clean_value \"$app_android_id\")|$(clean_value \"$ua\")\"; printf 'RENZO_DATA\\t%s\\tappsflyer\\t%s\\n' \"$pkg\" \"$record\"\n");
        sh.append("  fi\n");
        sh.append("fi\n");
        sh.append("if [ \"$ONLY_PROVIDER\" = 'all' ] || [ \"$ONLY_PROVIDER\" = 'singular' ]; then\n");
        // Singular: exact preference filenames first, then all preference XMLs and fallback stores.
        sh.append("  singular_found=0; singular_sdid=''; singular_install=''; singular_gaid=''\n");
        sh.append("  for sf in \"$data/shared_prefs/pref-singular-id.xml\" \"$data/shared_prefs/singular-pref-session.xml\" \"$data/shared_prefs/singular_install_id.xml\" \"$user_data/shared_prefs/pref-singular-id.xml\" \"$user_data/shared_prefs/singular-pref-session.xml\" \"$user_data/shared_prefs/singular_install_id.xml\" \"$data/shared_prefs/\"*.xml \"$user_data/shared_prefs/\"*.xml; do\n");
        sh.append("    [ -f \"$sf\" ] || continue\n");
        sh.append("    case \"$sf\" in *singular*|*Singular*) singular_found=1 ;; esac\n");
        sh.append("    [ -n \"$singular_sdid\" ] || singular_sdid=$(first_value \"$sf\" sdid singular-id singular_device_id singularDeviceId singular_sdid singular.sdid)\n");
        sh.append("    case \"$sf\" in *singular*|*Singular*) [ -n \"$singular_sdid\" ] || singular_sdid=$(first_value \"$sf\" device_id);; esac\n");
        sh.append("    [ -n \"$singular_install\" ] || singular_install=$(first_value \"$sf\" install_id singular_install_id singularInstallId installId siid first_install_id singular.install_id)\n");
        sh.append("    [ -n \"$singular_gaid\" ] || singular_gaid=$(first_value \"$sf\" aifa gaid advertising_id google_aid)\n");
        sh.append("    if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi\n");
        sh.append("  done\n");
        sh.append("  for app_dir in \"$user_de\" $extra_user_dirs \"$dumpsys_dir\"; do [ -d \"$app_dir\" ] || continue;\n");
        sh.append("    for sf in \"$app_dir/shared_prefs/pref-singular-id.xml\" \"$app_dir/shared_prefs/singular-pref-session.xml\" \"$app_dir/shared_prefs/singular_install_id.xml\" \"$app_dir/shared_prefs/\"*.xml \"$app_dir/no_backup/\"*.xml; do [ -f \"$sf\" ] || continue;\n");
        sh.append("      case \"$sf\" in *singular*|*Singular*) singular_found=1 ;; esac;\n");
        sh.append("      [ -n \"$singular_sdid\" ] || singular_sdid=$(first_value \"$sf\" sdid singular-id singular_device_id singularDeviceId singular_sdid singular.sdid);\n");
        sh.append("      case \"$sf\" in *singular*|*Singular*) [ -n \"$singular_sdid\" ] || singular_sdid=$(first_value \"$sf\" device_id);; esac;\n");
        sh.append("      [ -n \"$singular_install\" ] || singular_install=$(first_value \"$sf\" install_id singular_install_id singularInstallId installId siid first_install_id singular.install_id);\n");
        sh.append("      [ -n \"$singular_gaid\" ] || singular_gaid=$(first_value \"$sf\" aifa gaid advertising_id google_aid);\n");
        sh.append("      if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi;\n");
        sh.append("    done;\n");
        sh.append("  done;\n");
        // Emit direct SharedPreferences IDs before searching files and databases.
        sh.append("    if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ]; then printf 'RENZO_PROVIDER\\t%s\\tsingular\\n' \"$pkg\"; record=\"$(clean_value \"$singular_sdid\")|$(clean_value \"$singular_install\")|$(clean_value \"$singular_gaid\")\"; printf 'RENZO_DATA\\t%s\\tsingular\\t%s\\n' \"$pkg\" \"$record\"; fi\n");
        if (deepScan) {
        // Deep scan every bounded app-private file, including extensionless queues and SQLite sidecars.
        sh.append("  for app_dir in $APP_DIRS; do\n");
        sh.append("    for datadir in \"$app_dir/files\" \"$app_dir/no_backup\" \"$app_dir/cache\"; do\n");
        sh.append("    if [ -z \"$singular_sdid\" ]; then singular_sdid=$(grep_key_value \"$datadir\" 'sdid|singular-id|singular_device_id|singularDeviceId|singular_sdid|singular\\.sdid'); fi\n");
        sh.append("    if [ -z \"$singular_install\" ]; then singular_install=$(grep_key_value \"$datadir\" 'install_id|singular_install_id|singularInstallId|installId|siid|first_install_id|singular\\.install_id'); fi\n");
        sh.append("    if [ -z \"$singular_sdid\" ]; then singular_sdid=$(grep_singular_device_id \"$datadir\"); fi\n");
        sh.append("  done\n");
        sh.append("  done\n");
        sh.append("  for app_dir in $APP_DIRS; do dbdir=\"$app_dir/databases\"; [ -d \"$dbdir\" ] || continue\n");
        sh.append("    if command -v sqlite3 >/dev/null 2>&1; then\n");
        sh.append("      for db in \"$dbdir\"/*.db \"$dbdir\"/*.sqlite \"$dbdir\"/*.sqlite3; do\n");
        sh.append("        [ -f \"$db\" ] || continue\n");
        sh.append("        if [ -z \"$singular_sdid\" ]; then singular_sdid=$(sqlite_column_value \"$db\" 'sdid|singular-id|singular_device_id|singulardeviceid|singular_sdid|singular.sdid|device_id'); fi\n");
        sh.append("        if [ -z \"$singular_install\" ]; then singular_install=$(sqlite_column_value \"$db\" 'install_id|singular_install_id|singularinstallid|installid|siid|first_install_id|singular.install_id'); fi\n");
        sh.append("        if [ -z \"$singular_gaid\" ]; then singular_gaid=$(sqlite_column_value \"$db\" 'aifa|gaid|advertising_id|google_aid'); fi\n");
        sh.append("        if [ -z \"$singular_sdid\" ]; then singular_sdid=$(sqlite3 \"$db\" \".dump\" 2>/dev/null | grep -aoE '(\"?(sdid|singular-id|singular_device_id|singularDeviceId|singular_sdid|singular\\.sdid)\"?)[[:space:]]*[=:>][[:space:]]*\"?[A-Za-z0-9._:-]{8,128}' | head -n 1 | sed -E 's/^[^:=>]*[=:>][[:space:]]*\"?//'); fi\n");
        sh.append("        if [ -z \"$singular_install\" ]; then singular_install=$(sqlite3 \"$db\" \".dump\" 2>/dev/null | grep -aoE '(\"?(install_id|singular_install_id|singularInstallId|installId|siid|first_install_id|singular\\.install_id)\"?)[[:space:]]*[=:>][[:space:]]*\"?[A-Za-z0-9._:-]{8,128}' | head -n 1 | sed -E 's/^[^:=>]*[=:>][[:space:]]*\"?//'); fi\n");
        sh.append("      done\n");
        sh.append("    fi\n");
        // Binary-safe fallback also searches -wal and -journal sidecars.
        sh.append("    if [ -z \"$singular_sdid\" ]; then singular_sdid=$(grep_key_value \"$dbdir\" 'sdid|singular-id|singular_device_id|singularDeviceId|singular_sdid|singular\\.sdid'); fi\n");
        sh.append("    if [ -z \"$singular_install\" ]; then singular_install=$(grep_key_value \"$dbdir\" 'install_id|singular_install_id|singularInstallId|installId|siid|first_install_id|singular\\.install_id'); fi\n");
        sh.append("    if [ -z \"$singular_sdid\" ]; then singular_sdid=$(grep_singular_device_id \"$dbdir\"); fi\n");
        sh.append("  done\n");
        }
        sh.append("  if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi\n");
        sh.append("  if [ \"$singular_found\" = 1 ]; then printf 'RENZO_PROVIDER\\t%s\\tsingular\\n' \"$pkg\"; fi\n");
        sh.append("  if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then record=\"$(clean_value \"$singular_sdid\")|$(clean_value \"$singular_install\")|$(clean_value \"$singular_gaid\")\"; printf 'RENZO_DATA\\t%s\\tsingular\\t%s\\n' \"$pkg\" \"$record\"; fi\n");
        sh.append("fi\n");
        sh.append("done\n");
        sh.append("printf 'RENZO_SCANNED\\t%s\\n' \"$scanned\"\n");
        return sh.toString();
    }
    private static String parentPath(String value) {
        if (value == null || value.isEmpty()) return "/";
        int slash = value.lastIndexOf('/');
        return slash <= 0 ? "/" : value.substring(0, slash);
    }
    private static String shellQuote(String value) {
        String safe = value == null ? "" : value;
        return "'" + safe.replace("'", "'\"'\"'") + "'";
    }
    static Report parseOutput(String output, int exitCode) {
        return parseOutput(output, "", exitCode, false);
    }
    static Report parseOutput(String output, int exitCode, boolean timedOut) {
        return parseOutput(output, "", exitCode, timedOut);
    }
    static Report parseOutput(String output, String stderr, int exitCode, boolean timedOut) {
        Map<String, Set<String>> providers = new LinkedHashMap<>();
        Map<String, Map<String, String>> records = new LinkedHashMap<>();
        boolean root = false;
        int scanned = 0;
        String diagnostic = "";
        String deviceGaid = null;
        if (output != null) {
            for (String line : output.split("\\r?\\n")) {
                if (ROOT_MARKER.equals(line)) { root = true; continue; }
                if (line.startsWith("RENZO_ROOT_DENIED")) {
                    diagnostic = "Root permission denied";
                    continue;
                }
                if (line.startsWith("RENZO_DEVICE_GAID\t")) {
                    String[] gaidFields = line.split("\t", 2);
                    if (gaidFields.length == 2
                            && SingularValueValidator.isValidGaid(gaidFields[1])) {
                        deviceGaid = gaidFields[1];
                    }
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
                    String record = fields[3];
                    if (Provider.SINGULAR.equals(fields[2])) {
                        String[] parts = record.split("\\|", -1);
                        if (parts.length >= 2) {
                            String sdid = SingularValueValidator.isValidIdentifier(parts[0]) ? parts[0] : "";
                            String installId = SingularValueValidator.isValidIdentifier(parts[1]) ? parts[1] : "";
                            String aifa = parts.length >= 3 && SingularValueValidator.isValidGaid(parts[2])
                                    ? parts[2] : "";
                            if (!sdid.isEmpty() || !installId.isEmpty()) {
                                record = sdid + "|" + installId + "|" + aifa;
                                providers.computeIfAbsent(fields[1], k -> new LinkedHashSet<>()).add(fields[2]);
                                records.computeIfAbsent(fields[1], k -> new LinkedHashMap<>()).put(fields[2], record);
                            }
                        }
                    } else {
                        providers.computeIfAbsent(fields[1], k -> new LinkedHashSet<>()).add(fields[2]);
                        records.computeIfAbsent(fields[1], k -> new LinkedHashMap<>()).put(fields[2], record);
                    }
                }
            }
        }
        if (timedOut && root) {
            diagnostic = "ROOT SCAN TIME LIMIT • PARTIAL RESULTS PRESERVED";
        } else if (timedOut) {
            diagnostic = "ROOT SHELL TIMED OUT BEFORE UID 0 CONFIRMATION" + diagnosticSuffix(stderr);
        } else if (!root && diagnostic.isEmpty()) {
            diagnostic = stderr != null && !stderr.trim().isEmpty()
                    ? "ROOT SHELL STARTUP ERROR" + diagnosticSuffix(stderr)
                    : (exitCode == 0 ? "ROOT SHELL EXITED WITHOUT UID 0 CONFIRMATION"
                    : "ROOT COMMAND FAILED (EXIT " + exitCode + ")");
        }
        if (root && !timedOut && exitCode != 0 && diagnostic.isEmpty()) {
            diagnostic = "ROOT UID 0 CONFIRMED • SCAN SHELL EXIT " + exitCode;
        }
        return new Report(root, providers, records, scanned, diagnostic, deviceGaid,
                timedOut, !timedOut && exitCode == 0);
    }
    private static String diagnosticSuffix(String stderr) {
        if (stderr == null || stderr.trim().isEmpty()) return "";
        String cleaned = stderr.replaceAll("[\\r\\n\\t]+", " ").trim();
        if (cleaned.length() > 260) cleaned = cleaned.substring(0, 260);
        return " • " + cleaned;
    }
}