package com.renzo.idscanner;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

public final class RootAttributionScannerTest {
    public static void main(String[] args) throws Exception {
        String sample = "RENZO_ROOT_OK\n"
                + "RENZO_PROVIDER\tcom.example.game\tappsflyer\n"
                + "RENZO_DATA\tcom.example.game\tappsflyer\t"
                + "71e61cb2-62e4-41e4-aa61-d7a7fd6a448a|1793978238557-546449225177703739"
                + "|fa8b84cc484bcd0d|Mozilla/5.0 (Linux; Android 13)\n"
                + "RENZO_DEVICE_GAID\t3caf7b4b-e84b-4c2a-911a-26a1fdc192dc\n"
                + "RENZO_PROVIDER\tcom.example.game\tadjust\n"
                + "RENZO_PROVIDER\tcom.example.game\tsingular\n"
                + "RENZO_DATA\tcom.example.game\tsingular\tdevice-sdid-001|install-id-002|gaid-003\n"
                + "RENZO_SCANNED\t1\n";

        RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(sample, 0);
        check(report.rootAvailable, "root marker should be accepted");
        check(report.scannedPackages == 1, "scanned package count should be parsed");
        check("3caf7b4b-e84b-4c2a-911a-26a1fdc192dc".equals(report.deviceGaid),
                "device GAID marker should be parsed independently of the selected app");
        check(report.providersByPackage.get("com.example.game").contains(Provider.APPSFLYER),
                "AppsFlyer presence should be parsed");
        check(report.providersByPackage.get("com.example.game").contains(Provider.ADJUST),
                "Adjust file presence should be parsed");
        check(report.recordsByPackage.get("com.example.game").get(Provider.APPSFLYER)
                        .startsWith("71e61cb2-62e4-41e4-aa61-d7a7fd6a448a|"),
                "AppsFlyer record should preserve the raw four-field payload");
        check(!report.recordsByPackage.get("com.example.game").containsKey(Provider.ADJUST),
                "Adjust presence must not be misreported as an extracted ID");
        check("device-sdid-001|install-id-002|gaid-003".equals(
                        report.recordsByPackage.get("com.example.game").get(Provider.SINGULAR)),
                "Singular SDID, install ID, and optional AIFA should remain separate in storage");

        RootAttributionScanner.Report partial = RootAttributionScanner.parseOutput(
                "RENZO_ROOT_OK\\nRENZO_DATA\\tcom.example.partial\\tsingular\\tpartial-sdid-12345678|partial-install-12345678|\\n",
                124);
        check(partial.rootAvailable
                        && partial.recordsByPackage.containsKey("com.example.partial"),
                "complete records emitted before the shell timeout must be retained");

        RootAttributionScanner.Report denied = RootAttributionScanner.parseOutput(
                "RENZO_ROOT_DENIED\\n", 77);
        check(!denied.rootAvailable, "denied root must not be reported as available");

        String command = RootAttributionScanner.buildCommand(
                Arrays.asList("com.example.game", "com.bad;touch /tmp/owned"));
        check(command.contains("DATA_ROOT='/data/data'") && command.contains("$data/shared_prefs"),
                "scanner must check the primary app shared-preferences path");
        check(command.contains("USER_DATA_ROOT='/data/user/0'") && command.contains("$user_data/shared_prefs"),
                "scanner must check the Android user-zero fallback path");
        check(command.contains("pref-singular-id.xml")
                        && command.contains("singular-pref-session.xml")
                        && command.contains("$data/shared_prefs/\"*.xml")
                        && command.contains("$user_data/shared_prefs/\"*.xml"),
                "Singular scanning must inspect exact preference files and all XML preference fallbacks");
        check(command.contains("AF_INSTALLATION") && command.contains("androidIdCached"),
                "AppsFlyer keys must be checked");
        check(command.contains("appsflyer-data.xml")
                        && command.contains("$data/files/AF_INSTALLATION")
                        && command.contains("$data/no_backup/appsflyer-data.xml"),
                "AppsFlyer primary and fallback paths must be searched");

        check(command.contains("if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi"),
                "a Singular ID found in a generically named XML file must still mark Singular as detected");
        check(command.contains("settings get secure android_id")
                        && command.contains("androidIdCached")
                        && command.contains("settings_ssaid.xml"),
                "AID lookup must prefer per-app SSAID, then cached AID, then secure Android ID");
        check(!command.contains("Chrome/120.0.0.0"),
                "a fabricated User-Agent must not be exported as if it came from the selected app");

        check(command.contains("sdid") && command.contains("singular-id")
                        && command.contains("singular_device_id")
                        && command.contains("singularDeviceId")
                        && command.contains("install_id") && command.contains("singular_install_id")
                        && command.contains("siid") && command.contains("aifa"),
                "all requested Singular SDID/install ID/GAID keys must be checked");
        check(command.contains("-maxdepth 3") && command.contains("-size -1024k")
                        && !command.contains("-size -16M")
                        && command.contains("bounded find")
                        && command.contains("timeout 2"),
                "fallback scans must be depth-limited, small-file bounded, and timeout protected");
        check(command.contains("$data/no_backup/") && command.contains("$user_data/no_backup/"),
                "Singular must inspect XML preferences under both no_backup roots");
        check(command.contains("-iname '*singular*'") && command.contains("-iname '*appsflyer*'")
                        && command.contains("-iname '*adjust*'"),
                "provider-named fallback files may be searched even when they exceed the small-file cutoff");
        check(command.contains("$data/files") && command.contains("$data/databases")
                        && command.contains("$user_data/files") && command.contains("$user_data/databases")
                        && command.contains("grep_key_value"),
                "Singular fallback must grep the files and databases directories for both data roots");
        check(!command.contains("for adjust_file in")
                        && command.contains("RENZO_DEVICE_GAID"),
                "Adjust mode uses the device GAID card and must not scrape arbitrary UUIDs as Adjust IDs");
        check(!command.contains("touch /tmp/owned"),
                "invalid package names must not enter the root shell command");

        try {
            Process shellCheck = new ProcessBuilder("sh", "-n", "-c", command)
                    .redirectErrorStream(true).start();
            int shellExit = shellCheck.waitFor();
            check(shellExit == 0, "generated root shell command must pass sh -n syntax validation");
        } catch (Exception error) {
            throw new AssertionError("generated root shell command syntax check failed", error);
        }

        extractsSyntheticProviderRecords();

        System.out.println("RootAttributionScannerTest: OK");
    }

    private static void extractsSyntheticProviderRecords() throws Exception {
        File root = Files.createTempDirectory("renzo-root-fixture").toFile();
        try {
            String pkg = "com.example.game";
            File dataRoot = new File(root, "data");
            File userRoot = new File(root, "user");
            File gmsRoot = new File(root, "gms");
            File prefs = new File(new File(dataRoot, pkg), "shared_prefs");
            File gmsPrefs = new File(gmsRoot, "shared_prefs");
            if (!prefs.mkdirs() || !gmsPrefs.mkdirs()) {
                throw new AssertionError("could not create fixture preference directories");
            }

            File appsFlyerXml = new File(prefs, "appsflyer-data.xml");
            String appsFlyerValues = "<map>"
                    + "<string name=\"AF_INSTALLATION\">apps-flyer-id-12345678</string>"
                    + "<string name=\"androidIdCached\">1122334455667788</string>"
                    + "</map>";
            Files.write(appsFlyerXml.toPath(), appsFlyerValues.getBytes(StandardCharsets.UTF_8));
            File uaXml = new File(prefs, "webview.xml");
            Files.write(uaXml.toPath(), ("<map><string name=\"ua\">Mozilla/5.0 (Android; Fixture)</string></map>")
                    .getBytes(StandardCharsets.UTF_8));

            File singularIdXml = new File(prefs, "pref-singular-id.xml");
            Files.write(singularIdXml.toPath(), ("<map><string name=\"sdid\">singular-sdid-12345678</string>"
                    + "<string name=\"aifa\">fixture-gaid-123456</string></map>")
                    .getBytes(StandardCharsets.UTF_8));
            File singularSessionXml = new File(prefs, "singular-pref-session.xml");
            Files.write(singularSessionXml.toPath(), ("<map><string name=\"install_id\">singular-install-12345678</string></map>")
                    .getBytes(StandardCharsets.UTF_8));

            File gmsAdid = new File(gmsPrefs, "adid_settings.xml");
            String gaid = "3caf7b4b-e84b-4c2a-911a-26a1fdc192dc";
            Files.write(gmsAdid.toPath(), ("<map><string name=\"adid_key\">" + gaid
                    + "</string></map>").getBytes(StandardCharsets.UTF_8));

            File ssaid = new File(root, "settings_ssaid.xml");
            Files.write(ssaid.toPath(), ("<settings><setting id=\"1\" name=\"android_id\" "
                    + "value=\"0123456789abcdef\" package=\"" + pkg + "\" /></settings>")
                    .getBytes(StandardCharsets.UTF_8));
            File secureSettings = new File(root, "settings_secure.xml");
            Files.write(secureSettings.toPath(), "<settings><setting name=\"android_id\" value=\"abcdef0123456789\" /></settings>"
                    .getBytes(StandardCharsets.UTF_8));

            // Explicit raw-file fallback for AppsFlyer.
            String rawPkg = "com.example.rawapp";
            File rawAf = new File(new File(new File(dataRoot, rawPkg), "files"), "AF_INSTALLATION");
            if (!rawAf.getParentFile().mkdirs()) throw new AssertionError("could not create raw AF fallback directory");
            Files.write(rawAf.toPath(), "apps-flyer-raw-id-87654321\n".getBytes(StandardCharsets.UTF_8));

            // Exact no_backup fallback.
            String backupPkg = "com.example.backup";
            File backupAf = new File(new File(new File(dataRoot, backupPkg), "no_backup"), "appsflyer-data.xml");
            if (!backupAf.getParentFile().mkdirs()) throw new AssertionError("could not create no_backup directory");
            Files.write(backupAf.toPath(), "<map><string name=\"uid\">apps-flyer-backup-id-1234</string></map>"
                    .getBytes(StandardCharsets.UTF_8));

            // Alternative /data/user/0 root and exact Singular preference filenames.
            String singularPkg = "com.example.singular";
            File userPrefs = new File(new File(userRoot, singularPkg), "shared_prefs");
            if (!userPrefs.mkdirs()) throw new AssertionError("could not create user-zero fixture directory");
            Files.write(new File(userPrefs, "pref-singular-id.xml").toPath(),
                    "<map><string name=\"singular-id\">user-root-sdid-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));
            Files.write(new File(userPrefs, "singular_install_id.xml").toPath(),
                    "<map><string name=\"first_install_id\">user-root-install-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));

            // Singular preferences can also be persisted in no_backup XML files.
            String noBackupSingularPkg = "com.example.singularbackup";
            File noBackupSingular = new File(
                    new File(new File(dataRoot, noBackupSingularPkg), "no_backup"),
                    "singular-storage.xml");
            if (!noBackupSingular.getParentFile().mkdirs()) {
                throw new AssertionError("could not create Singular no_backup fixture");
            }
            Files.write(noBackupSingular.toPath(),
                    "<map><string name=\"sdid\">backup-sdid-12345678</string>"
                            .concat("<string name=\"install_id\">backup-install-12345678</string></map>")
                            .getBytes(StandardCharsets.UTF_8));

            // Bounded files/ and provider-named event-queue database fallbacks.
            String deepPkg = "com.example.deep";
            File deepFiles = new File(new File(dataRoot, deepPkg), "files");
            File deepDb = new File(new File(dataRoot, deepPkg), "databases");
            if (!deepFiles.mkdirs() || !deepDb.mkdirs()) throw new AssertionError("could not create deep fallback directories");
            Files.write(new File(deepFiles, "session.txt").toPath(),
                    "sdid=deep-sdid-12345678 install_id=deep-install-12345678".getBytes(StandardCharsets.UTF_8));
            Files.write(new File(deepDb, "singular_events.db").toPath(),
                    "sdid=queued-sdid-12345678 install_id=queued-install-12345678".getBytes(StandardCharsets.UTF_8));

            List<String> packages = Arrays.asList(pkg, rawPkg, backupPkg, singularPkg,
                    noBackupSingularPkg, deepPkg);
            String command = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(), userRoot.getAbsolutePath(),
                    ssaid.getAbsolutePath(), gmsRoot.getAbsolutePath(),
                    secureSettings.getAbsolutePath(), false);
            Process process = new ProcessBuilder("sh", "-c", command)
                    .redirectErrorStream(true).start();
            byte[] bytes = process.getInputStream().readAllBytes();
            int exit = process.waitFor();
            String output = new String(bytes, StandardCharsets.UTF_8);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(output, exit);

            check(report.rootAvailable, "fixture scan should pass without the production UID guard");
            check(report.scannedPackages == 6, "all fixture app data directories should be counted");
            check(gaid.equals(report.deviceGaid), "device GAID should be read from GMS adid_settings.xml");

            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records != null, "main fixture should produce AppsFlyer and Singular records");
            check("apps-flyer-id-12345678".equals(
                    SelectionExport.appsFlyerId(records.get(Provider.APPSFLYER))),
                    "AppsFlyer AF_INSTALLATION should be read from appsflyer-data.xml");
            check("0123456789abcdef".equals(
                    SelectionExport.androidId(records.get(Provider.APPSFLYER))),
                    "AppsFlyer export should prefer selected app SSAID");
            check(SelectionExport.userAgent(records.get(Provider.APPSFLYER))
                            .startsWith("Mozilla/5.0"),
                    "AppsFlyer export should preserve the saved User-Agent");
            check("singular-sdid-12345678".equals(
                    SelectionExport.singularSdid(records.get(Provider.SINGULAR))),
                    "Singular SDID should be read from pref-singular-id.xml");
            check("singular-install-12345678".equals(
                    SelectionExport.singularInstallId(records.get(Provider.SINGULAR))),
                    "Singular Install ID should be read from singular-pref-session.xml");
            check(gaid.equals(report.deviceGaid), "GAID must be independent of the selected app");

            Map<String, String> rawRecords = report.recordsByPackage.get(rawPkg);
            check(rawRecords != null && "apps-flyer-raw-id-87654321".equals(
                    SelectionExport.appsFlyerId(rawRecords.get(Provider.APPSFLYER))),
                    "AppsFlyer raw files/AF_INSTALLATION fallback should be read");
            Map<String, String> backupRecords = report.recordsByPackage.get(backupPkg);
            check(backupRecords != null && "apps-flyer-backup-id-1234".equals(
                    SelectionExport.appsFlyerId(backupRecords.get(Provider.APPSFLYER))),
                    "AppsFlyer no_backup/appsflyer-data.xml fallback should be read");

            Map<String, String> userRecords = report.recordsByPackage.get(singularPkg);
            check(userRecords != null
                            && "user-root-sdid-12345678".equals(SelectionExport.singularSdid(userRecords.get(Provider.SINGULAR)))
                            && "user-root-install-12345678".equals(SelectionExport.singularInstallId(userRecords.get(Provider.SINGULAR))),
                    "Singular identifiers should be read from the /data/user/0 fallback root");

            Map<String, String> noBackupSingularRecords =
                    report.recordsByPackage.get(noBackupSingularPkg);
            check(noBackupSingularRecords != null
                            && "backup-sdid-12345678".equals(SelectionExport.singularSdid(
                                    noBackupSingularRecords.get(Provider.SINGULAR)))
                            && "backup-install-12345678".equals(SelectionExport.singularInstallId(
                                    noBackupSingularRecords.get(Provider.SINGULAR))),
                    "Singular SDID and Install ID should be read from no_backup XML files");

            Map<String, String> deepRecords = report.recordsByPackage.get(deepPkg);
            check(deepRecords != null
                            && "deep-sdid-12345678".equals(SelectionExport.singularSdid(deepRecords.get(Provider.SINGULAR)))
                            && "deep-install-12345678".equals(SelectionExport.singularInstallId(deepRecords.get(Provider.SINGULAR))),
                    "Singular fallback should inspect files/ for SDID and Install ID; shell output: " + output);

            String fastSingularCommand = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(), userRoot.getAbsolutePath(),
                    ssaid.getAbsolutePath(), gmsRoot.getAbsolutePath(),
                    secureSettings.getAbsolutePath(), false, Provider.SINGULAR, false);
            check(!fastSingularCommand.contains("grep_key_value \"$datadir\""),
                    "fast Singular scan must not walk files/no_backup/database fallback trees");
            Process fastSingularProcess = new ProcessBuilder("sh", "-c", fastSingularCommand)
                    .redirectErrorStream(true).start();
            String fastSingularOutput = new String(
                    fastSingularProcess.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            RootAttributionScanner.Report fastSingular = RootAttributionScanner.parseOutput(
                    fastSingularOutput, fastSingularProcess.waitFor());
            Map<String, String> fastMainRecords = fastSingular.recordsByPackage.get(pkg);
            check(fastMainRecords != null
                            && "singular-sdid-12345678".equals(
                                    SelectionExport.singularSdid(fastMainRecords.get(Provider.SINGULAR)))
                            && "singular-install-12345678".equals(
                                    SelectionExport.singularInstallId(fastMainRecords.get(Provider.SINGULAR))),
                    "fast scan must immediately read Singular IDs from exact SharedPreferences files");
            check(!fastSingular.recordsByPackage.containsKey(deepPkg),
                    "fast scan must skip deep fallback files until an ID is missing");

            String appsFlyerOnlyCommand = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(), userRoot.getAbsolutePath(),
                    ssaid.getAbsolutePath(), gmsRoot.getAbsolutePath(),
                    secureSettings.getAbsolutePath(), false, Provider.APPSFLYER);
            Process appsFlyerOnlyProcess = new ProcessBuilder("sh", "-c", appsFlyerOnlyCommand)
                    .redirectErrorStream(true).start();
            String appsFlyerOnlyOutput = new String(
                    appsFlyerOnlyProcess.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            RootAttributionScanner.Report appsFlyerOnly = RootAttributionScanner.parseOutput(
                    appsFlyerOnlyOutput, appsFlyerOnlyProcess.waitFor());
            Map<String, String> appsFlyerOnlyRecords = appsFlyerOnly.recordsByPackage.get(pkg);
            check(appsFlyerOnlyRecords != null
                            && appsFlyerOnlyRecords.containsKey(Provider.APPSFLYER)
                            && !appsFlyerOnlyRecords.containsKey(Provider.SINGULAR),
                    "AppsFlyer selection must not scan or return Singular data");

            String singularOnlyCommand = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(), userRoot.getAbsolutePath(),
                    ssaid.getAbsolutePath(), gmsRoot.getAbsolutePath(),
                    secureSettings.getAbsolutePath(), false, Provider.SINGULAR);
            Process singularOnlyProcess = new ProcessBuilder("sh", "-c", singularOnlyCommand)
                    .redirectErrorStream(true).start();
            String singularOnlyOutput = new String(
                    singularOnlyProcess.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            RootAttributionScanner.Report singularOnly = RootAttributionScanner.parseOutput(
                    singularOnlyOutput, singularOnlyProcess.waitFor());
            Map<String, String> singularOnlyRecords = singularOnly.recordsByPackage.get(pkg);
            check(singularOnlyRecords != null
                            && singularOnlyRecords.containsKey(Provider.SINGULAR)
                            && !singularOnlyRecords.containsKey(Provider.APPSFLYER),
                    "Singular selection must not scan or return AppsFlyer data");

            String gaidOnlyCommand = RootAttributionScanner.buildCommandForPaths(
                    java.util.Collections.emptyList(), dataRoot.getAbsolutePath(),
                    userRoot.getAbsolutePath(), ssaid.getAbsolutePath(),
                    gmsRoot.getAbsolutePath(), secureSettings.getAbsolutePath(),
                    false, Provider.ADJUST);
            Process gaidOnlyProcess = new ProcessBuilder("sh", "-c", gaidOnlyCommand)
                    .redirectErrorStream(true).start();
            String gaidOnlyOutput = new String(
                    gaidOnlyProcess.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            RootAttributionScanner.Report gaidOnly = RootAttributionScanner.parseOutput(
                    gaidOnlyOutput, gaidOnlyProcess.waitFor());
            check(gaid.equals(gaidOnly.deviceGaid) && gaidOnly.recordsByPackage.isEmpty(),
                    "Adjust selection must read only the device GAID and skip app-private provider scans");
        } finally {
            deleteTree(root);
        }
    }

    private static void deleteTree(File file) {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        file.delete();
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
