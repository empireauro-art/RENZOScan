package com.renzo.idscanner;

import java.io.IOException;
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
                + "RENZO_DATA\tcom.example.game\tsingular\tdevice-sdid-001|install-id-002|3caf7b4b-e84b-4c2a-911a-26a1fdc192dc\n"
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
        check("device-sdid-001|install-id-002|3caf7b4b-e84b-4c2a-911a-26a1fdc192dc".equals(
                        report.recordsByPackage.get("com.example.game").get(Provider.SINGULAR)),
                "Singular SDID, install ID, and optional AIFA should remain separate in storage");

        RootAttributionScanner.Report denied = RootAttributionScanner.parseOutput(
                "RENZO_ROOT_DENIED\n", 77);
        check(!denied.rootAvailable, "denied root must not be reported as available");
        RootAttributionScanner.Report zeroGaid = RootAttributionScanner.parseOutput(
                "RENZO_ROOT_OK\nRENZO_DEVICE_GAID\t00000000-0000-0000-0000-000000000000\n", 0);
        check(zeroGaid.deviceGaid == null,
                "zero-placeholder GAID must never be reported as a usable advertising ID");

        RootAttributionScanner.Report partial = RootAttributionScanner.parseOutput(
                "RENZO_ROOT_OK\n"
                        + "RENZO_DATA\tcom.example.game\tsingular\tdevice-sdid-12345678|install-id-12345678|\n",
                0, true);
        check(partial.rootAvailable && partial.timedOut,
                "a timed-out scan with root confirmation must retain partial success");
        check("device-sdid-12345678|install-id-12345678|".equals(
                        partial.recordsByPackage.get("com.example.game").get(Provider.SINGULAR)),
                "complete records emitted before timeout must remain available");
        check(partial.diagnostic.contains("PARTIAL RESULTS PRESERVED"),
                "partial timeout must be clearly diagnosed");
        check(!partial.commandSucceeded,
                "timed out root scripts must not be considered fully completed");

        RootAttributionScanner.Report shellFailedAfterRoot = RootAttributionScanner.parseOutput(
                "RENZO_ROOT_OK\n"
                        + "RENZO_DATA\tcom.example.game\tsingular\tdevice-sdid-12345678|install-id-12345678|\n",
                42);
        check(shellFailedAfterRoot.rootAvailable && !shellFailedAfterRoot.commandSucceeded,
                "UID 0 confirmation must remain separate from a later shell failure");
        check(shellFailedAfterRoot.recordsByPackage.containsKey("com.example.game"),
                "records emitted before a shell syntax/runtime failure must be preserved");
        check(shellFailedAfterRoot.diagnostic.contains("SHELL EXIT 42"),
                "post-root shell failures must expose the non-zero exit status");

        String command = RootAttributionScanner.buildCommand(
                Arrays.asList("com.example.game", "com.bad;touch /tmp/owned"));
        check(command.contains("DATA_ROOT='/data/data'")
                        && command.contains("USER_DATA_ROOT='/data/user/0'")
                        && command.contains("USER_DE_ROOT='/data/user_de/0'"),
                "scanner must use the three direct Android app-data roots");
        check(command.contains("add_app_dir") && command.contains("readlink -f")
                        && command.contains("pwd -P"),
                "aliased /data/data and /data/user/0 paths must be de-duplicated");
        check(command.contains("pref-singular-id.xml")
                        && command.contains("singular-pref-session.xml")
                        && command.contains("singular_install_id.xml")
                        && command.contains("$app_dir/shared_prefs/")
                        && command.contains("$app_dir/no_backup/"),
                "Singular must inspect exact preferences and all shared_prefs/no_backup XML");
        check(command.contains("AF_INSTALLATION") && command.contains("androidIdCached")
                        && command.contains("appsFlyerId") && command.contains("af_uid")
                        && command.contains("$app_dir/files/AF_INSTALLATION"),
                "AppsFlyer direct files and preference keys must be searched");
        check(!command.contains("dumpsys") && !command.contains("sqlite3")
                        && command.contains("-maxdepth 2") && !command.contains("-maxdepth 4"),
                "scanner must avoid dumpsys, SQLite queries and recursive deep searches");
        check(RootAttributionScanner.SCAN_TIMEOUT_MS == 4000L,
                "selected-app Root scan must use the 4-second safety ceiling");
        check(command.indexOf("RENZO_FAST_APPSFLYER_OUTPUT") < command.indexOf("RENZO_DATA")
                        && !command.contains("RENZO_APPSFLYER_FALLBACK")
                        && command.indexOf("RENZO_FAST_SINGULAR_OUTPUT") < command.indexOf("RENZO_SINGULAR_FALLBACK"),
                "AppsFlyer must emit from direct files and only Singular may use conditional fallback");
        check(command.endsWith("exit 0\n"),
                "the root script must terminate explicitly with exit 0");
        String fastAppsFlyerCommand = RootAttributionScanner.buildCommand(
                Arrays.asList("com.example.game"), Provider.APPSFLYER, false);
        check(fastAppsFlyerCommand.contains("RENZO_FAST_APPSFLYER_OUTPUT")
                        && !fastAppsFlyerCommand.contains("find ")
                        && !fastAppsFlyerCommand.contains("grep_key_value()")
                        && !fastAppsFlyerCommand.contains("RENZO_SINGULAR_FALLBACK"),
                "AppsFlyer pre-warm and foreground mode must contain only direct reads");
        String fastSingularCommand = RootAttributionScanner.buildCommand(
                Arrays.asList("com.example.game"), Provider.SINGULAR, false);
        check(fastSingularCommand.contains("RENZO_FAST_SINGULAR_OUTPUT")
                        && !fastSingularCommand.contains("find ")
                        && !fastSingularCommand.contains("grep_key_value()")
                        && !fastSingularCommand.contains("RENZO_SINGULAR_FALLBACK"),
                "temporary Singular mode must use direct SharedPreferences reads only");

        check(command.contains("if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi"),
                "a Singular ID found in a generically named XML file must still mark Singular as detected");
        check(!command.contains("settings get secure android_id")
                        && !command.contains("settings get secure advertising_id")
                        && !command.contains("/data/system/users/*/settings_ssaid.xml")
                        && command.contains("androidIdCached")
                        && command.contains("settings_ssaid.xml"),
                "AID lookup must use per-app SSAID then this app's cached AID, never global Android ID");
        check(!command.contains("Chrome/120.0.0.0"),
                "a fabricated User-Agent must not be exported as if it came from the selected app");

        check(command.contains("sdid") && command.contains("singular-id")
                        && command.contains("singular_device_id")
                        && command.contains("singularDeviceId")
                        && command.contains("singular.sdid")
                        && command.contains("install_id") && command.contains("singular_install_id")
                        && command.contains("singular.install_id")
                        && command.contains("siid") && command.contains("aifa")
                        && command.contains("advertising_id") && command.contains("google_aid"),
                "all requested Singular SDID/install ID/GAID keys must be checked");
        check(!command.contains("custom_user_id"), "custom user ID must never be treated as SDID");
        check(command.contains("grep_singular_device_id") && command.contains("grep_key_value")
                        && !command.contains("sqlite3"),
                "extensionless and database sidecars must use bounded raw-file search");
        check(command.contains("-maxdepth 2") && command.contains("-size -16M"),
                "fallback search must be bounded to depth two and files below 16 MiB");
        check(command.contains("APP_DIRS=")
                        && command.contains("for app_dir in $APP_DIRS")
                        && command.contains("$app_dir/files")
                        && command.contains("$app_dir/databases")
                        && command.contains("$app_dir/no_backup")
                        && command.contains("grep_key_value"),
                "Singular fallback must search files, no_backup and databases only");
        check(!command.contains("USER_DATA_BASE") && !command.contains("USER_DE_BASE")
                        && !command.contains("dumpsys"),
                "scanner must not enumerate extra users or call dumpsys");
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
            File userRoot = new File(new File(root, "user"), "0");
            File userDeRoot = new File(new File(root, "user_de"), "0");
            File gmsRoot = new File(root, "gms");
            File fakeBin = new File(root, "bin");
            if (!fakeBin.mkdirs()) throw new AssertionError("could not create fake command directory");
            File dumpsysScript = new File(fakeBin, "dumpsys");
            Files.write(dumpsysScript.toPath(), ("#!/bin/sh\n"
                    + "if [ \"$2\" = \"com.example.pkgmanager\" ]; then "
                    + "printf 'dataDir=%s/%s\\n' \"$RENZO_TEST_DUMPSYS_ROOT\" \"$2\"; fi\n")
                    .getBytes(StandardCharsets.UTF_8));
            if (!dumpsysScript.setExecutable(true)) throw new AssertionError("could not make dumpsys fixture executable");
            File dumpsysRoot = new File(root, "package_manager_data");
            if (!dumpsysRoot.mkdirs()) throw new AssertionError("could not create dumpsys data root");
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

            // JSON stored inside a generically named SharedPreferences XML string, with XML entities.
            String jsonPrefsPkg = "com.example.jsonprefs";
            File jsonPrefs = new File(new File(dataRoot, jsonPrefsPkg), "shared_prefs");
            if (!jsonPrefs.mkdirs()) throw new AssertionError("could not create JSON preferences");
            Files.write(new File(jsonPrefs, "custom-state.xml").toPath(),
                    "<map><string name=\"sdk_payload\">{&quot;sdid&quot;:&quot;json-pref-sdid-12345678&quot;,&quot;install_id&quot;:&quot;json-pref-install-12345678&quot;}</string></map>"
                            .getBytes(StandardCharsets.UTF_8));

            // A value stored as JSON inside the exact SDID preference itself.
            String nestedPkg = "com.example.nestedjson";
            File nestedPrefs = new File(new File(dataRoot, nestedPkg), "shared_prefs");
            if (!nestedPrefs.mkdirs()) throw new AssertionError("could not create nested JSON preferences");
            Files.write(new File(nestedPrefs, "pref-singular-id.xml").toPath(),
                    "<map><string name=\"sdid\">{&quot;sdid&quot;:&quot;nested-json-sdid-12345678&quot;}</string>"
                            .getBytes(StandardCharsets.UTF_8));
            Files.write(new File(nestedPrefs, "singular-pref-session.xml").toPath(),
                    "<map><long name=\"install_id\" value=\"123456789012345678\" /></map>"
                            .getBytes(StandardCharsets.UTF_8));

            // Numeric XML preferences and extensionless data files are tested with separate packages.
            String typedPkg = "com.example.typedxml";
            File typedPrefs = new File(new File(dataRoot, typedPkg), "shared_prefs");
            if (!typedPrefs.mkdirs()) throw new AssertionError("could not create typed XML preferences");
            Files.write(new File(typedPrefs, "other-sdk.xml").toPath(),
                    "<map><long name=\"sdid\" value=\"typed-xml-sdid-12345678\" /><int name=\"install_id\" value=\"1234567890\" /></map>"
                            .getBytes(StandardCharsets.UTF_8));

            String extensionlessPkg = "com.example.extensionless";
            File extensionless = new File(new File(new File(dataRoot, extensionlessPkg), "files"), "singular_id");
            if (!extensionless.getParentFile().mkdirs()) throw new AssertionError("could not create extensionless fixture");
            Files.write(extensionless.toPath(),
                    "{\"sdid\":\"extensionless-only-sdid-12345678\",\"install_id\":\"extensionless-only-install-12345678\"}"
                            .getBytes(StandardCharsets.UTF_8));

            String noBackupPkg = "com.example.singularbackup";
            File singularBackup = new File(new File(new File(dataRoot, noBackupPkg), "no_backup"), "session_blob");
            if (!singularBackup.getParentFile().mkdirs()) throw new AssertionError("could not create Singular no_backup fixture");
            Files.write(singularBackup.toPath(),
                    "sdid=singular-backup-sdid-12345678 install_id=singular-backup-install-12345678"
                            .getBytes(StandardCharsets.UTF_8));

            String walPkg = "com.example.walonly";
            File wal = new File(new File(new File(dataRoot, walPkg), "databases"), "singular_events.db-wal");
            if (!wal.getParentFile().mkdirs()) throw new AssertionError("could not create WAL fixture");
            Files.write(wal.toPath(),
                    "sdid=wal-only-sdid-12345678 install_id=wal-only-install-12345678"
                            .getBytes(StandardCharsets.UTF_8));

            // Device Encrypted storage path (/data/user_de/0/<package>).
            String userDePkg = "com.example.userde";
            File userDePrefs = new File(new File(userDeRoot, userDePkg), "shared_prefs");
            if (!userDePrefs.mkdirs()) throw new AssertionError("could not create user_de fixture");
            Files.write(new File(userDePrefs, "appsflyer-data.xml").toPath(),
                    "<map><string name=\"AF_INSTALLATION\">user-de-af-id-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));
            Files.write(new File(userDePrefs, "pref-singular-id.xml").toPath(),
                    "<map><string name=\"sdid\">user-de-sdid-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));
            Files.write(new File(userDePrefs, "singular-pref-session.xml").toPath(),
                    "<map><string name=\"install_id\">user-de-install-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));

            // An app installed under another Android user (/data/user/10/<package>).
            String otherUserPkg = "com.example.otheruser";
            File otherUserPrefs = new File(new File(new File(new File(root, "user"), "10"), otherUserPkg), "shared_prefs");
            if (!otherUserPrefs.mkdirs()) throw new AssertionError("could not create alternate-user fixture");
            Files.write(new File(otherUserPrefs, "pref-singular-id.xml").toPath(),
                    "<map><string name=\"singular-id\">other-user-sdid-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));
            Files.write(new File(otherUserPrefs, "singular-pref-session.xml").toPath(),
                    "<map><string name=\"install_id\">other-user-install-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));

            // A package whose authoritative dataDir is supplied only by dumpsys package.
            String dumpsysPkg = "com.example.pkgmanager";
            File dumpsysPrefs = new File(new File(dumpsysRoot, dumpsysPkg), "shared_prefs");
            if (!dumpsysPrefs.mkdirs()) throw new AssertionError("could not create PackageManager dataDir fixture");
            Files.write(new File(dumpsysPrefs, "pref-singular-id.xml").toPath(),
                    "<map><string name=\"sdid\">pkgmanager-sdid-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));
            Files.write(new File(dumpsysPrefs, "singular-pref-session.xml").toPath(),
                    "<map><string name=\"install_id\">pkgmanager-install-12345678</string></map>"
                            .getBytes(StandardCharsets.UTF_8));

            // Bounded files/ and singular* event-queue database fallbacks.
            String deepPkg = "com.example.deep";
            File deepFiles = new File(new File(dataRoot, deepPkg), "files");
            File deepDb = new File(new File(dataRoot, deepPkg), "databases");
            if (!deepFiles.mkdirs() || !deepDb.mkdirs()) throw new AssertionError("could not create deep fallback directories");
            Files.write(new File(deepFiles, "session.txt").toPath(),
                    "sdid=deep-sdid-12345678 install_id=deep-install-12345678".getBytes(StandardCharsets.UTF_8));
            Files.write(new File(deepDb, "singular_events.db").toPath(),
                    "sdid=queued-sdid-12345678 install_id=queued-install-12345678".getBytes(StandardCharsets.UTF_8));
            Files.write(new File(deepFiles, "singular_id").toPath(),
                    "{\"sdid\":\"extensionless-sdid-12345678\",\"install_id\":\"extensionless-install-12345678\"}"
                            .getBytes(StandardCharsets.UTF_8));
            File noBackup = new File(new File(new File(dataRoot, deepPkg), "no_backup"), "session_blob");
            if (!noBackup.getParentFile().mkdirs()) throw new AssertionError("could not create no_backup fixture");
            Files.write(noBackup.toPath(), "singular.sdid=no-backup-sdid-12345678".getBytes(StandardCharsets.UTF_8));

            List<String> packages = Arrays.asList(pkg, rawPkg, backupPkg, singularPkg, deepPkg,
                    jsonPrefsPkg, nestedPkg, typedPkg, extensionlessPkg, noBackupPkg, walPkg,
                    userDePkg, otherUserPkg, dumpsysPkg);
            String command = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(), userRoot.getAbsolutePath(),
                    userDeRoot.getAbsolutePath(), ssaid.getAbsolutePath(), gmsRoot.getAbsolutePath(),
                    secureSettings.getAbsolutePath(), false, "all", true);
            Process process = fixtureShell(command, fakeBin, dumpsysRoot);
            byte[] bytes = process.getInputStream().readAllBytes();
            int exit = process.waitFor();
            String output = new String(bytes, StandardCharsets.UTF_8);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(output, exit);

            check(report.rootAvailable, "fixture scan should pass without the production UID guard");
            check(report.scannedPackages == 12, "all fixture app data directories should be counted");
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

            if (!report.recordsByPackage.containsKey(jsonPrefsPkg)) {
                System.out.println("JSON_PREF_DIAGNOSTIC_OUTPUT: " + output);
            }
            Map<String, String> userDeRecords = report.recordsByPackage.get(userDePkg);
            check(userDeRecords != null
                            && "user-de-af-id-12345678".equals(
                                    SelectionExport.appsFlyerId(userDeRecords.get(Provider.APPSFLYER))),
                    "AppsFlyer must inspect Device Encrypted storage");
            assertSingular(report, userDePkg, "user-de-sdid-12345678", "user-de-install-12345678",
                    "Singular must inspect Device Encrypted storage");

            assertSingular(report, jsonPrefsPkg, "json-pref-sdid-12345678", "json-pref-install-12345678",
                    "JSON stored in a generic XML string must be decoded");
            assertSingular(report, nestedPkg, "nested-json-sdid-12345678", "123456789012345678",
                    "JSON nested inside the SDID string and numeric XML values must be parsed");
            assertSingular(report, typedPkg, "typed-xml-sdid-12345678", "1234567890",
                    "long and int SharedPreferences XML values must be supported");
            assertSingular(report, extensionlessPkg, "extensionless-only-sdid-12345678",
                    "extensionless-only-install-12345678", "extensionless JSON files must be scanned");
            assertSingular(report, noBackupPkg, "singular-backup-sdid-12345678",
                    "singular-backup-install-12345678", "Singular no_backup files must be scanned");
            assertSingular(report, walPkg, "wal-only-sdid-12345678", "wal-only-install-12345678",
                    "SQLite WAL sidecars must be searched even when the base DB is missing");

            Map<String, String> deepRecords = report.recordsByPackage.get(deepPkg);
            check(deepRecords != null
                            && SelectionExport.singularSdid(deepRecords.get(Provider.SINGULAR)) != null
                            && SelectionExport.singularInstallId(deepRecords.get(Provider.SINGULAR)) != null,
                    "Singular fallback should inspect extensionless files, no_backup and database data");

            String fastSingularCommand = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(), userRoot.getAbsolutePath(),
                    ssaid.getAbsolutePath(), gmsRoot.getAbsolutePath(),
                    secureSettings.getAbsolutePath(), false, Provider.SINGULAR, false);
            check(!fastSingularCommand.contains("grep_key_value \"$datadir\""),
                    "fast Singular scan must skip conditional fallback traversal");
            Process fastSingularProcess = fixtureShell(fastSingularCommand, fakeBin, dumpsysRoot);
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
            Process appsFlyerOnlyProcess = fixtureShell(appsFlyerOnlyCommand, fakeBin, dumpsysRoot);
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
            Process singularOnlyProcess = fixtureShell(singularOnlyCommand, fakeBin, dumpsysRoot);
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
            Process gaidOnlyProcess = fixtureShell(gaidOnlyCommand, fakeBin, dumpsysRoot);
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

    private static Process fixtureShell(String command, File fakeBin, File dumpsysRoot)
            throws IOException {
        ProcessBuilder builder = new ProcessBuilder("sh", "-c", command)
                .redirectErrorStream(true);
        Map<String, String> environment = builder.environment();
        String systemPath = environment.get("PATH");
        environment.put("PATH", fakeBin.getAbsolutePath() + File.pathSeparator
                + (systemPath == null ? "" : systemPath));
        environment.put("RENZO_TEST_DUMPSYS_ROOT", dumpsysRoot.getAbsolutePath());
        return builder.start();
    }

    private static void assertSingular(RootAttributionScanner.Report report, String pkg,
                                       String sdid, String installId, String message) {
        Map<String, String> records = report.recordsByPackage.get(pkg);
        check(records != null
                        && sdid.equals(SelectionExport.singularSdid(records.get(Provider.SINGULAR)))
                        && installId.equals(SelectionExport.singularInstallId(records.get(Provider.SINGULAR))),
                message);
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

        String fastAppsFlyerCommand = RootAttributionScanner.buildCommand(
                Collections.singletonList("com.example.game"), Provider.APPSFLYER, false);
        check(fastAppsFlyerCommand.contains("RENZO_FAST_APPSFLYER_OUTPUT")
                        && !fastAppsFlyerCommand.contains("find ")
                        && !fastAppsFlyerCommand.contains("grep_key_value()")
                        && !fastAppsFlyerCommand.contains("RENZO_SINGULAR_FALLBACK"),
                "AppsFlyer background and foreground mode must contain only direct reads");
        String fastSingularCommand = RootAttributionScanner.buildCommand(
                Collections.singletonList("com.example.game"), Provider.SINGULAR, false);
        check(fastSingularCommand.contains("RENZO_FAST_SINGULAR_OUTPUT")
                        && !fastSingularCommand.contains("find ")
                        && !fastSingularCommand.contains("grep_key_value()")
                        && !fastSingularCommand.contains("RENZO_SINGULAR_FALLBACK"),
                "temporary Singular mode must scan only direct SharedPreferences XML");