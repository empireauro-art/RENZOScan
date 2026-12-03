package com.renzo.idscanner;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Map;

public final class RootAttributionScannerTest {
    public static void main(String[] args) throws Exception {
        String sample = "RENZO_ROOT_OK\n"
                + "RENZO_PROVIDER\tcom.example.game\tappsflyer\n"
                + "RENZO_DATA\tcom.example.game\tappsflyer\t"
                + "71e61cb2-62e4-41e4-aa61-d7a7fd6a448a|1793978238557-546449225177703739"
                + "|fa8b84cc484bcd0d|Mozilla/5.0 (Linux; Android 13)\n"
                + "RENZO_PROVIDER\tcom.example.game\tadjust\n"
                + "RENZO_PROVIDER\tcom.example.game\tsingular\n"
                + "RENZO_DATA\tcom.example.game\tsingular\tdevice-sdid-001|install-id-002|gaid-003\n"
                + "RENZO_SCANNED\t1\n";

        RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(sample, 0);
        check(report.rootAvailable, "root marker should be accepted");
        check(report.scannedPackages == 1, "scanned package count should be parsed");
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

        RootAttributionScanner.Report denied = RootAttributionScanner.parseOutput(
                "RENZO_ROOT_DENIED\n", 77);
        check(!denied.rootAvailable, "denied root must not be reported as available");

        String command = RootAttributionScanner.buildCommand(
                Arrays.asList("com.example.game", "com.bad;touch /tmp/owned"));
        check(command.contains("DATA_ROOT='/data/data'") && command.contains("$data/shared_prefs"),
                "scanner must check the primary app shared-preferences path");
        check(command.contains("USER_DATA_ROOT='/data/user/0'") && command.contains("$user_data/shared_prefs"),
                "scanner must check the Android user-zero fallback path");
        check(command.contains("\"$prefdir\"/*.xml"),
                "Singular scanning must inspect every XML preference file");
        check(command.contains("AF_INSTALLATION") && command.contains("androidIdCached"),
                "AppsFlyer keys must be checked");
        check(command.contains("for af in \"$prefdir\"/*.xml"),
                "AppsFlyer identifiers must be searched across preference XML files, not one hard-coded filename");

        check(command.contains("if [ -n \"$singular_sdid\" ] || [ -n \"$singular_install\" ] || [ -n \"$singular_gaid\" ]; then singular_found=1; fi"),
                "a Singular ID found in a generically named XML file must still mark Singular as detected");
        check(!command.contains("settings get secure android_id"),
                "a device-wide Android ID must not be substituted for the selected app's per-app SSAID");
        check(!command.contains("Chrome/120.0.0.0"),
                "a fabricated User-Agent must not be exported as if it came from the selected app");

        check(command.contains("sdid") && command.contains("singular-id")
                        && command.contains("singular_device_id")
                        && command.contains("singularDeviceId")
                        && command.contains("install_id") && command.contains("singular_install_id")
                        && command.contains("siid") && command.contains("aifa"),
                "all requested Singular SDID/install ID/GAID keys must be checked");
        check(command.contains("-maxdepth 4") && command.contains("-size -8M"),
                "Singular fallback scan must be bounded for responsiveness");
        check(command.contains("$data/files") && command.contains("$data/databases")
                        && command.contains("$user_data/files") && command.contains("$user_data/databases")
                        && command.contains("grep_key_value"),
                "Singular fallback must grep the files and databases directories for both data roots");
        check(command.contains("for adjust_file in \"$prefdir\"/*.xml")
                        && command.contains("gps_adid") && command.contains("adjust_adid")
                        && command.contains("[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
                        && command.contains("[0-9A-Fa-f]{32}"),
                "Adjust must scan all preference XML files and accept UUID or 32-character IDs");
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
            File prefs = new File(new File(dataRoot, pkg), "shared_prefs");
            if (!prefs.mkdirs()) throw new AssertionError("could not create fixture preference directory");
            File xml = new File(prefs, "any-sdk-preferences.xml");
            String values = "<map>"
                    + "<string name=\"uid\">apps-flyer-id-12345678</string>"
                    + "<string name=\"androidIdCached\">1122334455667788</string>"
                    + "<string name=\"userAgent\">Mozilla/5.0 (Android; Fixture)</string>"
                    + "<string name=\"sdid\">singular-sdid-12345678</string>"
                    + "<string name=\"install_id\">singular-install-12345678</string>"
                    + "<string name=\"aifa\">fixture-gaid-123456</string>"
                    + "<string name=\"gps_adid\">11111111-2222-4333-8444-555555555555</string>"
                    + "</map>";
            Files.write(xml.toPath(), values.getBytes(StandardCharsets.UTF_8));

            File ssaid = new File(root, "settings_ssaid.xml");
            Files.write(ssaid.toPath(), ("<settings><setting id=\"1\" name=\"android_id\" "
                    + "value=\"0123456789abcdef\" package=\"" + pkg + "\" /></settings>")
                    .getBytes(StandardCharsets.UTF_8));

            String command = RootAttributionScanner.buildCommandForPaths(
                    Arrays.asList(pkg), dataRoot.getAbsolutePath(), userRoot.getAbsolutePath(),
                    ssaid.getAbsolutePath(), false);
            Process process = new ProcessBuilder("sh", "-c", command)
                    .redirectErrorStream(true).start();
            byte[] bytes = process.getInputStream().readAllBytes();
            int exit = process.waitFor();
            String output = new String(bytes, StandardCharsets.UTF_8);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(output, exit);

            check(report.rootAvailable, "fixture scan should pass without the production UID guard");
            check(report.scannedPackages == 1, "fixture app data directory should be counted");
            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records != null, "fixture should produce provider records");
            check("apps-flyer-id-12345678".equals(
                    SelectionExport.appsFlyerId(records.get(Provider.APPSFLYER))),
                    "AppsFlyer UID should be read from a generic XML preference file");
            check("0123456789abcdef".equals(
                    SelectionExport.androidId(records.get(Provider.APPSFLYER))),
                    "AppsFlyer export should read the selected app SSAID");
            check(SelectionExport.userAgent(records.get(Provider.APPSFLYER))
                            .startsWith("Mozilla/5.0"),
                    "AppsFlyer export should preserve the actual saved user-agent value");
            check("singular-sdid-12345678".equals(
                    SelectionExport.singularSdid(records.get(Provider.SINGULAR))),
                    "Singular SDID should be read from preferences");
            check("singular-install-12345678".equals(
                    SelectionExport.singularInstallId(records.get(Provider.SINGULAR))),
                    "Singular Install ID should be read independently");
            check("11111111-2222-4333-8444-555555555555".equals(
                    SelectionExport.adjustId(records.get(Provider.ADJUST))),
                    "Adjust UUID-shaped ADID should be extracted");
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
