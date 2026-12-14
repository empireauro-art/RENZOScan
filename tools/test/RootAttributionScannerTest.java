package com.renzo.idscanner;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class RootAttributionScannerTest {
    public static void main(String[] args) throws Exception {
        testCommandIsShortAndReadsCompleteFiles();
        testSingularQuickAndDeepCommandsStayCompact();
        testSingularFallbackIsScopedToOneSelectedApp();
        testSingularLightPassSkipsLargeAndMediaFiles();
        testSingularLightFilterKeepsFullRescueForLargeState();
        testGeneratedShellCommandsPassSyntaxCheck();
        testProviderSpecificStoreCoverage();
        testAppsFlyerFallbackIsRestrictedToExplicitSelection();
        testAppsFlyerStoragePathsAreTrackedForFallback();
        testQuickSingularReadsExplicitInstallIdImmediately();
        testTargetedInstallIdScanReadsSessionUnityAndDatabaseSources();
        testInstallIdHexAndUuidParsingUnderThirtyMs();
        check(SingularValueValidator.isValidInstallId(
                "5946985709ac4d94775ebd65f811a49c"), "32-hex Install ID accepted");
        check(SingularValueValidator.isValidInstallId(
                "81aa22bb-33cc-44dd-88ee-001122334455"), "UUID Install ID accepted");
        check(!SingularValueValidator.isValidInstallId(
                "00000000000000000000000000000000"), "zero 32-hex Install ID rejected");
        check(!SingularValueValidator.isValidInstallId(
                "00000000-0000-0000-0000-000000000000"), "zero UUID Install ID rejected");
        testQuickSingularReadsDataStoreAndFlagsUnopenedApps();
        testSingularQuickReadsOrdinaryNamedAbxAndExtensionlessFiles();
        testSingularNamedFileUuidFallback();
        testSingularFallbackScansStorageOnlyWhenSdidIsMissing();
        testSingularFallbackReadsLargeUtf16LeUnityAndSqlite();
        testSingularFallbackUsesPackageDataDirAndGenericUuidKeys();
        testSingularFallbackReportsFilesAndRejectsNonSdidUuids();
        testHoleCollectInstallIdIsPromotedToSdid();
        testSingularFallbackDecodesBase64UnityHiddenFilesAndRawBlobUuid();
        testSingularFallbackReadsExtensionlessExternalFilesAndUnityPlayerPrefs();
        testJavaParsesAppsFlyerAndSingularFiles();
        testRawInstallationFallbackAndCachedAid();
        testFastScanSkipsSystemSsaidAndPreservesCachedAidAndGaid();
        testAppsFlyerReadsAbxSsaidWhenCachedAidIsMissing();
        testFastScanRestoresPerAppSsaidFallback();
        testAppsFlyerFastPathRestrictsUserAgentDiscovery();
        testAppsFlyerNoXmlUaIsCompletedByRuntimeAgent();
        testDeepScanDiscoversSingularInstallId();
        testSingularBase64Payload();
        testAppBinaryXmlSingularValues();
        testAdjustArtifactsAreDetectedWithoutFirstPartyIds();
        testGenericUnityFilesDoNotMasqueradeAsSingular();
        testExternalAndroidDataExtensionlessSingularFile();
        testDiagnosticInventoryCommandCoversPrivateAndExternalRoots();
        testCandidateTraceExplainsAcceptedAndRejectedUuidValues();
        System.out.println("RootAttributionScannerTest: OK");
    }

    private static void testCommandIsShortAndReadsCompleteFiles() {
        String command = RootAttributionScanner.buildCommandForPaths(
                Collections.singletonList("com.example.game"),
                "/data/data", "/data/user/0", "/data/user_de/0",
                "/data/system/users/0/settings_ssaid.xml",
                "/data/data/com.google.android.gms",
                "/data/system/users/0/settings_secure.xml",
                true, "all", false);
        check(command.length() < 12000,
                "single-app su -c command must stay compact within the shell argument budget");
        check(command.contains("RENZO_FILE_BASE64_BEGIN")
                        && command.contains("RENZO_FILE_END"),
                "complete app files must be transported losslessly to Java");
        check(command.contains("rf(){") && command.contains("base64"),
                "shell must transport whole files rather than truncated snippets");
        check(command.contains("exit 0"), "command must end explicitly");
        check(!command.contains("grep -aoE") && !command.contains("head -c")
                        && !command.contains("find ") && !command.contains("sh -s"),
                "quick path must not grep snippets or recursively walk the app");
        check(command.contains("/data/user_de/0"),
                "Device Encrypted app storage must be included");
        check(command.contains("$d/shared_prefs/$p.v2.playerprefs.xml"),
                "fast path must read the app's exact Unity v2.playerprefs.xml file");
        check(command.contains("RENZO_FILE_BASE64_BEGIN")
                        && command.contains("settings_ssaid.xml")
                        && command.contains("base64")
                        && !command.contains("grep -F")
                        && !command.contains("abx2xml")
                        && !command.contains("emit_encoded_ssaid"),
                "AppsFlyer fast path must transport SSAID intact for Java ABX decoding");
    }

    private static void testSingularQuickAndDeepCommandsStayCompact() {
        String quick = RootAttributionScanner.buildCommandForPaths(
                Collections.singletonList("com.example.singularfixture"),
                "/data/data", "/data/user/0", "/data/user_de/0",
                "/data/system/users/0/settings_ssaid.xml",
                "/data/data/com.google.android.gms",
                "/data/system/users/0/settings_secure.xml",
                true, Provider.SINGULAR, false);
        check(quick.length() < 5000, "Singular quick command must stay compact");
        check(quick.indexOf("RENZO_ROOT_OK") >= 0
                        && quick.indexOf("RENZO_ROOT_OK") < quick.indexOf("rf(){"),
                "root confirmation must precede selected-file reads");
        check(quick.contains("base64") && !quick.contains("grep -aoE")
                        && !quick.contains("head -c") && !quick.contains("find "),
                "quick scan must transport whole known files without shell discovery");
        check(quick.contains("files/datastore/pref-singular-id.preferences_pb")
                        && quick.contains("files/datastore/pref_persisted_asid.preferences_pb")
                        && !quick.contains("UnityPlayer.xml")
                        && !quick.contains("$d/shared_prefs/$p.v2.playerprefs.xml")
                        && !quick.contains("settings_ssaid.xml")
                        && !quick.contains("abx2xml"),
                "Singular quick scan must read only explicit preference files, leaving Unity to deep rescue");
        check(RootAttributionScanner.installIdScanTimeoutMs() == 60000L,
                "Install ID scan must use the 60-second timeout");

        String deep = RootAttributionScanner.buildCommandForPaths(
                Collections.singletonList("com.example.singularfixture"),
                "/data/data", "/data/user/0", "/data/user_de/0",
                "/data/system/users/0/settings_ssaid.xml",
                "/data/data/com.google.android.gms",
                "/data/system/users/0/settings_secure.xml",
                true, Provider.SINGULAR, true);
        System.out.println("Singular deep su -c length=" + deep.length());
        check(deep.length() < 2000, "Singular deep command must stay below 2KB");
        check(deep.contains("4194304") && deep.contains("find ")
                        && deep.contains("databases") && deep.contains("base64"),
                "deep scan must cover Unity/SQLite trees and use full-file transport");
        check(deep.contains("sqlite3 -readonly") && !deep.contains("grep -aoE"),
                "SQLite must use sqlite dump when available, not regex snippets");

        String fallback = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                Collections.singletonList("com.example.singularfixture"),
                "/data/user/0", "/data/data", "/data/user_de/0",
                "/sdcard/Android/data", "/storage/emulated/0/Android/data", false);
        check(fallback.contains("*/.*|*/.*/*")
                        && !fallback.contains("head -n 128")
                        && !fallback.contains("head -n 64"),
                "targeted fallback must include hidden files and inspect every files/database entry");
        check(fallback.contains("install_receipt_id")
                        && fallback.contains("attribution_install_id"),
                "text and binary fallback readers must search the full Singular Install ID key family");
        check(fallback.contains("sqlite3 -readonly")
                        && fallback.contains("SELECT * FROM singular_events LIMIT 50;")
                        && fallback.contains("head -c 16384")
                        && fallback.contains("grep -aoEi")
                        && !fallback.contains(".dump"),
                "targeted fallback must query at most 50 Singular events and retain the 16KB grep fallback");

        String light = RootAttributionScanner.buildSingularFallbackLightCommandForPaths(
                Collections.singletonList("com.example.singularfixture"),
                "/data/user/0", "/data/data", "/data/user_de/0",
                "/sdcard/Android/data", "/storage/emulated/0/Android/data", false);
        check(light.contains("'/data/user/0/com.example.singularfixture'")
                        && light.contains("'/data/user_de/0/com.example.singularfixture'")
                        && light.contains("'/sdcard/Android/data/com.example.singularfixture'")
                        && light.contains("'/storage/emulated/0/Android/data/com.example.singularfixture'")
                        && light.contains("$d/shared_prefs")
                        && light.contains("$d/.singular")
                        && light.contains("$d/files")
                        && light.contains("$d/no_backup")
                        && light.contains("$ext/.singular"),
                "Singular light pass must cover shared_prefs, .singular, files, and no_backup across private, DE, and external roots");
        int sharedPrefsIndex = light.indexOf("$d/shared_prefs");
        int singularDirIndex = light.indexOf("$d/.singular");
        int filesIndex = light.indexOf("$d/files");
        int noBackupIndex = light.indexOf("$d/no_backup");
        check(sharedPrefsIndex >= 0 && sharedPrefsIndex < singularDirIndex
                        && singularDirIndex < filesIndex && filesIndex < noBackupIndex,
                "Singular fallback must scan the small Singular folders before anything else");
        check(!light.contains("$d/databases") && !light.contains("sqlite3 -readonly"),
                "the first pass must exit without traversing or querying app databases");

        String databaseOnly = RootAttributionScanner.buildSingularFallbackDatabaseCommandForPaths(
                Collections.singletonList("com.example.singularfixture"),
                "/data/user/0", "/data/data", "/data/user_de/0",
                "/sdcard/Android/data", "/storage/emulated/0/Android/data", false);
        check(databaseOnly.contains("$d/databases")
                        && databaseOnly.contains("sqlite3 -readonly")
                        && !databaseOnly.contains("$d/files"),
                "SQLite traversal must be isolated to the second pass after light extraction fails");
    }


    private static void testSingularLightPassSkipsLargeAndMediaFiles() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-light-filter").toFile();
        try {
            String pkg = "com.example.singularfixture";
            String accepted = "8f7d9c31-1e3b-4f45-a9b0-4e245aa32c18";
            String largeRejected = "4b7ac8d4-5f11-4f26-9a1d-8c2a0d3e7b91";
            String mediaRejected = "3caf7b4b-e84b-4c2a-911a-26a1fdc192dc";
            File filesDir = new File(new File(new File(root, "data"), pkg), "files");
            check(filesDir.mkdirs(), "Singular files folder should be created for light filter test");
            write(new File(filesDir, "singular_state.json"),
                    "{\"provider\":\"singular\",\"sdid\":\"" + accepted + "\"}");
            StringBuilder large = new StringBuilder(
                    "{\"provider\":\"singular\",\"sdid\":\"" + largeRejected + "\",\"padding\":\"");
            while (large.length() <= 70000) large.append('x');
            large.append("\"}");
            write(new File(filesDir, "unity-cache.json"), large.toString());
            write(new File(filesDir, "music.ogg"),
                    "{\"provider\":\"singular\",\"sdid\":\"" + mediaRejected + "\"}");
            String command = RootAttributionScanner.buildSingularFallbackLightCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "user").getAbsolutePath(), new File(root, "data").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(), new File(root, "Android/data").getAbsolutePath(),
                    new File(root, "storage/emulated/0/Android/data").getAbsolutePath(), false);
            check(command.contains("-size -65537c") && command.contains("*.ogg")
                            && command.contains("*.mp3") && command.contains("*.png")
                            && command.contains("*.bundle") && command.contains("*.ress")
                            && command.contains("*.obb") && command.contains("*.so")
                            && command.contains("*.apk") && command.contains("*.jar"),
                    "Singular light stage must filter oversized files and Unity/media extensions");
            check(!command.contains("sqlite3 -readonly") && !command.contains("$d/databases"),
                    "the light stage must not traverse app databases");
            check(command.contains("grep -aoEi") && command.contains("fastf(){")
                            && command.contains("*.abx") && command.contains("FILE_TEXT_BEGIN")
                            && command.contains("exit 23") && !command.contains("dd if="),
                    "Singular light pass must grep small text, short-circuit at first hit, and reserve Base64 for ABX");
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 6000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, false);
            Map<String, String> records = report.recordsByPackage.get(pkg);
            String record = records == null ? null : records.get(Provider.SINGULAR);
            check(accepted.equals(SelectionExport.singularSdid(record)),
                    "small valid Singular data must be read in the filtered first stage");
            check(!largeRejected.equals(SelectionExport.singularSdid(record))
                            && !mediaRejected.equals(SelectionExport.singularSdid(record)),
                    "large Unity and excluded media files must not be parsed in the light stage");
        } finally { deleteTree(root); }
    }

    private static void testSingularLightFilterKeepsFullRescueForLargeState() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-large-rescue").toFile();
        try {
            String pkg = "com.example.singularfixture";
            String largeSdid = "4b7ac8d4-5f11-4f26-9a1d-8c2a0d3e7b91";
            File filesDir = new File(new File(new File(root, "data"), pkg), "files");
            check(filesDir.mkdirs(), "Singular files folder should be created for comprehensive rescue test");
            StringBuilder large = new StringBuilder(
                    "{\"provider\":\"singular\",\"sdid\":\"" + largeSdid + "\",\"padding\":\"");
            while (large.length() <= 70000) large.append('x');
            large.append("\"}");
            write(new File(filesDir, "singular-large-state.json"), large.toString());
            String light = RootAttributionScanner.buildSingularFallbackLightCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "user").getAbsolutePath(), new File(root, "data").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(), new File(root, "Android/data").getAbsolutePath(),
                    new File(root, "storage/emulated/0/Android/data").getAbsolutePath(), false);
            check(light.contains("-size -65537c"), "first-stage Singular command must skip >64KB files");
            String rescue = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "user").getAbsolutePath(), new File(root, "data").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(), new File(root, "Android/data").getAbsolutePath(),
                    new File(root, "storage/emulated/0/Android/data").getAbsolutePath(), false);
            check(rescue.contains("tf(){") && rescue.contains("bf(){")
                            && rescue.contains("databases") && !rescue.contains("-size -65537c"),
                    "comprehensive rescue must retain legacy text/binary and database traversal");
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", rescue}, 8000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, false, false, true);
            Map<String, String> records = report.recordsByPackage.get(pkg);
            String record = records == null ? null : records.get(Provider.SINGULAR);
            check(largeSdid.equals(SelectionExport.singularSdid(record)),
                    "the comprehensive second stage must recover IDs stored in >64KB Unity files");
        } finally { deleteTree(root); }
    }

    private static void testSingularFallbackIsScopedToOneSelectedApp() {
        String selected = "com.example.selected";
        String other = "com.example.other";
        RootAttributionScanner.Report emptyPrimary = new RootAttributionScanner.Report(
                true, Collections.emptyMap(), Collections.emptyMap(), 2,
                "ROOT OK • 0 ID RECORDS READ", null, false, true);
        check(RootAttributionScanner.usesLightFirstSingularFallback(
                        Collections.singletonList(selected)),
                "a single selected Singular app uses the fast light-first fallback");
        check(RootAttributionScanner.usesLightFirstSingularFallback(
                        Collections.singletonList("com.example.othersingular")),
                "the light-first fallback applies to other Singular apps without package names");
        check(!RootAttributionScanner.usesLightFirstSingularFallback(
                        Arrays.asList(selected, other)),
                "the light-first fallback is not used for multi-app batches");
        check(RootAttributionScanner.singularFallbackTargets(
                        Collections.singletonList(selected), emptyPrimary)
                        .equals(Collections.singletonList(selected)),
                "a selected app with no quick SDID or Install ID must be eligible for fallback");
        check(RootAttributionScanner.singularFallbackTargets(
                        Arrays.asList(selected, other), emptyPrimary).isEmpty(),
                "secondary apps must never enter a selected-app-only fallback");
        RootAttributionScanner.Report noRoot = new RootAttributionScanner.Report(
                false, Collections.emptyMap(), Collections.emptyMap(), 0,
                "ROOT DENIED", null, false, false);
        check(RootAttributionScanner.singularFallbackTargets(
                        Collections.singletonList(selected), noRoot).isEmpty(),
                "fallback must not start when the quick path did not verify root");
    }



    private static void testGeneratedShellCommandsPassSyntaxCheck() throws Exception {
        java.util.List<String> packages = Collections.singletonList("com.example.shellsyntax");
        String dataRoot = "/data/data";
        String userRoot = "/data/user/0";
        String userDeRoot = "/data/user_de/0";
        String ssaidFile = "/data/system/users/0/settings_ssaid.xml";
        String gmsRoot = "/data/data/com.google.android.gms";
        String secureFile = "/data/system/users/0/settings_secure.xml";

        assertShellSyntax("AppsFlyer quick",
                RootAttributionScanner.buildCommandForPaths(packages, dataRoot, userRoot,
                        userDeRoot, ssaidFile, gmsRoot, secureFile, false,
                        Provider.APPSFLYER, false, Collections.emptyList()));
        assertShellSyntax("Singular quick",
                RootAttributionScanner.buildCommandForPaths(packages, dataRoot, userRoot,
                        userDeRoot, ssaidFile, gmsRoot, secureFile, false,
                        Provider.SINGULAR, false, Collections.emptyList()));
        assertShellSyntax("Adjust quick",
                RootAttributionScanner.buildCommandForPaths(packages, dataRoot, userRoot,
                        userDeRoot, ssaidFile, gmsRoot, secureFile, false,
                        Provider.ADJUST, false, Collections.emptyList()));
        assertShellSyntax("All providers quick",
                RootAttributionScanner.buildCommandForPaths(packages, dataRoot, userRoot,
                        userDeRoot, ssaidFile, gmsRoot, secureFile, false,
                        "all", false, Collections.emptyList()));
        assertShellSyntax("Singular fallback",
                RootAttributionScanner.buildSingularFallbackCommandForPaths(packages,
                        userRoot, dataRoot, userDeRoot, "/sdcard/Android/data",
                        "/storage/emulated/0/Android/data", false));
        assertShellSyntax("Install ID deep scan",
                RootAttributionScanner.buildCommandForPaths(packages, dataRoot, userRoot,
                        userDeRoot, ssaidFile, gmsRoot, secureFile, false,
                        Provider.SINGULAR, true, Collections.emptyList()));
        assertShellSyntax("Diagnostic inventory",
                RootAttributionScanner.buildDiagnosticInventoryCommand("com.example.shellsyntax"));

        String emptyOptionalRoots = RootAttributionScanner.buildCommandForPaths(packages,
                "", "", "", "", "", "", false, Provider.APPSFLYER, false,
                Arrays.asList("", "   "));
        assertShellSyntax("Empty optional roots", emptyOptionalRoots);
    }

    private static void assertShellSyntax(String label, String command) throws Exception {
        check(command != null && !command.trim().isEmpty(),
                label + " command must be generated");
        java.util.regex.Pattern emptyForLoop = java.util.regex.Pattern.compile(
                "\\bfor\\s+[A-Za-z_][A-Za-z0-9_]*\\s+in\\s*;\\s*do\\b");
        check(!emptyForLoop.matcher(command).find(),
                label + " must not contain an empty for-loop word list");

        Process process = new ProcessBuilder("sh", "-n", "-c", command)
                .redirectErrorStream(true).start();
        byte[] output = process.getInputStream().readAllBytes();
        int exitCode = process.waitFor();
        check(exitCode == 0, label + " shell syntax failed (exitCode=" + exitCode + "): "
                + new String(output, StandardCharsets.UTF_8));
    }

    private static void testQuickSingularReadsExplicitInstallIdImmediately() {
        String pkg = "com.example.quicksingular";
        String output = "RENZO_ROOT_OK\n"
                + "RENZO_APP_DIR\t" + pkg + "\n"
                + "RENZO_FILE_BEGIN\t/data/data/" + pkg
                + "/shared_prefs/singular-pref-session.xml\n"
                + "<map><string name=\"sdid\">quick-sdid-123456</string>"
                + "<string name=\"install_id\">install-quick-123456</string></map>\n"
                + "RENZO_FILE_END\n";
        RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                output, "", 0, false, Collections.singletonList(pkg),
                Provider.SINGULAR, false);
        String record = report.recordsByPackage.get(pkg).get(Provider.SINGULAR);
        check("quick-sdid-123456".equals(SelectionExport.singularSdid(record)),
                "quick scan must return the SDID");
        check("install-quick-123456".equals(SelectionExport.singularInstallId(record)),
                "the explicit singular-pref-session.xml must populate INSTALL ID in the same pass");
    }





    private static void assertSdid(RootAttributionScanner.Report report, String pkg,
                                   String expected, String message) {
        Map<String, String> records = report.recordsByPackage.get(pkg);
        check(records != null && expected.equals(
                        SelectionExport.singularSdid(records.get(Provider.SINGULAR))), message);
    }

    private static void testTargetedInstallIdScanReadsSessionUnityAndDatabaseSources()
            throws Exception {
        File root = Files.createTempDirectory("renzo-singular-install-id-targeted").toFile();
        try {
            String xmlPkg = "com.example.sessionxml";
            String dataStorePkg = "com.example.sessionpb";
            String customPbPkg = "com.example.custompb";
            String noBackupPkg = "com.example.nobackupsession";
            String unityPkg = "com.example.unityinstall";
            String dbPkg = "com.example.singulardb";
            String asidPkg = "com.example.asiduuid";
            String fallbackPkg = "com.example.installfallback";
            String sdid = "11aa22bb-33cc-44dd-88ee-001122334455";
            String xmlInstallHex = "5946985709ac4d94775ebd65f811a49c";
            String xmlInstall = "59469857-09ac-4d94-775e-bd65f811a49c";
            String persistedInstall = "81aa22bb-33cc-44dd-88ee-001122334455";
            String fallbackInstallHex = "91aa22bb33cc44dd88ee001122334455";
            String pbInstall = "31aa22bb-33cc-44dd-88ee-001122334455";
            String customPbInstall = "41aa22bb-33cc-44dd-88ee-001122334455";
            String noBackupInstall = "51aa22bb-33cc-44dd-88ee-001122334455";
            String unityInstall = "61aa22bb-33cc-44dd-88ee-001122334455";
            String dbInstall = "71aa22bb-33cc-44dd-88ee-001122334455";

            File dataRoot = new File(root, "data");
            File xml = new File(new File(new File(dataRoot, xmlPkg), "shared_prefs"),
                    "singular-pref-session.xml");
            File pb = new File(new File(new File(dataRoot, dataStorePkg),
                    "files/datastore"), "singular-pref-session.preferences_pb");
            File customPb = new File(new File(new File(dataRoot, customPbPkg),
                    "files/datastore"), "singular-pref-session.preferences_pb");
            File noBackup = new File(new File(new File(dataRoot, noBackupPkg), "no_backup"),
                    "singular-pref-session.xml");
            File playerPrefs = new File(new File(new File(dataRoot, unityPkg), "shared_prefs"),
                    unityPkg + ".v2.playerprefs.xml");
            File unityPlayer = new File(new File(new File(dataRoot, unityPkg), "shared_prefs"),
                    "UnityPlayer.xml");
            File database = new File(new File(new File(dataRoot, dbPkg), "databases"),
                    "singular-events.db");
            File persistedAsid = new File(new File(new File(dataRoot, asidPkg), "shared_prefs"),
                    "pref_persisted_asid.xml");
            File fallbackPrefs = new File(new File(new File(dataRoot, fallbackPkg), "shared_prefs"),
                    "app_meta.xml");

            check(xml.getParentFile().mkdirs() && pb.getParentFile().mkdirs()
                            && customPb.getParentFile().mkdirs() && noBackup.getParentFile().mkdirs()
                            && playerPrefs.getParentFile().mkdirs() && database.getParentFile().mkdirs()
                            && persistedAsid.getParentFile().mkdirs()
                            && fallbackPrefs.getParentFile().mkdirs(),
                    "targeted Install ID fixture directories should be created");
            write(xml, "<map><string name=\"sdid\">" + sdid
                    + "</string><string name=\"custom_user_id\">" + xmlInstallHex
                    + "</string></map>");
            write(persistedAsid, "<map><string name=\"persisted_asid\">"
                    + persistedInstall + "</string></map>");
            write(fallbackPrefs, "<map><string name=\"install_id\">"
                    + fallbackInstallHex + "</string></map>");
            Files.write(pb.toPath(), createDataStorePreferences("install_id", pbInstall));
            Files.write(customPb.toPath(), createDataStorePreferences("custom_user_id", customPbInstall));
            write(noBackup, "<map><string name=\"install_id\">" + noBackupInstall + "</string></map>");
            write(playerPrefs, "<map><string name=\"install_id\">" + unityInstall + "</string></map>");
            write(unityPlayer, "<map><string name=\"singular_install_id\">"
                    + unityInstall + "</string></map>");
            String sqliteScript = "import sqlite3,sys; "
                    + "db=sqlite3.connect(sys.argv[1]); "
                    + "db.execute('CREATE TABLE singular_events (event_name TEXT, payload TEXT)'); "
                    + "payload='{\\\"event\\\":\\\"__INSTALL__\\\",\\\"install_id\\\":\\\"'+sys.argv[2]+'\\\"}'; "
                    + "db.execute('INSERT INTO singular_events VALUES (?,?)',('__INSTALL__',payload)); "
                    + "db.commit(); db.close()";
            Process sqlite = new ProcessBuilder("python3", "-c", sqliteScript,
                    database.getAbsolutePath(), dbInstall).redirectErrorStream(true).start();
            byte[] sqliteOutput = sqlite.getInputStream().readAllBytes();
            int sqliteExit = sqlite.waitFor();
            check(sqliteExit == 0, "targeted SQLite fixture creation must succeed: "
                    + new String(sqliteOutput, StandardCharsets.UTF_8));

            List<String> packages = Arrays.asList(
                    xmlPkg, dataStorePkg, customPbPkg, noBackupPkg, unityPkg, dbPkg,
                    asidPkg, fallbackPkg);
            String command = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false, Collections.emptyList(), true);
            check(command.contains("no_backup/singular-pref-session.xml")
                            && command.contains("$d/shared_prefs/$p.v2.playerprefs.xml")
                            && command.contains("$d/shared_prefs/UnityPlayer.xml")
                            && command.contains("\"$d/databases/\"*singular*")
                            && command.contains("sqlite3 -readonly")
                            && command.contains("grep -aoEi")
                            && command.contains("shared_prefs/app_meta.xml") == false
                            && !command.contains("find "),
                    "INSTALL ID card scan reads known stores and adds a bounded grep fallback");
            check(command.contains("'" + dataRoot.getAbsolutePath() + "'")
                            && command.contains("'" + new File(root, "user").getAbsolutePath() + "'")
                            && command.contains("'" + new File(root, "user_de").getAbsolutePath() + "'"),
                    "Install ID command must enumerate data/data, user/0 and user_de roots");
            assertShellSyntax("targeted Install ID scan", command);

            String normalQuick = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false);
            check(!normalQuick.contains("UnityPlayer.xml")
                            && !normalQuick.contains("$d/shared_prefs/$p.v2.playerprefs.xml"),
                    "normal SDID fast scan must not inherit Install ID-only Unity reads");
            check(!normalQuick.contains("grep -aoEi")
                            && !normalQuick.contains("direct_install_id"),
                    "ordinary SDID scan must not execute Install ID grep fallback");

            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 8000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    packages, Provider.SINGULAR, false, true);
            check(report.rootAvailable && report.commandSucceeded && !report.timedOut,
                    "targeted Install ID command must complete successfully");
            String xmlRecord = report.recordsByPackage.get(xmlPkg).get(Provider.SINGULAR);
            check(xmlInstall.equals(SelectionExport.singularInstallId(xmlRecord)),
                    "session XML custom_user_id UUID must populate INSTALL ID");
            check(sdid.equals(SelectionExport.singularSdid(xmlRecord)),
                    "custom_user_id must not replace the genuine SDID");
            check(pbInstall.equals(SelectionExport.singularInstallId(
                            report.recordsByPackage.get(dataStorePkg).get(Provider.SINGULAR))),
                    "session DataStore install_id must populate INSTALL ID");
            check(customPbInstall.equals(SelectionExport.singularInstallId(
                            report.recordsByPackage.get(customPbPkg).get(Provider.SINGULAR))),
                    "DataStore custom_user_id UUID must populate INSTALL ID");
            check(noBackupInstall.equals(SelectionExport.singularInstallId(
                            report.recordsByPackage.get(noBackupPkg).get(Provider.SINGULAR))),
                    "no_backup session XML must populate INSTALL ID");
            check(unityInstall.equals(SelectionExport.singularInstallId(
                            report.recordsByPackage.get(unityPkg).get(Provider.SINGULAR))),
                    "Unity PlayerPrefs must populate INSTALL ID on explicit extraction");
            check(dbInstall.equals(SelectionExport.singularInstallId(
                            report.recordsByPackage.get(dbPkg).get(Provider.SINGULAR))),
                    "Singular-named database data must populate INSTALL ID");
            check(persistedInstall.equals(SelectionExport.singularInstallId(
                            report.recordsByPackage.get(asidPkg).get(Provider.SINGULAR))),
                    "pref_persisted_asid UUID must populate INSTALL ID");
            check("91aa22bb-33cc-44dd-88ee-001122334455".equals(
                            SelectionExport.singularInstallId(
                                    report.recordsByPackage.get(fallbackPkg).get(Provider.SINGULAR))),
                    "conditional grep fallback must find 32-hex install_id in ordinary SharedPrefs");
        } finally {
            deleteTree(root);
        }
    }

    private static void testInstallIdHexAndUuidParsingUnderThirtyMs() {
        String hexPkg = "com.example.hexsession";
        String uuidPkg = "com.example.persisteduuid";
        String hexId = "5946985709ac4d94775ebd65f811a49c";
        String uuidId = "81aa22bb-33cc-44dd-88ee-001122334455";
        String output = "RENZO_ROOT_OK\\n"
                + "RENZO_APP_DIR\\t" + hexPkg + "\\n"
                + "RENZO_FILE_BEGIN\\t/data/data/" + hexPkg
                + "/shared_prefs/singular-pref-session.xml\\n"
                + "<map><string name=\\"custom_user_id\\">" + hexId + "</string></map>\\n"
                + "RENZO_FILE_END\\n"
                + "RENZO_APP_DIR\\t" + uuidPkg + "\\n"
                + "RENZO_FILE_BEGIN\\t/data/user/0/" + uuidPkg
                + "/shared_prefs/pref_persisted_asid.xml\\n"
                + "<map><string name=\\"persisted_asid\\">" + uuidId + "</string></map>\\n"
                + "RENZO_FILE_END\\n";
        List<String> packages = Arrays.asList(hexPkg, uuidPkg);
        for (int i = 0; i < 4; i++) {
            RootAttributionScanner.parseOutput(output, "", 0, false, packages,
                    Provider.SINGULAR, false, true);
        }
        long start = System.nanoTime();
        RootAttributionScanner.Report report = null;
        for (int i = 0; i < 10; i++) {
            report = RootAttributionScanner.parseOutput(output, "", 0, false, packages,
                    Provider.SINGULAR, false, true);
        }
        long averageMs = (System.nanoTime() - start) / 10L / 1_000_000L;
        String hexRecord = report.recordsByPackage.get(hexPkg).get(Provider.SINGULAR);
        String uuidRecord = report.recordsByPackage.get(uuidPkg).get(Provider.SINGULAR);
        check("59469857-09ac-4d94-775e-bd65f811a49c".equals(
                        SelectionExport.singularInstallId(hexRecord)),
                "custom_user_id 32-hex must be accepted and normalized into INSTALL ID");
        check(uuidId.equals(SelectionExport.singularInstallId(uuidRecord)),
                "pref_persisted_asid UUID must be accepted as INSTALL ID");
        check(averageMs < 30L,
                "warm in-memory Install ID parser average must stay below 30ms (actual="
                        + averageMs + "ms)");
    }

    private static void testQuickSingularReadsDataStoreAndFlagsUnopenedApps() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-targeted-fast").toFile();
        try {
            String pbPkg = "com.example.directpb";
            String xmlPkg = "com.example.directxml";
            String noBackupPkg = "com.example.directnobackup";
            String asidPkg = "com.example.asidonly";
            String installStorePkg = "com.example.singularinstallstore";
            String legacyPkg = "com.example.legacysharedprefs";
            String unopenedPkg = "com.example.neveropened";
            String pbSdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            String pbAsid = "55062214-6f9f-47ca-8740-222d6a6e12bb";
            String xmlSdid = "b1c73576-134f-4a50-9d98-c78f0a419e19";
            String noBackupSdid = "c2d84687-245f-4b61-ae09-d89f1b52a02a";
            String asidOnly = "d3e95798-3560-4c72-bf10-e90a2c63b13b";
            String installStoreId = "e4fa68a9-4671-4d83-c021-f01b3d74c24c";
            String legacySdid = "f50b79ba-5782-4e94-d132-012c4e85d35d";

            File dataRoot = new File(root, "data");
            File pbStore = new File(new File(dataRoot, pbPkg),
                    "files/datastore/pref-singular-id.preferences_pb");
            File pbAsidStore = new File(new File(dataRoot, pbPkg),
                    "files/datastore/pref_persisted_asid.preferences_pb");
            File xmlStore = new File(new File(new File(dataRoot, xmlPkg), "shared_prefs"),
                    "pref-singular-id.xml");
            File noBackupStore = new File(new File(new File(dataRoot, noBackupPkg), "no_backup"),
                    "pref-singular-id.xml");
            File asidStore = new File(new File(new File(dataRoot, asidPkg), "shared_prefs"),
                    "pref_persisted_asid.xml");
            File installStore = new File(new File(new File(dataRoot, installStorePkg), "shared_prefs"),
                    "singular_install_id.xml");
            File legacyStore = new File(new File(new File(dataRoot, legacyPkg), "shared_prefs"),
                    "app_prefs.xml");
            File unopenedData = new File(dataRoot, unopenedPkg);
            check(pbStore.getParentFile().mkdirs() && pbAsidStore.getParentFile().isDirectory()
                            && xmlStore.getParentFile().mkdirs()
                            && noBackupStore.getParentFile().mkdirs()
                            && asidStore.getParentFile().mkdirs()
                            && installStore.getParentFile().mkdirs()
                            && legacyStore.getParentFile().mkdirs()
                            && unopenedData.mkdirs(),
                    "all direct Singular fixture folders should be created");

            Files.write(pbStore.toPath(), createDataStorePreferences("singular-id", pbSdid));
            Files.write(pbAsidStore.toPath(), createDataStorePreferences("persisted_asid", pbAsid));
            write(xmlStore, "<map><string name=\"singular-id\">" + xmlSdid + "</string></map>");
            write(noBackupStore, "<map><string name=\"singular-id\">"
                    + noBackupSdid + "</string></map>");
            write(asidStore, "<map><string name=\"persisted_asid\">"
                    + asidOnly + "</string></map>");
            write(installStore, "<map><string name=\"install_id\">"
                    + installStoreId + "</string></map>");
            write(legacyStore, "<map><string name=\"singular-id\">"
                    + legacySdid + "</string></map>");

            List<String> packages = Arrays.asList(
                    pbPkg, xmlPkg, noBackupPkg, asidPkg, installStorePkg, legacyPkg, unopenedPkg);
            String command = RootAttributionScanner.buildCommandForPaths(
                    packages, dataRoot.getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "system/settings_secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false);
            check(command.contains("files/datastore/pref-singular-id.preferences_pb")
                            && command.contains("shared_prefs/pref-singular-id.xml")
                            && command.contains("no_backup/pref-singular-id.xml")
                            && command.contains("files/datastore/pref_persisted_asid.preferences_pb")
                            && command.contains("shared_prefs/pref_persisted_asid.xml")
                            && command.contains("shared_prefs/singular_install_id.xml")
                            && command.contains("shared_prefs/singular-pref-session.xml")
                            && command.contains("files/datastore/singular-pref-session.preferences_pb")
                             && command.contains("no_backup/singular-pref-session.xml"),
                    "fast path must contain all nine explicit Singular persistence files");
            check(!command.contains("for f in \"$d/shared_prefs/\"*.xml")
                            && !command.contains("find ")
                            && !command.contains("grep -rlaiE")
                            && !command.contains("UnityPlayer.xml"),
                    "targeted pass must not walk arbitrary Unity/shared_prefs files or the device tree");
            assertShellSyntax("targeted explicit Singular lookup", command);

            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 5000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    packages, Provider.SINGULAR, false);
            check(report.rootAvailable && report.commandSucceeded && !report.timedOut,
                    "targeted Singular command must finish successfully");
            String pbRecord = report.recordsByPackage.get(pbPkg).get(Provider.SINGULAR);
            check(pbSdid.equals(SelectionExport.singularSdid(pbRecord)),
                    "DataStore pref-singular-id must yield SDID immediately");
            check(pbAsid.equals(SelectionExport.singularInstallId(pbRecord)),
                    "DataStore persisted_asid must populate INSTALL ID in the same pass");
            check(xmlSdid.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(xmlPkg).get(Provider.SINGULAR))),
                    "shared_prefs pref-singular-id must yield SDID");
            check(noBackupSdid.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(noBackupPkg).get(Provider.SINGULAR))),
                    "no_backup pref-singular-id must be read as an explicit file");
            String asidRecord = report.recordsByPackage.get(asidPkg).get(Provider.SINGULAR);
            check(asidOnly.equals(SelectionExport.singularInstallId(asidRecord)),
                    "persisted_asid XML must populate INSTALL ID");
            check(asidOnly.equals(SelectionExport.singularSdid(asidRecord)),
                    "persisted_asid is promoted to SDID only when no SDID is present");
            String installRecord = report.recordsByPackage.get(installStorePkg)
                    .get(Provider.SINGULAR);
            check(installStoreId.equals(SelectionExport.singularInstallId(installRecord)),
                    "singular_install_id.xml must populate INSTALL ID immediately");
            check(installStoreId.equals(SelectionExport.singularSdid(installRecord)),
                    "explicit install ID is promoted to SDID when the SDID file is absent");
            check(!report.recordsByPackage.containsKey(legacyPkg),
                    "generic app_prefs.xml must not be read by the targeted first pass");
            check(report.appNotOpenedPackages.contains(unopenedPkg)
                            && !report.appNotOpenedPackages.contains(legacyPkg),
                    "empty private data is APP_NOT_OPENED, but a legacy app with state files is not");
            check(RootAttributionScanner.packagesMissingSingularSdid(packages, report)
                            .equals(Collections.singletonList(legacyPkg)),
                    "only initialized legacy packages without IDs enter deep rescue");
        } finally {
            deleteTree(root);
        }
    }



    private static void testSingularQuickReadsOrdinaryNamedAbxAndExtensionlessFiles() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-legacy-fallback").toFile();
        try {
            String prefsPkg = "com.example.legacyabx";
            String filesPkg = "com.example.legacybinary";
            String backupPkg = "com.example.legacybackup";
            String prefsSdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            String filesSdid = "b1c73576-134f-4a50-9d98-c78f0a419e19";
            String backupSdid = "c2d84687-245f-4b61-ae09-d89f1b52a02a";
            File data = new File(root, "data");
            File prefs = new File(new File(new File(data, prefsPkg), "shared_prefs"), "app_prefs.xml");
            File files = new File(new File(new File(data, filesPkg), "files"), "player_prefs");
            File noBackup = new File(new File(new File(data, backupPkg), "no_backup"),
                    "opaque_preferences.xml");
            check(prefs.getParentFile().mkdirs() && files.getParentFile().mkdirs()
                            && noBackup.getParentFile().mkdirs(),
                    "legacy ABX fixture directories should be created");
            Files.write(prefs.toPath(),
                    createAbxPreferences(prefsSdid, "c871ca42-32fe-45e3-9f68-9cb311fd4d2e"));
            Files.write(files.toPath(),
                    createAbxPreferences(filesSdid, "ad34d8e1-8f11-4d37-bf43-79c873c1d650"));
            Files.write(noBackup.toPath(),
                    createAbxPreferences(backupSdid, "e5a9f2b3-6c7d-4e80-9f12-a345bc678d90"));

            List<String> packages = Arrays.asList(prefsPkg, filesPkg, backupPkg);
            String quickCommand = RootAttributionScanner.buildCommandForPaths(
                    packages, data.getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "system/settings_secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false);
            check(quickCommand.contains("pref-singular-id.preferences_pb")
                            && !quickCommand.contains("for f in \"$d/shared_prefs/\"*.xml")
                            && !quickCommand.contains("find "),
                    "first pass must stay targeted and not inspect arbitrary legacy files");
            RootShellExecutor.Result quickShell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", quickCommand}, 5000L);
            RootAttributionScanner.Report quick = RootAttributionScanner.parseOutput(
                    quickShell.stdout, quickShell.stderr, quickShell.exitCode, quickShell.timedOut,
                    packages, Provider.SINGULAR, false);
            check(RootAttributionScanner.packagesMissingSingularSdid(packages, quick).equals(packages),
                    "ordinary-named and extensionless legacy stores must be reserved for rescue");

            String fallbackCommand = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    packages, new File(root, "user").getAbsolutePath(), data.getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "Android/data").getAbsolutePath(),
                    new File(root, "storage/emulated/0/Android/data").getAbsolutePath(), false);
            assertShellSyntax("legacy Singular full fallback", fallbackCommand);
            RootShellExecutor.Result fallbackShell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", fallbackCommand}, 8000L);
            RootAttributionScanner.Report fallback = RootAttributionScanner.parseOutput(
                    fallbackShell.stdout, fallbackShell.stderr, fallbackShell.exitCode,
                    fallbackShell.timedOut, packages, Provider.SINGULAR, false, false, true);
            check(prefsSdid.equals(SelectionExport.singularSdid(
                            fallback.recordsByPackage.get(prefsPkg).get(Provider.SINGULAR))),
                    "deep fallback must still decode ordinary-named ABX shared_prefs");
            check(filesSdid.equals(SelectionExport.singularSdid(
                            fallback.recordsByPackage.get(filesPkg).get(Provider.SINGULAR))),
                    "deep fallback must still decode extensionless files/player_prefs ABX");
            check(backupSdid.equals(SelectionExport.singularSdid(
                            fallback.recordsByPackage.get(backupPkg).get(Provider.SINGULAR))),
                    "deep fallback must still decode ordinary-named no_backup ABX");
        } finally {
            deleteTree(root);
        }
    }



    private static void testSingularNamedFileUuidFallback() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-named-uuid").toFile();
        try {
            String pkg = "com.example.holecollect";
            String sdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            File prefs = new File(new File(new File(root, "data"), pkg), "shared_prefs");
            check(prefs.mkdirs(), "named Singular fixture folder should be created");
            write(new File(prefs, "pref-singular-id.xml"),
                    "<map><string name=\"opaque_registration_value\">" + sdid + "</string></map>");
            write(new File(prefs, "singular_pref.xml"),
                    "<map><string name=\"custom_user_id\">99999999-9999-4999-8999-999999999999</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "system/settings_secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false, Collections.emptyList());
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 3500L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, false);
            String record = report.recordsByPackage.get(pkg).get(Provider.SINGULAR);
            check(sdid.equals(SelectionExport.singularSdid(record)),
                    "UUID in an explicit Singular filename must be accepted despite an unfamiliar key");
            check(!"99999999-9999-4999-8999-999999999999".equals(
                            SelectionExport.singularSdid(record)),
                    "custom_user_id UUIDs must remain excluded from SDID fallback");
        } finally {
            deleteTree(root);
        }
    }

    private static void testSingularFallbackScansStorageOnlyWhenSdidIsMissing() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-fallback").toFile();
        try {
            String primaryPkg = "com.example.quickbox";
            String fallbackPkg = "com.example.holecollect";
            String primarySdid = "9fca09b8-5c21-4f95-9ef7-becf42c1dce9";
            String fallbackSdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            File dataRoot = new File(root, "data");
            File primaryPrefs = new File(new File(dataRoot, primaryPkg), "shared_prefs");
            File fallbackDatabase = new File(
                    new File(new File(dataRoot, fallbackPkg), "databases"), "player_cache.db");
            check(primaryPrefs.mkdirs() && fallbackDatabase.getParentFile().mkdirs(),
                    "fallback test folders should be created");
            write(new File(primaryPrefs, "pref-singular-id.xml"),
                    "<map><string name=\"sdid\">" + primarySdid + "</string></map>");
            String sqliteScript = "import sqlite3,sys,json; "
                    + "db=sqlite3.connect(sys.argv[1]); "
                    + "db.execute('CREATE TABLE event_payloads (payload TEXT)'); "
                    + "db.execute('INSERT INTO event_payloads VALUES (?)', "
                    + "(json.dumps({'event':'install','sdid':sys.argv[2]}),)); "
                    + "db.commit(); db.close()";
            Process sqlite = new ProcessBuilder("python3", "-c", sqliteScript,
                    fallbackDatabase.getAbsolutePath(), fallbackSdid)
                    .redirectErrorStream(true).start();
            byte[] sqliteOutput = sqlite.getInputStream().readAllBytes();
            int sqliteExit = sqlite.waitFor();
            check(sqliteExit == 0, "SQLite fallback fixture creation must succeed: "
                    + new String(sqliteOutput, StandardCharsets.UTF_8));

            String quickCommand = RootAttributionScanner.buildCommandForPaths(
                    Arrays.asList(primaryPkg, fallbackPkg),
                    dataRoot.getAbsolutePath(), new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "system/settings_secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false, Collections.emptyList());
            RootShellExecutor.Result quickShell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", quickCommand}, 3500L);
            RootAttributionScanner.Report quick = RootAttributionScanner.parseOutput(
                    quickShell.stdout, quickShell.stderr, quickShell.exitCode, quickShell.timedOut,
                    Arrays.asList(primaryPkg, fallbackPkg), Provider.SINGULAR, false);
            String quickRecord = quick.recordsByPackage.get(primaryPkg).get(Provider.SINGULAR);
            check(primarySdid.equals(SelectionExport.singularSdid(quickRecord)),
                    "primary fixed-file scan must retain its immediate SDID");
            check(RootAttributionScanner.packagesMissingSingularSdid(
                            Arrays.asList(primaryPkg, fallbackPkg), quick).equals(
                            Collections.singletonList(fallbackPkg)),
                    "fallback package list must contain only apps whose quick scan has no SDID");

            String fallbackCommand = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Collections.singletonList(fallbackPkg),
                    new File(root, "user").getAbsolutePath(), dataRoot.getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "Android/data").getAbsolutePath(),
                    new File(root, "storage/emulated/0/Android/data").getAbsolutePath(), false);
            check(fallbackCommand.contains("find ")
                            && fallbackCommand.contains("-maxdepth 4")
                            && fallbackCommand.contains("65536")
                            && !fallbackCommand.contains("4194305c")
                            && fallbackCommand.contains("grep -aoEi")
                            && fallbackCommand.contains("head -c 16384")
                            && fallbackCommand.contains("databases")
                            && fallbackCommand.contains("no_backup")
                            && fallbackCommand.contains("/cache")
                            && fallbackCommand.contains("dumpsys package")
                            && fallbackCommand.contains("dataDir=")
                            && fallbackCommand.contains("RENZO_SINGULAR_FILE")
                            && fallbackCommand.contains(new File(root, "Android/data").getAbsolutePath())
                            && !fallbackCommand.contains("grep -rlaiE"),
                    "fallback must inspect hidden/files/no_backup/cache paths and bound large-file payloads");
            RootShellExecutor.Result fallbackShell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", fallbackCommand}, 4500L);
            RootAttributionScanner.Report fallback = RootAttributionScanner.parseOutput(
                    fallbackShell.stdout, fallbackShell.stderr, fallbackShell.exitCode,
                    fallbackShell.timedOut, Collections.singletonList(fallbackPkg),
                    Provider.SINGULAR, false);
            String recovered = fallback.recordsByPackage.get(fallbackPkg).get(Provider.SINGULAR);
            check(fallbackSdid.equals(SelectionExport.singularSdid(recovered)),
                    "separate fallback must recover Hole Collect SDID from an ordinary-named SQLite file");
        } finally {
            deleteTree(root);
        }
    }


    private static void testSingularFallbackReadsLargeUtf16LeUnityAndSqlite() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-utf16-large").toFile();
        try {
            String unityPkg = "com.example.unityutf16";
            String databasePkg = "com.example.sqliteutf16";
            String unitySdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            String databaseSdid = "f0556262-6a39-43f0-8216-f8cef9a32d10";
            File dataRoot = new File(root, "data");

            File unityPrefs = new File(new File(new File(dataRoot, unityPkg), "shared_prefs"),
                    "ordinary_game_preferences.xml");
            check(unityPrefs.getParentFile().mkdirs(),
                    "large Unity SharedPreferences directory should be created");
            StringBuilder unityPayload = new StringBuilder(100000)
                    .append("{\"game_state\":\"")
                    .append("x".repeat(90000))
                    .append("\",\"singular_id\":\"")
                    .append(unitySdid).append("\"}");
            byte[] unityBytes = unityPayload.toString().getBytes(StandardCharsets.UTF_16LE);
            check(unityBytes.length > 65536 && unityBytes.length <= 2097152,
                    "Unity UTF-16LE fixture must exceed 64KB and remain within the 2MB fallback limit");
            Files.write(unityPrefs.toPath(), unityBytes);

            File database = new File(new File(new File(dataRoot, databasePkg), "databases"),
                    "player_cache.db");
            check(database.getParentFile().mkdirs(),
                    "ordinary-named SQLite database directory should be created");
            String sqliteScript = "import sqlite3,sys; "
                    + "db=sqlite3.connect(sys.argv[1]); "
                    + "db.execute(\"PRAGMA encoding='UTF-16le'\"); "
                    + "assert db.execute('PRAGMA encoding').fetchone()[0].lower()=='utf-16le'; "
                    + "db.execute('CREATE TABLE player_state (payload TEXT)'); "
                    + "payload='{\"event\":\"session_start\",\"sdid\":\"'+sys.argv[2]"
                    + "+'\",\"padding\":\"'+'y'*90000+'\"}'; "
                    + "db.execute('INSERT INTO player_state VALUES (?)',(payload,)); "
                    + "db.commit(); db.close()";
            Process sqlite = new ProcessBuilder("python3", "-c", sqliteScript,
                    database.getAbsolutePath(), databaseSdid)
                    .redirectErrorStream(true).start();
            byte[] sqliteOutput = sqlite.getInputStream().readAllBytes();
            int sqliteExit = sqlite.waitFor();
            check(sqliteExit == 0, "UTF-16LE SQLite fixture creation must succeed: "
                    + new String(sqliteOutput, StandardCharsets.UTF_8));
            check(database.length() > 65536L && database.length() <= 2097152L,
                    "SQLite UTF-16LE fixture must exceed 64KB and remain within the 2MB fallback limit");

            String quickCommand = RootAttributionScanner.buildCommandForPaths(
                    Arrays.asList(unityPkg, databasePkg),
                    dataRoot.getAbsolutePath(), new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "system/settings_secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false, Collections.emptyList());
            check(!quickCommand.contains("find ")
                            && quickCommand.contains("[ \"$n\" -lt 65536 ]"),
                    "normal Singular quick scan must retain its 64KB per-file guard and avoid recursive traversal");
            RootShellExecutor.Result quickShell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", quickCommand}, 6000L);
            RootAttributionScanner.Report quick = RootAttributionScanner.parseOutput(
                    quickShell.stdout, quickShell.stderr, quickShell.exitCode, quickShell.timedOut,
                    Arrays.asList(unityPkg, databasePkg), Provider.SINGULAR, false);
            check(RootAttributionScanner.packagesMissingSingularSdid(
                            Arrays.asList(unityPkg, databasePkg), quick)
                            .equals(Arrays.asList(unityPkg, databasePkg)),
                    "large Unity preferences and SQLite stores must be deferred when quick scan has no SDID");

            String fallbackCommand = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Arrays.asList(unityPkg, databasePkg),
                    new File(root, "user").getAbsolutePath(), dataRoot.getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "Android/data").getAbsolutePath(),
                    new File(root, "storage/emulated/0/Android/data").getAbsolutePath(), false);
            check(fallbackCommand.contains("65536")
                            && fallbackCommand.contains("grep -aoEi")
                            && fallbackCommand.contains("grep -aobEi")
                            && fallbackCommand.contains("head -c 16384")
                            && !fallbackCommand.contains("4194305c")
                            && fallbackCommand.contains("/cache")
                            && fallbackCommand.contains("databases"),
                    "fallback must include cache and keep Base64/grep/hex payloads bounded for large Unity and SQLite stores");
            RootShellExecutor.Result fallbackShell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", fallbackCommand}, 15000L);
            RootAttributionScanner.Report fallback = RootAttributionScanner.parseOutput(
                    fallbackShell.stdout, fallbackShell.stderr, fallbackShell.exitCode,
                    fallbackShell.timedOut, Arrays.asList(unityPkg, databasePkg),
                    Provider.SINGULAR, false);
            check(!fallbackShell.timedOut && fallback.commandSucceeded,
                    "UTF-16LE Singular fallback should complete without timing out");
            check(unitySdid.equals(SelectionExport.singularSdid(
                            fallback.recordsByPackage.get(unityPkg).get(Provider.SINGULAR))),
                    "fallback must decode a large ordinary-named Unity preferences XML as UTF-16LE");
            check(databaseSdid.equals(SelectionExport.singularSdid(
                            fallback.recordsByPackage.get(databasePkg).get(Provider.SINGULAR))),
                    "fallback must decode an ordinary-named UTF-16LE SQLite database and recover its SDID");
        } finally {
            deleteTree(root);
        }
    }


    private static void testSingularFallbackUsesPackageDataDirAndGenericUuidKeys() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-real-datadir").toFile();
        try {
            String keyPkg = "com.example.shortkey";
            String hexPkg = "com.example.compacthex";
            String opaquePkg = "com.example.opaqueuuid";
            String keySdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            String hexSdid = "b8cfba2896d8f1589c1f7e2a4b6d8f10";
            String opaqueSdid = "f0556262-6a39-43f0-8216-f8cef9a32d10";

            File realRoot = new File(root, "package-manager-data");
            File keyDir = new File(realRoot, keyPkg);
            File hexDir = new File(realRoot, hexPkg);
            File opaqueDir = new File(realRoot, opaquePkg);
            File keyDb = new File(new File(keyDir, "databases"), "player_cache.db");
            File hexPrefs = new File(new File(hexDir, "shared_prefs"), "ordinary_preferences.xml");
            File opaqueFile = new File(new File(opaqueDir, "files"), "singular-state.bin");
            check(keyDb.getParentFile().mkdirs() && hexPrefs.getParentFile().mkdirs()
                            && opaqueFile.getParentFile().mkdirs(),
                    "PackageManager dataDir fixture directories should be created");

            String sqliteScript = "import sqlite3,sys,json; "
                    + "db=sqlite3.connect(sys.argv[1]); "
                    + "db.execute('CREATE TABLE player_state (payload TEXT)'); "
                    + "payload=json.dumps({'provider':'singular','d':sys.argv[2]}); "
                    + "db.execute('INSERT INTO player_state VALUES (?)',(payload,)); "
                    + "db.commit(); db.close()";
            Process sqlite = new ProcessBuilder("python3", "-c", sqliteScript,
                    keyDb.getAbsolutePath(), keySdid).redirectErrorStream(true).start();
            byte[] sqliteOutput = sqlite.getInputStream().readAllBytes();
            int sqliteExit = sqlite.waitFor();
            check(sqliteExit == 0, "SQLite short-key fixture must be created: "
                    + new String(sqliteOutput, StandardCharsets.UTF_8));

            write(hexPrefs, "{\"provider\":\"singular\",\"id\":\"" + hexSdid + "\"}");
            write(opaqueFile, "{\"provider\":\"singular\",\"opaque_registration\":\""
                    + opaqueSdid + "\"}");

            String command = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Arrays.asList(keyPkg, hexPkg, opaquePkg),
                    new File(root, "unused-user").getAbsolutePath(),
                    new File(root, "unused-data").getAbsolutePath(),
                    new File(root, "unused-user-de").getAbsolutePath(),
                    new File(root, "unused-external").getAbsolutePath(),
                    new File(root, "unused-external-alt").getAbsolutePath(), false);
            check(command.contains("dumpsys package \"$p\"")
                            && command.contains("grep -m1 'dataDir='")
                            && command.contains("scanapp \"$real_d\""),
                    "fallback must resolve and scan PackageManager's actual dataDir");

            String fakeDumpsys = "dumpsys(){ case \"$2\" in "
                    + "'" + keyPkg + "') printf 'dataDir=%s\\n' '" + keyDir.getAbsolutePath() + "' ;; "
                    + "'" + hexPkg + "') printf 'dataDir=%s\\n' '" + hexDir.getAbsolutePath() + "' ;; "
                    + "'" + opaquePkg + "') printf 'dataDir=%s\\n' '" + opaqueDir.getAbsolutePath() + "' ;; "
                    + "esac; }; ";
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", fakeDumpsys + command}, 12000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Arrays.asList(keyPkg, hexPkg, opaquePkg),
                    Provider.SINGULAR, false, false, true);
            check(!shell.timedOut && report.commandSucceeded,
                    "PackageManager dataDir fallback command should complete");
            check(keySdid.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(keyPkg).get(Provider.SINGULAR))),
                    "SQLite JSON short key d must yield the Singular SDID");
            String normalizedHex = "b8cfba28-96d8-f158-9c1f-7e2a4b6d8f10";
            check(normalizedHex.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(hexPkg).get(Provider.SINGULAR))),
                    "32-character hex Singular id must normalize to canonical UUID");
            check(opaqueSdid.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(opaquePkg).get(Provider.SINGULAR))),
                    "UUID without a direct key must be recovered from an explicitly Singular-named file");
        } finally {
            deleteTree(root);
        }
    }

    private static void testSingularFallbackReportsFilesAndRejectsNonSdidUuids() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-failure-diagnostic").toFile();
        try {
            String pkg = "com.example.noattribution";
            File appDir = new File(new File(root, "package-manager-data"), pkg);
            File prefs = new File(appDir, "shared_prefs");
            File databases = new File(appDir, "databases");
            File files = new File(appDir, "files");
            File hidden = new File(files, ".singular");
            check(prefs.mkdirs() && databases.mkdirs() && files.mkdirs() && hidden.mkdirs(),
                    "diagnostic fixture directories should be created");

            String sessionUuid = "11111111-2222-4333-8444-555555555555";
            String eventUuid = "22222222-3333-4444-8555-666666666666";
            String adUnitUuid = "33333333-4444-4555-8666-777777777777";
            String applovinUuid = "44444444-5555-4666-8777-888888888888";
            String unityUuid = "55555555-6666-4777-8888-999999999999";
            String customUuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
            write(new File(prefs, "app_prefs.xml"), "<map><string name=\"state\">active</string></map>");
            write(new File(databases, "game_cache.db"),
                    "{\"provider\":\"singular\","
                            + "\"session_id\":\"" + sessionUuid + "\","
                            + "\"event_id\":\"" + eventUuid + "\","
                            + "\"ad_unit\":\"" + adUnitUuid + "\","
                            + "\"applovin\":\"" + applovinUuid + "\","
                            + "\"unity\":\"" + unityUuid + "\","
                            + "\"custom_user_id\":\"" + customUuid + "\"}");
            write(new File(files, "player_cache.bin"), "no attribution ids in this file");
            write(new File(hidden, "id"), "unreadable-hidden-value");

            String command = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "unused-user").getAbsolutePath(),
                    new File(root, "unused-data").getAbsolutePath(),
                    new File(root, "unused-user-de").getAbsolutePath(),
                    new File(root, "unused-external").getAbsolutePath(),
                    new File(root, "unused-external-alt").getAbsolutePath(), false);
            String fakeDumpsys = "dumpsys(){ if [ \"$2\" = '" + pkg + "' ]; then "
                    + "printf 'dataDir=%s\\n' '" + appDir.getAbsolutePath() + "'; fi; }; ";
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", fakeDumpsys + command}, 9000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, false, false, true);
            RootAttributionScanner.Report primary = new RootAttributionScanner.Report(
                    true, Collections.emptyMap(), Collections.emptyMap(), 1,
                    "ROOT OK • 0 ID RECORDS READ", null, false, true);
            RootAttributionScanner.Report merged = RootAttributionScanner.mergeSingularFallback(
                    primary, report);
            check(merged.diagnostic.contains(".singular/id"),
                    "fallback file inventory must survive merging over primary generic status");

            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records == null || SelectionExport.singularSdid(
                            records.get(Provider.SINGULAR)) == null,
                    "session/event/ad_unit/applovin/unity/custom UUID values must not be accepted as SDID");
            check(report.diagnostic.contains("NO SDID")
                            && report.diagnostic.contains("app_prefs.xml")
                            && report.diagnostic.contains("game_cache.db")
                            && report.diagnostic.contains("player_cache.bin")
                            && report.diagnostic.contains(".singular/id"),
                    "failed Singular extraction must expose normal and hidden relative file paths");
        } finally {
            deleteTree(root);
        }
    }


    private static void testHoleCollectInstallIdIsPromotedToSdid() throws Exception {
        File root = Files.createTempDirectory("renzo-hole-collect-install-id").toFile();
        try {
            String holePkg = "com.ntt.hole.collect.objects";
            String fallbackPkg = "com.example.gamefallback";
            String gaid = "555abaaa-7fb6-4bdf-bbd7-fa72736b48e1";
            String sdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            File dataRoot = new File(root, "data");
            File holePrefs = new File(new File(dataRoot, holePkg), "shared_prefs");
            File fallbackPrefs = new File(new File(dataRoot, fallbackPkg), "shared_prefs");
            File gmsPrefs = new File(new File(root, "gms"), "shared_prefs");
            check(holePrefs.mkdirs() && fallbackPrefs.mkdirs() && gmsPrefs.mkdirs(),
                    "Hole Collect Singular fixture folders should be created");

            // Hole Collect case: SDK primary UUID stored as singular_install_id; no sdid key exists.
            write(new File(holePrefs, "pref-singular-id.xml"),
                    "<map><string name=\"singular_install_id\">" + sdid + "</string></map>");
            // Similar integration: ordinary filename and install_id key require targeted fallback.
            write(new File(fallbackPrefs, "app_runtime.xml"),
                    "{\"install_id\":\"" + sdid + "\"}");
            write(new File(gmsPrefs, "adid_settings.xml"),
                    "<map><string name=\"adid_key\">" + gaid + "</string></map>");

            String quickCommand = RootAttributionScanner.buildCommandForPaths(
                    Arrays.asList(holePkg, fallbackPkg),
                    dataRoot.getAbsolutePath(), new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "system/settings_secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false, Collections.emptyList());
            RootShellExecutor.Result quickShell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", quickCommand}, 5000L);
            RootAttributionScanner.Report quick = RootAttributionScanner.parseOutput(
                    quickShell.stdout, quickShell.stderr, quickShell.exitCode, quickShell.timedOut,
                    Arrays.asList(holePkg, fallbackPkg), Provider.SINGULAR, false);
            check(sdid.equals(SelectionExport.singularSdid(
                            quick.recordsByPackage.get(holePkg).get(Provider.SINGULAR))),
                    "Hole Collect singular_install_id must immediately become the primary SDID");
            check((gaid + "|" + sdid).equals(SelectionExport.buildSingular(
                            quick.deviceGaid, quick.recordsByPackage.get(holePkg).get(Provider.SINGULAR))),
                    "Hole Collect FULL EXPORT must be GAID|promoted Singular ID");
            check(RootAttributionScanner.packagesMissingSingularSdid(
                            Arrays.asList(holePkg, fallbackPkg), quick)
                            .equals(Collections.singletonList(fallbackPkg)),
                    "only the ordinary-name install_id app should continue to targeted fallback");

            String fallbackCommand = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Collections.singletonList(fallbackPkg),
                    new File(root, "user").getAbsolutePath(), dataRoot.getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "Android/data").getAbsolutePath(),
                    new File(root, "storage/emulated/0/Android/data").getAbsolutePath(), false);
            RootAttributionScanner.Report fallback = RootAttributionScanner.parseOutput(
                    runFallbackWithFakeDataDir(fallbackCommand, fallbackPkg,
                            new File(dataRoot, fallbackPkg).getAbsolutePath()),
                    "", 0, false, Collections.singletonList(fallbackPkg),
                    Provider.SINGULAR, false, false, true);
            String fallbackRecord = fallback.recordsByPackage.get(fallbackPkg).get(Provider.SINGULAR);
            check(sdid.equals(SelectionExport.singularSdid(fallbackRecord)),
                    "targeted fallback must promote install_id from an ordinary-named app preference");
            check((gaid + "|" + sdid).equals(SelectionExport.buildSingular(gaid, fallbackRecord)),
                    "ordinary-name fallback Install ID must produce GAID|ID");
        } finally {
            deleteTree(root);
        }
    }

    private static String runFallbackWithFakeDataDir(String fallbackCommand,
                                                     String pkg, String dataDir) throws Exception {
        String fakeDumpsys = "dumpsys(){ if [ \"$2\" = '" + pkg + "' ]; then "
                + "printf 'dataDir=%s\\n' '" + dataDir + "'; fi; }; ";
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", fakeDumpsys + fallbackCommand}, 12000L);
        check(!result.timedOut && result.exitCode == 0,
                "Singular install_id fallback shell must complete");
        return result.stdout;
    }


    private static void testSingularFallbackDecodesBase64UnityHiddenFilesAndRawBlobUuid()
            throws Exception {
        File root = Files.createTempDirectory("renzo-singular-hidden-base64-blob").toFile();
        try {
            String unityPkg = "com.example.playerprefsencoded";
            String hiddenPkg = "com.example.hiddenstore";
            String blobPkg = "com.example.sqliteblob";
            String unitySdid = "a0b62465-023e-4499-8c87-b67e070508d8";
            String hiddenSdid = "f0556262-6a39-43f0-8216-f8cef9a32d10";
            String blobSdid = "8f7d9c31-1e3b-4f45-a9b0-4e245aa32c18";
            File realRoot = new File(root, "package-manager-data");
            File unityDir = new File(realRoot, unityPkg);
            File hiddenDir = new File(realRoot, hiddenPkg);
            File blobDir = new File(realRoot, blobPkg);

            File playerPrefs = new File(new File(unityDir, "shared_prefs"),
                    unityPkg + ".v2.playerprefs.xml");
            check(playerPrefs.getParentFile().mkdirs(), "Unity PlayerPrefs directory should exist");
            String encodedJson = java.util.Base64.getEncoder().encodeToString(
                    ("{\"provider\":\"singular\",\"singular_install_id\":\""
                            + unitySdid + "\"}").getBytes(StandardCharsets.UTF_8));
            write(playerPrefs, "<map><string name=\"opaque_value\">"
                    + encodedJson + "</string></map>");

            File hiddenId = new File(new File(hiddenDir, "files/.singular"), "id");
            check(hiddenId.getParentFile().mkdirs(), "hidden .singular directory should exist");
            String encodedHidden = java.util.Base64.getEncoder().encodeToString(
                    hiddenSdid.getBytes(StandardCharsets.UTF_8));
            write(hiddenId, encodedHidden);

            File database = new File(new File(blobDir, "databases"), "singular-1.db");
            check(database.getParentFile().mkdirs(), "SQLite BLOB directory should exist");
            String sqliteScript = "import sqlite3,sys; "
                    + "db=sqlite3.connect(sys.argv[1]); "
                    + "db.execute('CREATE TABLE singular_state (marker TEXT, value BLOB)'); "
                    + "db.execute('INSERT INTO singular_state VALUES (?,?)',"
                    + "('singular_sdid',bytes.fromhex(sys.argv[2].replace('-','')))); "
                    + "db.commit(); db.close()";
            Process sqlite = new ProcessBuilder("python3", "-c", sqliteScript,
                    database.getAbsolutePath(), blobSdid).redirectErrorStream(true).start();
            byte[] sqliteOutput = sqlite.getInputStream().readAllBytes();
            int sqliteExit = sqlite.waitFor();
            check(sqliteExit == 0, "SQLite raw BLOB fixture creation must succeed: "
                    + new String(sqliteOutput, StandardCharsets.UTF_8));

            String command = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Arrays.asList(unityPkg, hiddenPkg, blobPkg),
                    new File(root, "unused-user").getAbsolutePath(),
                    new File(root, "unused-data").getAbsolutePath(),
                    new File(root, "unused-user-de").getAbsolutePath(),
                    new File(root, "unused-external").getAbsolutePath(),
                    new File(root, "unused-external-alt").getAbsolutePath(), false);
            check(command.contains("-maxdepth 4") && command.contains("65536")
                            && command.contains("grep -aoEi") && command.contains("grep -aobEi")
                            && command.contains("head -c 16384")
                            && !command.contains("4194305c") && command.contains("/cache"),
                    "fallback must include cache and retain hidden traversal, <=64KB Base64, bounded grep/hex");

            String fakeDumpsys = "dumpsys(){ case \"$2\" in "
                    + "'" + unityPkg + "') printf 'dataDir=%s\\n' '" + unityDir.getAbsolutePath() + "' ;; "
                    + "'" + hiddenPkg + "') printf 'dataDir=%s\\n' '" + hiddenDir.getAbsolutePath() + "' ;; "
                    + "'" + blobPkg + "') printf 'dataDir=%s\\n' '" + blobDir.getAbsolutePath() + "' ;; "
                    + "esac; }; ";
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", fakeDumpsys + command}, 15000L);
            check(shell.stdout.contains("files/.singular/id"),
                    "fallback inventory must include hidden relative paths");
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Arrays.asList(unityPkg, hiddenPkg, blobPkg),
                    Provider.SINGULAR, false, false, true);
            check(!shell.timedOut && report.commandSucceeded,
                    "Base64/hidden/SQLite raw BLOB fallback should complete");
            check(unitySdid.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(unityPkg).get(Provider.SINGULAR))),
                    "Base64 JSON stored under unknown Unity PlayerPrefs key must yield SDID");
            check(hiddenSdid.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(hiddenPkg).get(Provider.SINGULAR))),
                    "Base64 UUID inside hidden files/.singular/id must yield SDID");
            check(blobSdid.equals(SelectionExport.singularSdid(
                            report.recordsByPackage.get(blobPkg).get(Provider.SINGULAR))),
                    "16-byte raw UUID BLOB adjacent to singular_sdid in SQLite must yield SDID");
        } finally {
            deleteTree(root);
        }
    }

    private static void testSingularFallbackReadsExtensionlessExternalFilesAndUnityPlayerPrefs()
            throws Exception {
        String pkg = "com.example.singularfixture";

        // An unlabelled extensionless external file contains a Base64 JSON Install ID.
        File externalRoot = Files.createTempDirectory("renzo-singular-external-fallback").toFile();
        try {
            String expectedId = "a0b62465-023e-4499-8c87-b67e070508d8";
            File externalApp = new File(externalRoot, "Android/data/" + pkg);
            File extensionless = new File(new File(externalApp, "files"), "blob");
            check(extensionless.getParentFile().mkdirs(),
                    "Singular extensionless external files directory should be created");
            String json = "{\"install_receipt_id\":\"" + expectedId + "\"}";
            write(extensionless, java.util.Base64.getEncoder().encodeToString(
                    json.getBytes(StandardCharsets.UTF_8)));

            String missingDataDir = new File(externalRoot, "missing-data-dir").getAbsolutePath();
            String command = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(externalRoot, "user").getAbsolutePath(),
                    new File(externalRoot, "data").getAbsolutePath(),
                    new File(externalRoot, "user-de").getAbsolutePath(),
                    new File(externalRoot, "Android/data").getAbsolutePath(),
                    new File(externalRoot, "storage/emulated/0/Android/data").getAbsolutePath(),
                    false);
            String fakeDumpsys = "dumpsys(){ printf 'dataDir=%s\\n' '"
                    + missingDataDir + "'; }; ";
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", fakeDumpsys + command}, 12000L);
            check(!shell.timedOut && shell.exitCode == 0,
                    "Singular extensionless external fallback must finish within its bound");
            check(shell.stdout.contains("files/blob"),
                    "fallback inventory must include an ordinary extensionless external file");

            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, false, false, true);
            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records != null && expectedId.equals(
                            SelectionExport.singularSdid(records.get(Provider.SINGULAR))),
                    "Base64 install_receipt_id in Singular extensionless files/blob must promote to SDID");
        } finally {
            deleteTree(externalRoot);
        }

        // Android 17 device-encrypted Unity preferences with a URL-encoded key name.
        File deRoot = Files.createTempDirectory("renzo-singular-device-encrypted").toFile();
        try {
            String expectedId = "f0556262-6a39-43f0-8216-f8cef9a32d10";
            File prefs = new File(new File(new File(deRoot, "user-de"), pkg),
                    "shared_prefs/UnityPlayer.xml");
            check(prefs.getParentFile().mkdirs(),
                    "Singular device-encrypted Unity preferences directory should be created");
            write(prefs, "<map><string name=\"singular%5Fsdid\">"
                    + expectedId + "</string></map>");

            String command = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(deRoot, "unused-user").getAbsolutePath(),
                    new File(deRoot, "unused-data").getAbsolutePath(),
                    new File(deRoot, "user-de").getAbsolutePath(),
                    new File(deRoot, "unused-external").getAbsolutePath(),
                    new File(deRoot, "unused-external-alt").getAbsolutePath(), false);
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", "dumpsys(){ :; }; " + command}, 12000L);
            check(!shell.timedOut && shell.exitCode == 0,
                    "Singular device-encrypted Unity fallback must complete");
            check(shell.stdout.contains("UnityPlayer.xml"),
                    "fallback must reach UnityPlayer.xml under /data/user_de/0");

            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, false, false, true);
            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records != null && expectedId.equals(
                            SelectionExport.singularSdid(records.get(Provider.SINGULAR))),
                    "URL-encoded singular_sdid in Singular UnityPlayer.xml must be decoded");
        } finally {
            deleteTree(deRoot);
        }

        // Small, hidden, extensionless app-private file encoded as UTF-16LE.
        File privateRoot = Files.createTempDirectory("renzo-singular-private-utf16").toFile();
        try {
            String expectedId = "d51c93f0-7d2a-4c18-8f61-2b7e3a9c504d";
            File dataRoot = new File(privateRoot, "data");
            File hiddenState = new File(new File(new File(dataRoot, pkg), "files"),
                    ".renzo_state");
            check(hiddenState.getParentFile().mkdirs(),
                    "Singular private files directory should be created");
            String encoded = "%7B%22install_receipt_id%22%3A%22"
                    + expectedId + "%22%7D";
            Files.write(hiddenState.toPath(), encoded.getBytes(StandardCharsets.UTF_16LE));

            String fallbackCommand = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(privateRoot, "user").getAbsolutePath(),
                    dataRoot.getAbsolutePath(),
                    new File(privateRoot, "user-de").getAbsolutePath(),
                    new File(privateRoot, "Android/data").getAbsolutePath(),
                    new File(privateRoot, "storage/emulated/0/Android/data").getAbsolutePath(),
                    false);
            String output = runFallbackWithFakeDataDir(
                    fallbackCommand, pkg, new File(dataRoot, pkg).getAbsolutePath());
            check(output.contains("RENZO_FILE_BASE64_BEGIN")
                            && output.contains(hiddenState.getAbsolutePath()),
                    "Singular fallback must read small hidden extensionless app-private files");

            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    output, "", 0, false, Collections.singletonList(pkg),
                    Provider.SINGULAR, false, false, true);
            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records != null && expectedId.equals(
                            SelectionExport.singularSdid(records.get(Provider.SINGULAR))),
                    "small UTF-16LE URL-encoded install_receipt_id must promote to Singular SDID");
        } finally {
            deleteTree(privateRoot);
        }
    }

    private static void testAppsFlyerFastPathRestrictsUserAgentDiscovery() throws Exception {
        File root = Files.createTempDirectory("renzo-appsflyer-ua-fast").toFile();
        try {
            String pkg = "com.example.fastafua";
            String appsFlyerId = "1796949126029-1637629618168457246";
            String cachedAid = "cached-android-id-123456";
            String userAgent = "Mozilla/5.0 (Android; WebView Fast Fixture) AppleWebKit/537.36";
            File prefs = new File(new File(new File(root, "data"), pkg), "shared_prefs");
            File gmsPrefs = new File(new File(root, "gms"), "shared_prefs");
            File system = new File(root, "system");
            check(prefs.mkdirs() && gmsPrefs.mkdirs() && system.mkdirs(),
                    "AppsFlyer UA fast-path fixture folders should be created");

            write(new File(prefs, "appsflyer-data.xml"),
                    "<map><string name=\"AF_INSTALLATION\">" + appsFlyerId
                            + "</string><string name=\"androidIdCached\">" + cachedAid + "</string></map>");
            write(new File(prefs, "webview_preferences.xml"),
                    "<map><string name=\"userAgent\">" + userAgent + "</string></map>");
            write(new File(prefs, "firebase_prefs.xml"),
                    "<map><string name=\"userAgent\">Mozilla/5.0 (Firebase Should Be Skipped)</string></map>");
            write(new File(prefs, "ordinary_unrelated.xml"),
                    "<map><string name=\"userAgent\">Mozilla/5.0 (Unrelated Should Be Skipped)</string></map>");
            StringBuilder oversized = new StringBuilder(40000)
                    .append("<map><string name=\"userAgent\">Mozilla/5.0 (Oversized Should Be Skipped)</string><string name=\"padding\">")
                    .append("x".repeat(40000)).append("</string></map>");
            write(new File(prefs, "browser_prefs.xml"), oversized.toString());
            write(new File(gmsPrefs, "adid_settings.xml"),
                    "<map><string name=\"adid_key\">55062214-6f9f-47ca-8740-222d6a6e12bb</string></map>");
            write(new File(system, "settings_ssaid.xml"),
                    "<settings><setting name=\"user\">bc08b04e44dbfb73</setting></settings>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(system, "settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(system, "settings_secure.xml").getAbsolutePath(),
                    false, Provider.APPSFLYER, false, Collections.emptyList());
            check(command.contains("*appsflyer*") && command.contains("*webview*")
                            && command.contains("*browser*") && command.contains("*prefs*"),
                    "AppsFlyer UA lookup must target only SDK/WebView/browser/prefs filename patterns");
            check(command.contains("32768") && command.contains("-lt 32768")
                            && command.contains("*google_app_measurement*")
                            && command.contains("*facebook*") && command.contains("*firebase*")
                            && command.contains("*applovin*"),
                    "AppsFlyer UA candidates must be smaller than 32KB and exclude analytics/ad files");
            check(!command.contains("for f in \"$root/\"*.xml"),
                    "AppsFlyer UA lookup must not grep every shared_prefs XML file");
            int uaCall = command.lastIndexOf("ua \"$b/$p/shared_prefs\"");
            check(command.contains("appsflyer-data.xml") && command.contains("AF_INSTALLATION")
                            && command.contains("adid_settings.xml") && command.contains("settings_ssaid.xml")
                            && uaCall > command.indexOf("adid_settings.xml")
                            && uaCall > command.indexOf("settings_ssaid.xml"),
                    "fixed AppsFlyer/GAID/SSAID files must be read before the bounded UA search");

            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 5000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.APPSFLYER, false);
            String record = report.recordsByPackage.get(pkg).get(Provider.APPSFLYER);
            check(appsFlyerId.equals(SelectionExport.appsFlyerId(record)),
                    "AppsFlyer ID must still be extracted from the directly-read fixed file");
            check(userAgent.equals(SelectionExport.userAgent(record)),
                    "small WebView preferences UA must be found by the targeted lookup");
            check(!shell.stdout.contains("firebase_prefs.xml")
                            && !shell.stdout.contains("ordinary_unrelated.xml")
                            && !shell.stdout.contains("browser_prefs.xml"),
                    "excluded, unrelated, and oversized XML files must not be transferred");
        } finally {
            deleteTree(root);
        }
    }

    private static void testAppsFlyerNoXmlUaIsCompletedByRuntimeAgent() throws Exception {
        File root = Files.createTempDirectory("renzo-appsflyer-no-xml-ua").toFile();
        try {
            String pkg = "com.example.coinmaster";
            String gaid = "55062214-6f9f-47ca-8740-222d6a6e12bb";
            String appsFlyerId = "1796960460394-4887854623641372458";
            String aid = "b8cfba2896d8f158";
            String systemUa = "Mozilla/5.0 (Linux; Android 17; Pixel 6) AppleWebKit/537.36 Mobile Safari/537.36";
            File prefs = new File(new File(new File(root, "data"), pkg), "shared_prefs");
            File system = new File(root, "system");
            File gmsPrefs = new File(new File(root, "gms"), "shared_prefs");
            check(prefs.mkdirs() && system.mkdirs() && gmsPrefs.mkdirs(),
                    "AppsFlyer no-UA fixture folders should be created");
            write(new File(prefs, "appsflyer-data.xml"),
                    "<map><string name=\"AF_INSTALLATION\">" + appsFlyerId
                            + "</string><string name=\"androidIdCached\">" + aid + "</string></map>");
            write(new File(gmsPrefs, "adid_settings.xml"),
                    "<map><string name=\"adid_key\">" + gaid + "</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(system, "settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(system, "settings_secure.xml").getAbsolutePath(),
                    false, Provider.APPSFLYER, false);
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 3500L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.APPSFLYER, false);
            String rawRecord = report.recordsByPackage.get(pkg).get(Provider.APPSFLYER);
            check(SelectionExport.userAgent(rawRecord) == null,
                    "AppsFlyer raw record must remain without UA when app XML stores none");
            String runtimeUa = SelectionExport.defaultUserAgent("", systemUa);
            String completed = SelectionExport.withDefaultUserAgent(rawRecord, runtimeUa);
            check((gaid + "|" + appsFlyerId + "|" + aid + "|" + systemUa)
                            .equals(SelectionExport.build(report.deviceGaid, completed)),
                    "Coin Master Full Export must complete from device runtime UA without XML UA");
        } finally {
            deleteTree(root);
        }
    }

    private static void testJavaParsesAppsFlyerAndSingularFiles() throws Exception {
        File root = Files.createTempDirectory("renzo-direct-read").toFile();
        try {
            String pkg = "com.example.animals";
            File app = new File(new File(root, "data"), pkg);
            File prefs = new File(app, "shared_prefs");
            File noBackup = new File(app, "no_backup");
            File gms = new File(root, "gms");
            File gmsPrefs = new File(gms, "shared_prefs");
            File system = new File(root, "system");
            check(prefs.mkdirs() && noBackup.mkdirs() && gmsPrefs.mkdirs() && system.mkdirs(),
                    "fixture directories should be created");

            write(new File(prefs, "appsflyer-data.xml"),
                    "<map><string name=\"AF_INSTALLATION\">1796949126029-1637629618168457246</string>"
                    + "<string name=\"androidIdCached\">cached-android-id-12345678</string>"
                    + "<string name=\"userAgent\">Mozilla/5.0 (Linux; Android 13; Test Device) AppleWebKit/537.36</string>"
                    + "</map>");
            write(new File(prefs, "pref-singular-id.xml"),
                    "<map><string name=\"sdid\">singular-sdid-12345678</string>"
                    + "<string name=\"custom_user_id\">custom-player-12345678</string></map>");
            write(new File(prefs, "singular-pref-session.xml"),
                    "<map><string name=\"install_id\">singular-install-12345678</string>"
                    + "<string name=\"aifa\">55062214-6f9f-47ca-8740-222d6a6e12bb</string></map>");
            write(new File(system, "settings_ssaid.xml"),
                    "<settings><setting id=\"12\" name=\"android_id\" package=\"" + pkg
                            + "\" value=\"per-app-ssa-id-12345678\" /></settings>");
            write(new File(gmsPrefs, "adid_settings.xml"),
                    "<map><string name=\"adid_key\">55062214-6f9f-47ca-8740-222d6a6e12bb</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(system, "settings_ssaid.xml").getAbsolutePath(),
                    gms.getAbsolutePath(), new File(system, "settings_secure.xml").getAbsolutePath(),
                    false, "all", false);
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 2500L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg));

            check(report.rootAvailable && report.commandSucceeded,
                    "fixture shell must return the root marker and success status");
            check(report.scannedPackages == 1, "one selected app directory should be counted");
            check("55062214-6f9f-47ca-8740-222d6a6e12bb".equals(report.deviceGaid),
                    "GAID must be parsed from adid_settings.xml in Java");

            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records != null, "raw provider files must produce records");
            String af = records.get(Provider.APPSFLYER);
            check("1796949126029-1637629618168457246".equals(SelectionExport.appsFlyerId(af)),
                    "AppsFlyer ID must be parsed from AF_INSTALLATION in the raw XML");
            check("cached-android-id-12345678".equals(SelectionExport.androidId(af)),
                    "androidIdCached must take precedence over per-app SSAID when present");
            check(SelectionExport.userAgent(af).startsWith("Mozilla/5.0"),
                    "real User-Agent must be preserved from the raw file");
            check(("55062214-6f9f-47ca-8740-222d6a6e12bb"
                    + "|1796949126029-1637629618168457246|cached-android-id-12345678|"
                    + SelectionExport.userAgent(af)).equals(SelectionExport.build(report.deviceGaid, af)),
                    "Full Export must remain GAID|AppsFlyer ID|AID|UA");

            String singular = records.get(Provider.SINGULAR);
            check("singular-sdid-12345678".equals(SelectionExport.singularSdid(singular)),
                    "Singular SDID must be parsed from raw SharedPreferences");
            check("singular-install-12345678".equals(
                            SelectionExport.singularInstallId(singular)),
                    "explicit singular-pref-session.xml must populate INSTALL ID in the first pass");
            check(!"custom-player-12345678".equals(SelectionExport.singularSdid(singular)),
                    "custom_user_id must never be treated as SDID");
        } finally {
            deleteTree(root);
        }
    }

    private static void testRawInstallationFallbackAndCachedAid() throws Exception {
        File root = Files.createTempDirectory("renzo-af-install").toFile();
        try {
            String pkg = "com.example.raw";
            File app = new File(new File(root, "data"), pkg);
            File prefs = new File(app, "shared_prefs");
            File files = new File(app, "files");
            check(prefs.mkdirs() && files.mkdirs(), "raw fixture directories should be created");
            write(new File(prefs, "appsflyer-data.xml"),
                    "<map><string name=\"androidIdCached\">cached-only-android-id-123456</string>"
                    + "<string name=\"ua\">Mozilla/5.0 (Android; Raw Fixture)</string></map>");
            write(new File(files, "AF_INSTALLATION"),
                    "1796949126029-1637629618168457246\n");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Arrays.asList(pkg), new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "secure.xml").getAbsolutePath(),
                    false, Provider.APPSFLYER, false);
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 2500L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg));
            String record = report.recordsByPackage.get(pkg).get(Provider.APPSFLYER);
            check("1796949126029-1637629618168457246".equals(
                    SelectionExport.appsFlyerId(record)),
                    "AF_INSTALLATION file contents must be a fallback source");
            check("cached-only-android-id-123456".equals(SelectionExport.androidId(record)),
                    "androidIdCached must remain a valid AID fallback");
            check(SelectionExport.userAgent(record).startsWith("Mozilla/5.0"),
                    "UA must be read without synthesizing a device User-Agent");
        } finally {
            deleteTree(root);
        }
    }

    private static void testFastScanSkipsSystemSsaidAndPreservesCachedAidAndGaid() throws Exception {
        File root = Files.createTempDirectory("renzo-fast-no-system-ssaid").toFile();
        try {
            String pkg = "com.example.fastgame";
            File app = new File(new File(root, "data"), pkg);
            File prefs = new File(app, "shared_prefs");
            File system = new File(root, "system");
            File gmsPrefs = new File(new File(root, "gms"), "shared_prefs");
            check(prefs.mkdirs() && system.mkdirs() && gmsPrefs.mkdirs(),
                    "fast-path fixture directories should be created");

            String gaid = "55062214-6f9f-47ca-8740-222d6a6e12bb";
            String appsFlyerId = "1796949126029-1637629618168457246";
            String cachedAid = "cached-android-id-123456";
            String userAgent = "Mozilla/5.0 (Android; Fast Fixture)";
            write(new File(prefs, "appsflyer-data.xml"),
                    "<map><string name=\"AF_INSTALLATION\">" + appsFlyerId
                    + "</string><string name=\"androidIdCached\">" + cachedAid
                    + "</string><string name=\"ua\">" + userAgent + "</string></map>");
            // This binary system file deliberately exists but must not be read by the fast command.
            Files.write(new File(system, "settings_ssaid.xml").toPath(),
                    createAbxSsaid(pkg, "bc08b04e44dbfb73"));
            write(new File(gmsPrefs, "adid_settings.xml"),
                    "<map><string name=\"adid_key\">" + gaid + "</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(system, "settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(system, "settings_secure.xml").getAbsolutePath(),
                    false, "all", false);
            check(command.contains("RENZO_FILE_BASE64_BEGIN")
                            && command.contains("settings_ssaid.xml")
                            && command.contains("base64")
                            && !command.contains("grep -F")
                            && !command.contains("abx2xml")
                            && !command.contains("emit_encoded_ssaid"),
                    "fast su command must transport ABX SSAID intact without shell text grep");
            check(command.contains("adid_settings.xml"),
                    "fast su command must retain the readable GMS preferences file for GAID");

            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 2500L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg));
            String record = report.recordsByPackage.get(pkg).get(Provider.APPSFLYER);
            check(appsFlyerId.equals(SelectionExport.appsFlyerId(record)),
                    "AppsFlyer ID must still be read from AF_INSTALLATION");
            check(cachedAid.equals(SelectionExport.androidId(record)),
                    "AID must still come from the app's cached androidIdCached field");
            check(userAgent.equals(SelectionExport.userAgent(record)),
                    "AppsFlyer User-Agent must still be read from app preferences");
            check(gaid.equals(report.deviceGaid),
                    "GAID must still be read from the plain adid_settings.xml file");
            check((gaid + "|" + appsFlyerId + "|" + cachedAid + "|" + userAgent)
                            .equals(SelectionExport.build(report.deviceGaid, record)),
                    "Full Export must remain GAID|AppsFlyer ID|AID|UA");
            check(shell.stdout.contains("RENZO_FILE_BASE64_BEGIN"),
                    "fast shell output must transport the ABX settings_ssaid.xml payload");
        } finally {
            deleteTree(root);
        }
    }

    private static void testAppsFlyerReadsAbxSsaidWhenCachedAidIsMissing() throws Exception {
        File root = Files.createTempDirectory("renzo-appsflyer-abx-ssaid").toFile();
        try {
            String pkg = "com.example.mistplay";
            String gaid = "555abaaa-7fb6-4bdf-bbd7-fa72736b48e1";
            String appsFlyerId = "1797037084869-3499263395618405169";
            String aid = "b8cfba2896d8f158";
            String ua = "Mozilla/5.0 (Linux; Android 17; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36";

            File prefs = new File(new File(new File(root, "data"), pkg), "shared_prefs");
            File users = new File(new File(root, "system"), "users/0");
            File gmsPrefs = new File(new File(root, "gms"), "shared_prefs");
            check(prefs.mkdirs() && users.mkdirs() && gmsPrefs.mkdirs(),
                    "Mistplay ABX fixture folders should be created");
            write(new File(prefs, "appsflyer-data.xml"),
                    "<map><string name=\"AF_INSTALLATION\">" + appsFlyerId
                            + "</string><string name=\"user_agent\">" + ua + "</string></map>");
            Files.write(new File(users, "settings_ssaid.xml").toPath(),
                    createAbxSsaid(pkg, aid));
            write(new File(gmsPrefs, "adid_settings.xml"),
                    "<map><string name=\"adid_key\">" + gaid + "</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(users, "settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "system/settings_secure.xml").getAbsolutePath(),
                    false, Provider.APPSFLYER, false);
            check(command.contains("RENZO_FILE_BASE64_BEGIN")
                            && !command.contains("grep -F")
                            && command.contains("/settings_ssaid.xml"),
                    "AppsFlyer shell must send ABX SSAID to Java intact");
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 4000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.APPSFLYER, false);
            String record = report.recordsByPackage.get(pkg).get(Provider.APPSFLYER);
            check(aid.equals(SelectionExport.androidId(record)),
                    "AppsFlyer AID must be decoded from settings_ssaid.xml ABX when androidIdCached is absent");
            check((gaid + "|" + appsFlyerId + "|" + aid + "|" + ua)
                            .equals(SelectionExport.build(report.deviceGaid, record)),
                    "Mistplay FULL EXPORT must complete as GAID|AppsFlyer ID|AID|UA from ABX AID");
        } finally {
            deleteTree(root);
        }
    }

    private static void testFastScanRestoresPerAppSsaidFallback() throws Exception {
        File root = Files.createTempDirectory("renzo-fast-per-app-ssaid").toFile();
        try {
            String pkg = "com.example.ssaidgame";
            File prefs = new File(new File(new File(root, "data"), pkg), "shared_prefs");
            File system = new File(root, "system");
            File gmsPrefs = new File(new File(root, "gms"), "shared_prefs");
            check(prefs.mkdirs() && system.mkdirs() && gmsPrefs.mkdirs(),
                    "AppsFlyer SSAID fallback fixture directories should be created");

            String gaid = "55062214-6f9f-47ca-8740-222d6a6e12bb";
            String appsFlyerId = "1796960460394-4887854623641372458";
            String perAppSsaid = "b8cfba2896d8f158";
            String userAgent = "Mozilla/5.0 (Linux; Android 17; Pixel 6) AppleWebKit/537.36 Mobile Safari/537.36";
            write(new File(prefs, "appsflyer-data.xml"),
                    "<map><string name=\"AF_INSTALLATION\">" + appsFlyerId
                            + "</string></map>");
            write(new File(prefs, "webview-session-prefs.xml"),
                    "<map><string name=\"user_agent\">" + userAgent + "</string></map>");
            write(new File(system, "settings_ssaid.xml"),
                    "<settings>\n"
                            + "<setting name=\"android_id\" package=\"" + pkg
                            + "\" value=\"" + perAppSsaid + "\" />\n"
                            + "<setting name=\"android_id\" package=\"com.example.othergame\" value=\"deadbeefdeadbeef\" />\n"
                            + "</settings>");
            write(new File(gmsPrefs, "adid_settings.xml"),
                    "<map><string name=\"adid_key\">" + gaid + "</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(system, "settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(system, "settings_secure.xml").getAbsolutePath(),
                    false, Provider.APPSFLYER, false);
            check(command.contains("RENZO_FILE_BASE64_BEGIN")
                            && command.contains("settings_ssaid.xml")
                            && command.contains("grep -qaiF")
                            && !command.contains("grep -F"),
                    "AppsFlyer fast path must transfer ABX SSAID and search app XML for UA");
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 4000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.APPSFLYER, false);
            String record = report.recordsByPackage.get(pkg).get(Provider.APPSFLYER);

            check(perAppSsaid.equals(SelectionExport.androidId(record)),
                    "per-app SSAID must fill AID when androidIdCached is missing");
            check(gaid.equals(report.deviceGaid),
                    "AppsFlyer-only scan must retrieve device GAID for Full Export");
            check((gaid + "|" + appsFlyerId + "|" + perAppSsaid + "|" + userAgent)
                            .equals(SelectionExport.build(report.deviceGaid, record)),
                    "per-app SSAID must complete GAID|AppsFlyer ID|AID|UA Full Export");
            check(shell.stdout.contains("RENZO_FILE_BASE64_BEGIN"),
                    "shell output must contain complete settings_ssaid.xml payload for Java ABX decoding");
        } finally {
            deleteTree(root);
        }
    }

    private static void testDeepScanDiscoversSingularInstallId() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-deep").toFile();
        try {
            String pkg = "com.example.singular";
            File app = new File(new File(root, "data"), pkg);
            File prefs = new File(app, "shared_prefs");
            File files = new File(app, "files");
            File databases = new File(app, "databases");
            File noBackup = new File(app, "no_backup");
            check(prefs.mkdirs() && files.mkdirs() && databases.mkdirs() && noBackup.mkdirs(),
                    "deep-scan fixture directories should be created");

            String sdid = "8f7d9c31-1e3b-4f45-a9b0-4e245aa32c18";
            String installId = "1a6f2c9d-8a42-4c31-9d77-3c9d8c6a1b24";
            String encodedPrefs = "%7B%22singular_id%22%3A%22" + sdid + "%22%7D";
            StringBuilder playerPrefs = new StringBuilder(170000)
                    .append("<map><string name=\"unity_state\">")
                    .append(encodedPrefs).append("</string><string name=\"noise\">");
            for (int i = 0; i < 150000; i++) playerPrefs.append('x');
            playerPrefs.append("</string></map>");
            write(new File(prefs, pkg + ".v2.playerprefs.xml"), playerPrefs.toString());

            for (int i = 0; i < 25; i++) {
                write(new File(files, "cache-" + i + ".bin"), "cache-entry-" + i);
            }
            write(new File(noBackup, "custom-values.txt"),
                    "custom_user_id=99999999-9999-4999-8999-999999999999");

            // Build a real SQLite database whose __INSTALL__ JSON payload exceeds 128KB.
            String sqliteScript = "import sqlite3,sys; "
                    + "db=sqlite3.connect(sys.argv[1]); "
                    + "db.execute('CREATE TABLE singular_events (event_name TEXT, payload TEXT)'); "
                    + "payload='{\"event\":\"__INSTALL__\",\"install_id\":\"'+sys.argv[2]"
                    + "+'\",\"sdid\":\"'+sys.argv[3]+'\",\"filler\":\"'+'x'*150000+'\"}'; "
                    + "db.execute('INSERT INTO singular_events VALUES (?,?)',('__INSTALL__',payload)); "
                    + "db.commit(); db.close()";
            Process sqlite = new ProcessBuilder("python3", "-c", sqliteScript,
                    new File(databases, "singular-1.db").getAbsolutePath(), installId, sdid)
                    .redirectErrorStream(true).start();
            byte[] sqliteOutput = sqlite.getInputStream().readAllBytes();
            int sqliteExit = sqlite.waitFor();
            check(sqliteExit == 0, "Python sqlite3 fixture creation must succeed: "
                    + new String(sqliteOutput, StandardCharsets.UTF_8));
            check(new File(databases, "singular-1.db").length() > 131072L,
                    "SQLite fixture must exceed the old 128KB scan limit");

            write(new File(databases, "singular-1.db-wal"),
                    "{\"event\":\"session_start\",\"install_receipt_id\":\""
                            + installId + "\"}");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, true);
            System.out.println("Singular deep su -c length=" + command.length());
            check(command.length() < 3000,
                    "one-app deep scan command length=" + command.length() + " must stay compact");
            check(command.contains("4194304") && !command.contains("count=$((count+1))"),
                    "deep scan must keep the 4MB per-file limit without a file-count limit");
            check(command.contains("find " + (char) 34 + "$d/shared_prefs" + (char) 34)
                            && command.contains("databases") && command.contains("rf(){"),
                    "deep mode must search Unity PlayerPrefs and SQLite using whole-file transport");
            check(command.contains("sqlite3 -readonly") && !command.contains("grep -aoE"),
                    "SQLite must use sqlite dump when available, not regex snippets");
            String quickCommand = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, false);
            check(!quickCommand.contains("find "),
                    "normal quick scans must remain free of recursive file discovery");

            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 12000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, true);
            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records != null && records.containsKey(Provider.SINGULAR),
                    "deep scan should detect a Singular provider record");
            check(sdid.equals(SelectionExport.singularSdid(records.get(Provider.SINGULAR))),
                    "URL-encoded Unity PlayerPrefs / SQLite payload must yield SDID");
            check(SelectionExport.singularInstallId(records.get(Provider.SINGULAR)) == null,
                    "automatic deep scan must keep Install ID click-only");
            RootAttributionScanner.Report clickReport = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, true, true);
            Map<String, String> clickRecords = clickReport.recordsByPackage.get(pkg);
            check(installId.equals(SelectionExport.singularInstallId(clickRecords.get(Provider.SINGULAR))),
                    "explicit Install ID scan must parse SQLite __INSTALL__ payload");
            check(!"99999999-9999-4999-8999-999999999999".equals(
                            SelectionExport.singularSdid(records.get(Provider.SINGULAR)))
                            && !"99999999-9999-4999-8999-999999999999".equals(
                            SelectionExport.singularInstallId(records.get(Provider.SINGULAR))),
                    "custom_user_id must never be substituted for SDID or Install ID");
        } finally {
            deleteTree(root);
        }
    }

    private static void testSingularBase64Payload() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-base64").toFile();
        try {
            String pkg = "com.example.base64game";
            File app = new File(new File(root, "data"), pkg);
            File prefs = new File(app, "shared_prefs");
            check(prefs.mkdirs(), "Base64 fixture shared preferences should be created");
            String installId = "2b7d3e41-6f85-4c11-a8a7-12d2b3219c44";
            String json = "{\"singular_install_id\":\"" + installId + "\"}";
            String encoded = java.util.Base64.getEncoder().encodeToString(
                    json.getBytes(StandardCharsets.UTF_8));
            write(new File(prefs, "com.singular.sdk.prefs.xml"),
                    "<map><string name=\"state\">" + encoded + "</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, true);
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 4000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, true, true);
            String record = report.recordsByPackage.get(pkg).get(Provider.SINGULAR);
            check(installId.equals(SelectionExport.singularInstallId(record)),
                    "Base64-wrapped SDK JSON must yield the Singular Install ID");
        } finally {
            deleteTree(root);
        }
    }


    private static void testAppBinaryXmlSingularValues() throws Exception {
        File root = Files.createTempDirectory("renzo-singular-abx").toFile();
        try {
            String pkg = "com.example.abxgame";
            File prefs = new File(new File(new File(root, "data"), pkg), "shared_prefs");
            check(prefs.mkdirs(), "ABX app shared preferences should be created");
            String sdid = "c871ca42-32fe-45e3-9f68-9cb311fd4d2e";
            String installId = "ad34d8e1-8f11-4d37-bf43-79c873c1d650";
            Files.write(new File(prefs, "singular-pref-session.xml").toPath(),
                    createAbxPreferences(sdid, installId));
            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg), new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(), new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(), new File(root, "secure.xml").getAbsolutePath(),
                    false, Provider.SINGULAR, true);
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 5000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), Provider.SINGULAR, true, true);
            String record = report.recordsByPackage.get(pkg).get(Provider.SINGULAR);
            check(sdid.equals(SelectionExport.singularSdid(record)), "ABX must decode SDID");
            check(installId.equals(SelectionExport.singularInstallId(record)), "explicit card scan must decode Install ID");
        } finally {
            deleteTree(root);
        }
    }

    private static byte[] createDataStorePreferences(String key, String value) throws Exception {
        ByteArrayOutputStream valueProto = new ByteArrayOutputStream();
        writeProtoBytes(valueProto, 5, value.getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream entry = new ByteArrayOutputStream();
        writeProtoBytes(entry, 1, key.getBytes(StandardCharsets.UTF_8));
        writeProtoBytes(entry, 2, valueProto.toByteArray());
        ByteArrayOutputStream preferences = new ByteArrayOutputStream();
        writeProtoBytes(preferences, 1, entry.toByteArray());
        return preferences.toByteArray();
    }

    private static void writeProtoBytes(ByteArrayOutputStream output, int field, byte[] value)
            throws Exception {
        writeProtoVarint(output, ((long) field << 3) | 2L);
        writeProtoVarint(output, value.length);
        output.write(value);
    }

    private static void writeProtoVarint(ByteArrayOutputStream output, long value)
            throws Exception {
        while ((value & ~0x7fL) != 0L) {
            output.write((int) ((value & 0x7fL) | 0x80L));
            value >>>= 7;
        }
        output.write((int) value);
    }

    private static byte[] createAbxPreferences(String sdid, String installId) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        java.util.List<String> interned = new java.util.ArrayList<>();
        output.write(new byte[]{0x41, 0x42, 0x58, 0x00});
        output.writeByte(0x10);
        writeAbxStartTag(output, interned, "map");
        writeAbxStartTag(output, interned, "string");
        writeAbxStringAttribute(output, interned, "name", "sdid");
        output.writeByte(0x24); output.writeUTF(sdid);
        writeAbxEndTag(output, interned, "string");
        writeAbxStartTag(output, interned, "string");
        writeAbxStringAttribute(output, interned, "name", "install_id");
        output.writeByte(0x24); output.writeUTF(installId);
        writeAbxEndTag(output, interned, "string");
        writeAbxEndTag(output, interned, "map");
        output.writeByte(0x11);
        output.flush();
        return bytes.toByteArray();
    }

    private static void testGenericUnityFilesDoNotMasqueradeAsSingular() throws Exception {
        File root = Files.createTempDirectory("renzo-adjust-vs-generic-unity").toFile();
        try {
            String pkg = "com.example.adjustunity";
            File app = new File(new File(root, "data"), pkg);
            File prefs = new File(app, "shared_prefs");
            File databases = new File(app, "databases");
            File files = new File(app, "files");
            check(prefs.mkdirs() && databases.mkdirs() && files.mkdirs(),
                    "generic Unity fixture folders should be created");
            write(new File(prefs, "appsflyer-data.xml"), "<map/>");
            write(new File(prefs, "pref-singular-id.xml"), "<map/>");
            write(new File(prefs, pkg + ".v2.playerprefs.xml"),
                    "<map><string name=\"player_state\">active</string></map>");
            write(new File(databases, "game.db"),
                    "{\"device_id\":\"generic-device-123456\",\"install_id\":\"generic-install-123456\"}");
            write(new File(files, "generic.bin"),
                    "{\"session_id\":\"generic-session-123456\",\"value\":1}");
            write(new File(prefs, "AdjustIoActivityState.xml"),
                    "<map><string name=\"trackerEnabled\">true</string></map>");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg), new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(), new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(), new File(root, "secure.xml").getAbsolutePath(),
                    false, "all", true);
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 8000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), "all", true);
            java.util.Set<String> found = report.providersByPackage.get(pkg);
            check(found != null && found.contains(Provider.ADJUST),
                    "real Adjust file evidence must be retained");
            check(!found.contains(Provider.APPSFLYER) && !found.contains(Provider.SINGULAR),
                    "empty first-party prefs and generic Unity files must not create fake providers");
            Map<String, String> records = report.recordsByPackage.get(pkg);
            check(records == null || (!records.containsKey(Provider.APPSFLYER)
                            && !records.containsKey(Provider.SINGULAR)),
                    "generic device_id/install_id/session_id values must not become attribution IDs");
        } finally {
            deleteTree(root);
        }
    }

    private static void testAdjustArtifactsAreDetectedWithoutFirstPartyIds() throws Exception {
        File root = Files.createTempDirectory("renzo-adjust-storage").toFile();
        try {
            String pkg = "in.playsimple.triple.tile.matchgame.pair.three.puzzle.object.royale";
            File appRoot = new File(new File(root, "data"), pkg);
            File prefs = new File(appRoot, "shared_prefs");
            File files = new File(appRoot, "files");
            File noBackup = new File(appRoot, "no_backup");
            check(prefs.mkdirs() && files.mkdirs() && noBackup.mkdirs(),
                    "Adjust shared_prefs/files/no_backup should be created");
            write(new File(prefs, "adjust_preferences.xml"),
                    "<map><string name=\"adid\">adjust-adid-value</string></map>");
            write(new File(prefs, "AdjustIoPreferences.xml"),
                    "<map><string name=\"gps_adid\">12345678-1234-1234-1234-123456789abc</string></map>");
            write(new File(prefs, "AdjustIoActivityState.xml"),
                    "<map><string name=\"trackerEnabled\">true</string></map>");
            write(new File(prefs, "AdjustIoPackageQueue.xml"),
                    "<map><string name=\"queue\">[]</string></map>");
            write(new File(files, "AdjustIoSessionCallbackParameters"), "callback=present");
            write(new File(noBackup, "AdjustIoSessionPartnerParameters"), "partner=present");
            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg), new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(), new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(), new File(root, "secure.xml").getAbsolutePath(),
                    false, "all", false);
            check(command.contains("adjust_preferences.xml")
                            && command.contains("AdjustIoPreferences.xml")
                            && command.contains("AdjustIoActivityState.xml")
                            && command.contains("AdjustIoPackageQueue.xml")
                            && command.contains("files/AdjustIoSessionCallbackParameters")
                            && command.contains("no_backup/AdjustIoSessionPartnerParameters"),
                    "all-provider scan must include the known Adjust preference files");
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 5000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), "all", false);
            check(report.providersByPackage.get(pkg).contains(Provider.ADJUST),
                    "Adjust app-private preferences must identify Adjust");
            check(!report.providersByPackage.get(pkg).contains(Provider.APPSFLYER)
                            && !report.providersByPackage.get(pkg).contains(Provider.SINGULAR),
                    "Adjust-only storage must not be mislabeled as first-party providers");
        } finally {
            deleteTree(root);
        }
    }

    private static void testExternalAndroidDataExtensionlessSingularFile() throws Exception {
        File root = Files.createTempDirectory("renzo-external-android-data").toFile();
        try {
            String pkg = "com.example.externalgame";
            File externalRoot = new File(root, "Android/data");
            File appFiles = new File(new File(externalRoot, pkg), "files");
            check(appFiles.mkdirs(), "external Android/data app files should be created");
            String sdid = "externalsdid-202612";
            String installId = "externalinstall-202612";
            write(new File(appFiles, "singular_state"),
                    "{\"provider\":\"singular\",\"event\":\"__INSTALL__\","
                            + "\"sdid\":\"" + sdid + "\",\"install_time\":\"" + installId + "\"}");

            String command = RootAttributionScanner.buildCommandForPaths(
                    Collections.singletonList(pkg),
                    new File(root, "data").getAbsolutePath(),
                    new File(root, "user").getAbsolutePath(),
                    new File(root, "user_de").getAbsolutePath(),
                    new File(root, "system/settings_ssaid.xml").getAbsolutePath(),
                    new File(root, "gms").getAbsolutePath(),
                    new File(root, "secure.xml").getAbsolutePath(),
                    false, "all", true,
                    Collections.singletonList(externalRoot.getAbsolutePath()));
            check(command.contains(externalRoot.getAbsolutePath()),
                    "deep command must include external Android/data app files");
            RootShellExecutor.Result shell = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", command}, 6000L);
            RootAttributionScanner.Report report = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), "all", true);
            String record = report.recordsByPackage.get(pkg).get(Provider.SINGULAR);
            check(record != null, "extensionless external file must be discovered as Singular data");
            check(sdid.equals(SelectionExport.singularSdid(record)),
                    "external extensionless file must yield Singular SDID");
            check(SelectionExport.singularInstallId(record) == null,
                    "automatic external scan must keep Install ID click-only");
            RootAttributionScanner.Report clickReport = RootAttributionScanner.parseOutput(
                    shell.stdout, shell.stderr, shell.exitCode, shell.timedOut,
                    Collections.singletonList(pkg), "all", true, true);
            check(installId.equals(SelectionExport.singularInstallId(
                            clickReport.recordsByPackage.get(pkg).get(Provider.SINGULAR))),
                    "explicit Install ID scan must read extensionless external Unity files");
        } finally {
            deleteTree(root);
        }
    }

    private static byte[] createAbxSsaid(String packageName, String ssaid) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        java.util.List<String> interned = new java.util.ArrayList<>();
        output.write(new byte[]{0x41, 0x42, 0x58, 0x00}); // ABX_ v0
        output.writeByte(0x10); // START_DOCUMENT | TYPE_NULL
        writeAbxStartTag(output, interned, "settings");
        writeAbxStartTag(output, interned, "setting");
        writeAbxStringAttribute(output, interned, "id", "12");
        writeAbxStringAttribute(output, interned, "name", "android_id");
        writeAbxStringAttribute(output, interned, "package", packageName);
        writeAbxStringAttribute(output, interned, "value", ssaid);
        writeAbxEndTag(output, interned, "setting");
        writeAbxEndTag(output, interned, "settings");
        output.writeByte(0x11); // END_DOCUMENT | TYPE_NULL
        output.flush();
        return bytes.toByteArray();
    }

    private static void writeAbxStartTag(DataOutputStream output, java.util.List<String> refs,
                                         String tag) throws Exception {
        output.writeByte(0x32); // START_TAG | TYPE_STRING_INTERNED
        writeAbxInternedUtf(output, refs, tag);
    }

    private static void writeAbxEndTag(DataOutputStream output, java.util.List<String> refs,
                                       String tag) throws Exception {
        output.writeByte(0x33); // END_TAG | TYPE_STRING_INTERNED
        writeAbxInternedUtf(output, refs, tag);
    }

    private static void writeAbxStringAttribute(DataOutputStream output,
                                                java.util.List<String> refs,
                                                String name, String value) throws Exception {
        output.writeByte(0x2F); // ATTRIBUTE | TYPE_STRING
        writeAbxInternedUtf(output, refs, name);
        output.writeUTF(value);
    }

    private static void writeAbxInternedUtf(DataOutputStream output,
                                            java.util.List<String> refs,
                                            String value) throws Exception {
        int reference = refs.indexOf(value);
        if (reference >= 0) {
            output.writeShort(reference);
        } else {
            output.writeShort(0xFFFF);
            output.writeUTF(value);
            refs.add(value);
        }
    }

    private static void write(File file, String content) throws Exception {
        File parent = file.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new AssertionError("could not create " + parent);
        }
        Files.write(file.toPath(), content.getBytes(StandardCharsets.UTF_8));
    }

    private static void deleteTree(File file) {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        file.delete();
    }


    private static void testProviderSpecificStoreCoverage() throws Exception {
        java.util.List<String> packages = Collections.singletonList("com.example.coverage");
        String dataRoot = "/fixture/data", userRoot = "/fixture/user";
        String userDeRoot = "/fixture/user_de";
        String ssaid = "/fixture/system/settings_ssaid.xml";
        String gms = "/fixture/gms", secure = "/fixture/system/settings_secure.xml";
        java.util.List<String> external = Arrays.asList(
                "/fixture/sdcard/Android/data", "/fixture/storage/emulated/0/Android/data");

        String appsFlyer = RootAttributionScanner.buildCommandForPaths(
                packages, dataRoot, userRoot, userDeRoot, ssaid, gms, secure,
                false, Provider.APPSFLYER, false, external);
        check(appsFlyer.contains("shared_prefs/com.appsflyer.AppsFlyerLib.xml")
                        && appsFlyer.contains("no_backup/com.appsflyer.AppsFlyerLib.xml")
                        && appsFlyer.contains("no_backup/AF_INSTALLATION")
                        && appsFlyer.contains("databases/") && appsFlyer.contains("AF*")
                        && appsFlyer.contains("settings_ssaid.xml")
                        && appsFlyer.contains("32768") && appsFlyer.contains("dataDir=")
                        && appsFlyer.contains("RENZO_APPSFLYER_FILE")
                        && appsFlyer.contains("-lt 65536")
                        && appsFlyer.contains("ua \"$d/files\""),
                "AppsFlyer quick scan must cover AF storage, databases, SSAID, UA and fixed dataDir paths");
        assertShellSyntax("AppsFlyer quick", appsFlyer);

        String adjust = RootAttributionScanner.buildCommandForPaths(
                packages, dataRoot, userRoot, userDeRoot, ssaid, gms, secure,
                false, Provider.ADJUST, false, external);
        check(adjust.contains("files/AdjustIoActivityState")
                        && adjust.contains("files/AdjustIoPackageQueue")
                        && adjust.contains("files/AdjustIoSessionCallbackParameters")
                        && adjust.contains("files/AdjustIoSessionPartnerParameters")
                        && adjust.contains("no_backup/AdjustIoActivityState")
                        && adjust.contains("no_backup/AdjustIoPackageQueue")
                        && adjust.contains("shared_prefs/AdjustIoPreferences.xml")
                        && adjust.contains("settings_ssaid.xml") && adjust.contains("dataDir="),
                "Adjust quick scan must include SharedPreferences/files/no_backup/actual dataDir");
        assertShellSyntax("Adjust quick", adjust);

        String singularQuick = RootAttributionScanner.buildCommandForPaths(
                packages, dataRoot, userRoot, userDeRoot, ssaid, gms, secure,
                false, Provider.SINGULAR, false, external);
        check(singularQuick.contains("files/datastore/pref-singular-id.preferences_pb")
                        && singularQuick.contains("shared_prefs/pref-singular-id.xml")
                        && singularQuick.contains("no_backup/pref-singular-id.xml")
                        && singularQuick.contains("files/datastore/pref_persisted_asid.preferences_pb")
                        && singularQuick.contains("shared_prefs/pref_persisted_asid.xml")
                        && singularQuick.contains("shared_prefs/singular_install_id.xml")
                        && singularQuick.contains("shared_prefs/singular-pref-session.xml")
                        && singularQuick.contains("files/datastore/singular-pref-session.preferences_pb")
                         && singularQuick.contains("no_backup/singular-pref-session.xml")
                        && !singularQuick.contains("\"$d/shared_prefs/\"*.xml")
                        && !singularQuick.contains("$p.v2.playerprefs.xml")
                        && !singularQuick.contains("UnityPlayer.xml")
                        && !singularQuick.contains("find "),
                "Singular fast scan must use only the nine explicit persistence files");
        assertShellSyntax("Singular quick", singularQuick);

        String singularDeep = RootAttributionScanner.buildSingularFallbackCommandForPaths(
                packages, userRoot, dataRoot, userDeRoot,
                "/fixture/sdcard/Android/data", "/fixture/storage/emulated/0/Android/data", false);
        check(singularDeep.contains("dumpsys package") && singularDeep.contains("dataDir=")
                        && singularDeep.contains(userDeRoot)
                        && singularDeep.contains("/fixture/sdcard/Android/data")
                        && singularDeep.contains("/fixture/storage/emulated/0/Android/data")
                        && singularDeep.contains("databases") && singularDeep.contains("no_backup")
                        && singularDeep.contains("\"$d/cache\"")
                        && singularDeep.contains("events sessions attributes")
                        && singularDeep.contains("SELECT * FROM singular_events LIMIT 50;"),
                "Singular rescue must include DE/external/dataDir plus SQLite event tables");
        assertShellSyntax("Singular deep", singularDeep);

        String appsFlyerDeep = RootAttributionScanner.buildCommandForPaths(
                packages, dataRoot, userRoot, userDeRoot, ssaid, gms, secure,
                false, Provider.APPSFLYER, true, external);
        check(appsFlyerDeep.contains("dumpsys package") && appsFlyerDeep.contains("dataDir=")
                        && appsFlyerDeep.contains("databases")
                        && appsFlyerDeep.contains("/fixture/sdcard/Android/data"),
                "AppsFlyer deep fallback must include dataDir/external/database paths");
        assertShellSyntax("AppsFlyer deep", appsFlyerDeep);
    }

    private static void testAppsFlyerFallbackIsRestrictedToExplicitSelection() {
        check(RootAttributionScanner.shouldRunAppsFlyerFallback(Provider.APPSFLYER, false),
                "a selected AppsFlyer fast scan may enter its deep fallback");
        check(!RootAttributionScanner.shouldRunAppsFlyerFallback("all", false),
                "the all-provider background prewarm must remain fast and skip AppsFlyer deep traversal");
        check(!RootAttributionScanner.shouldRunAppsFlyerFallback(Provider.SINGULAR, false),
                "a Singular fast scan must not start AppsFlyer deep traversal");
        check(!RootAttributionScanner.shouldRunAppsFlyerFallback(Provider.APPSFLYER, true),
                "a deep AppsFlyer scan must not recursively start the fallback again");
    }

    private static void testAppsFlyerStoragePathsAreTrackedForFallback() throws Exception {
        String pkg = "com.example.afdb";
        String dbPath = "/data/user/0/" + pkg + "/databases/AF-attribution.db";
        String quickOutput = "RENZO_ROOT_OK\n"
                + "RENZO_APPSFLYER_FILE\t" + pkg + "\t" + dbPath + "\n";
        RootAttributionScanner.Report quick = RootAttributionScanner.parseOutput(
                quickOutput, "", 0, false, Collections.singletonList(pkg),
                Provider.APPSFLYER, false);
        check(RootAttributionScanner.appsFlyerFallbackTargets(
                        Collections.singletonList(pkg), quick).equals(Collections.singletonList(pkg)),
                "an AF database marker schedules a deep fallback only when AF_ID is missing");

        String afId = "af-installation-20261213-123456";
        String deepOutput = "RENZO_ROOT_OK\n"
                + "RENZO_FILE_TEXT_BEGIN\t" + dbPath + "\n"
                + "{\"af_uid\":\"" + afId + "\"}\n"
                + "RENZO_FILE_END\n";
        RootAttributionScanner.Report deep = RootAttributionScanner.parseOutput(
                deepOutput, "", 0, false, Collections.singletonList(pkg),
                Provider.APPSFLYER, true);
        check(afId.equals(SelectionExport.appsFlyerId(
                        deep.recordsByPackage.get(pkg).get(Provider.APPSFLYER))),
                "AppsFlyer deep parsing extracts af_uid from an AF database record");
    }

    private static void testDiagnosticInventoryCommandCoversPrivateAndExternalRoots()
            throws Exception {
        String command = RootAttributionScanner.buildDiagnosticInventoryCommand("com.example.game");
        check(command.contains("/data/user/0/$p")
                        && command.contains("/data/data/$p")
                        && command.contains("/data/user_de/0/$p")
                        && command.contains("/sdcard/Android/data/$p"),
                "diagnostic inventory must cover all requested app storage roots");
        check(command.contains("find \"$dir\" -maxdepth 7 -type f")
                        && command.contains("hidden=NO")
                        && command.contains("stat -c %s"),
                "inventory must recurse through targeted folders, include hidden files, and report exact sizes");
        check(command.contains("RENZO_DIAG_BEGIN")
                        && command.contains("RENZO_DIAG_DONE"),
                "inventory must emit start/end markers to distinguish command startup from empty results");
        check(command.contains("Binary ABX") && command.contains("SQLite DB")
                        && command.contains("Plain XML") && command.contains("Binary/Other"),
                "inventory must distinguish the required file formats");
        check(command.contains("65536") && command.contains("sqlite_master")
                        && command.contains("name|key"),
                "inventory must note >64KB quick-path files and inspect XML keys / SQLite tables");
        check(command.contains("RENZO_DIAG_ABX_BEGIN")
                        && command.contains("base64"),
                "small Android Binary XML preference files must be decoded for their stored keys");
        RootShellExecutor.Result syntax = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-n", "-c", command}, 3000L);
        check(syntax.exitCode == 0 && !syntax.timedOut,
                "diagnostic inventory shell command must pass POSIX sh syntax validation");
    }

    private static void testCandidateTraceExplainsAcceptedAndRejectedUuidValues() {
        String accepted = "a0b62465-023e-4499-8c87-b67e070508d8";
        String session = "b1c73576-134f-55aa-9d98-c78f181619e9";
        String gaid = "12345678-1234-1234-1234-123456789abc";
        Map<String, Map<String, String>> files = new LinkedHashMap<>();
        Map<String, String> packageFiles = new LinkedHashMap<>();
        packageFiles.put("/data/user/0/com.example.game/shared_prefs/singular.xml",
                "<map><string name=\"sdid\">" + accepted + "</string></map>");
        packageFiles.put("/data/user/0/com.example.game/shared_prefs/session.xml",
                "<map><string name=\"session_id\">" + session + "</string></map>");
        packageFiles.put("/data/user/0/com.example.game/shared_prefs/other.xml",
                "<map><string name=\"other\">" + gaid + "</string></map>");
        files.put("com.example.game", packageFiles);
        Map<String, Map<String, String>> records = new LinkedHashMap<>();
        Map<String, String> appRecords = new LinkedHashMap<>();
        appRecords.put(Provider.SINGULAR, accepted + "||");
        records.put("com.example.game", appRecords);

        ScanTraceLogger logger = new ScanTraceLogger(
                "com.example.game", Provider.SINGULAR, false);
        RootAttributionScanner.traceCandidateDecisions(
                Collections.singletonList("com.example.game"), files, records, gaid, logger);
        String report = logger.build();
        check(report.contains("ACCEPTED: selected by Singular SDID extraction"),
                "logger must identify accepted SDID values");
        check(report.contains("REJECTED: excluded key/context session_id"),
                "logger must expose precise excluded UUID key/context");
        check(report.contains("REJECTED: matched device GAID"),
                "logger must explain GAID rejection");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
