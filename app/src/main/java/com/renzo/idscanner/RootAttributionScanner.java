package com.renzo.idscanner;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads a small, fixed set of provider files with one short su -c command.
 * All XML/JSON/value parsing happens in Java; the shell only checks and cats files.
 */
final class RootAttributionScanner {
    private static final Pattern PACKAGE_NAME = Pattern.compile("[A-Za-z0-9_.]+");
    private static final Pattern XML_TAG =
            Pattern.compile("<[^>]+>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern XML_ELEMENT =
            Pattern.compile("<(string|long|int|float|double|boolean)\\b([^>]*)>(.*?)</\\1\\s*>",
                    Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern XML_EMPTY_ELEMENT =
            Pattern.compile("<(long|int|float|double|boolean)\\b([^>]*)/\\s*>",
                    Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern USER_AGENT =
            Pattern.compile("Mozilla/5\\.0[^\\r\\n<\"]*", Pattern.CASE_INSENSITIVE);
    private static final Pattern BASE64_TOKEN =
            Pattern.compile("(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])");
    private static final Pattern SINGULAR_ID_WITH_CONTEXT = Pattern.compile(
            "(?:sdid|singular[-_. ]?(?:device[-_. ]?id|id|sdid))[^A-Za-z0-9]{0,96}"
                    + "([A-Za-z0-9][A-Za-z0-9._:-]{7,159})",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern UUID_VALUE = Pattern.compile(
            "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b");
    private static final Pattern UUID_OR_HEX32 = Pattern.compile(
            "(?i)(?<![0-9a-f])(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})(?![0-9a-f])");
    private static final long SCAN_TIMEOUT_MS = 3000L;
    private static final long DEEP_SCAN_TIMEOUT_MS = 45000L;
    private static final long SINGULAR_FALLBACK_SCAN_TIMEOUT_MS = 25000L;
    private static final long SINGULAR_LIGHT_SCAN_TIMEOUT_MS = 1800L;
    private static final long INSTALL_ID_SCAN_TIMEOUT_MS = 60000L;
    private static final long DEEP_FILE_LIMIT_BYTES = 4L * 1024L * 1024L;
    private static final long SINGULAR_FALLBACK_FILE_LIMIT_BYTES = 4L * 1024L * 1024L;
    private static final String ROOT_MARKER = "RENZO_ROOT_OK";
    private static final String FILE_BEGIN = "RENZO_FILE_BEGIN";
    private static final String FILE_BASE64_BEGIN = "RENZO_FILE_BASE64_BEGIN";
    private static final String FILE_HEX_BEGIN = "RENZO_FILE_HEX_BEGIN";
    private static final String FILE_TEXT_BEGIN = "RENZO_FILE_TEXT_BEGIN";
    private static final String FILE_END = "RENZO_FILE_END";
    private static final String BASE64_PAYLOAD_PREFIX = "RENZO_BASE64_PAYLOAD:";
    private static final String HEX_PAYLOAD_PREFIX = "RENZO_HEX_PAYLOAD:";
    private static volatile long lastRootCheckElapsedMs = -1L;
    private static volatile boolean lastRootCheckUid0;
    private static final int ABX_ATTRIBUTE = 15;
    private static final int ABX_START_DOCUMENT = 0;
    private static final int ABX_END_DOCUMENT = 1;
    private static final int ABX_START_TAG = 2;
    private static final int ABX_END_TAG = 3;
    private static final int ABX_TEXT = 4;
    private static final int ABX_CDATA = 5;
    private static final int ABX_ENTITY_REF = 6;
    private static final int ABX_IGNORABLE_WHITESPACE = 7;
    private static final int ABX_PROCESSING_INSTRUCTION = 8;
    private static final int ABX_COMMENT = 9;
    private static final int ABX_DOCDECL = 10;
    private static final int ABX_TYPE_NULL = 0x10;
    private static final int ABX_TYPE_STRING = 0x20;
    private static final int ABX_TYPE_STRING_INTERNED = 0x30;
    private static final int ABX_TYPE_BYTES_HEX = 0x40;
    private static final int ABX_TYPE_BYTES_BASE64 = 0x50;
    private static final int ABX_TYPE_INT = 0x60;
    private static final int ABX_TYPE_INT_HEX = 0x70;
    private static final int ABX_TYPE_LONG = 0x80;
    private static final int ABX_TYPE_LONG_HEX = 0x90;
    private static final int ABX_TYPE_FLOAT = 0xA0;
    private static final int ABX_TYPE_DOUBLE = 0xB0;
    private static final int ABX_TYPE_BOOLEAN_TRUE = 0xC0;
    private static final int ABX_TYPE_BOOLEAN_FALSE = 0xD0;
    private static final int ABX_INTERNED_NEW = 0xFFFF;

    static final class Report {
        final boolean rootAvailable;
        final Map<String, Set<String>> providersByPackage;
        final Map<String, Map<String, String>> recordsByPackage;
        final int scannedPackages;
        final String diagnostic;
        final String deviceGaid;
        final boolean timedOut;
        final boolean commandSucceeded;
        final String trace;
        final Set<String> appNotOpenedPackages;
        final Set<String> packagesWithProviderStorage;

        Report(boolean rootAvailable, Map<String, Set<String>> providersByPackage,
               Map<String, Map<String, String>> recordsByPackage, int scannedPackages,
               String diagnostic, String deviceGaid, boolean timedOut, boolean commandSucceeded) {
            this(rootAvailable, providersByPackage, recordsByPackage, scannedPackages,
                    diagnostic, deviceGaid, timedOut, commandSucceeded, "",
                    Collections.emptySet(), Collections.emptySet());
        }

        Report(boolean rootAvailable, Map<String, Set<String>> providersByPackage,
               Map<String, Map<String, String>> recordsByPackage, int scannedPackages,
               String diagnostic, String deviceGaid, boolean timedOut,
               boolean commandSucceeded, String trace) {
            this(rootAvailable, providersByPackage, recordsByPackage, scannedPackages,
                    diagnostic, deviceGaid, timedOut, commandSucceeded, trace,
                    Collections.emptySet(), Collections.emptySet());
        }

        Report(boolean rootAvailable, Map<String, Set<String>> providersByPackage,
               Map<String, Map<String, String>> recordsByPackage, int scannedPackages,
               String diagnostic, String deviceGaid, boolean timedOut,
               boolean commandSucceeded, String trace,
               Set<String> appNotOpenedPackages, Set<String> packagesWithProviderStorage) {
            this.rootAvailable = rootAvailable;
            this.providersByPackage = providersByPackage;
            this.recordsByPackage = recordsByPackage;
            this.scannedPackages = scannedPackages;
            this.diagnostic = diagnostic;
            this.deviceGaid = deviceGaid;
            this.timedOut = timedOut;
            this.commandSucceeded = commandSucceeded;
            this.trace = trace == null ? "" : trace;
            this.appNotOpenedPackages = Collections.unmodifiableSet(new LinkedHashSet<>(
                    appNotOpenedPackages == null ? Collections.emptySet() : appNotOpenedPackages));
            this.packagesWithProviderStorage = Collections.unmodifiableSet(new LinkedHashSet<>(
                    packagesWithProviderStorage == null
                            ? Collections.emptySet() : packagesWithProviderStorage));
        }
    }

    private RootAttributionScanner() {}

    /** Permission prompts are allowed to remain open until the user responds. */
    static boolean checkRoot() {
        long startedNanos = System.nanoTime();
        Process process = null;
        try {
            process = new ProcessBuilder("su", "-c", "id -u")
                    .redirectErrorStream(false).start();
            final Process running = process;
            StringBuilder result = new StringBuilder();
            Thread reader = new Thread(() -> {
                try (java.io.BufferedReader buffered = new java.io.BufferedReader(
                        new java.io.InputStreamReader(running.getInputStream(),
                                java.nio.charset.StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = buffered.readLine()) != null) {
                        if (!line.trim().isEmpty()) result.append(line.trim());
                    }
                } catch (IOException ignored) { }
            }, "renzo-root-check");
            Thread errorDrainer = new Thread(() -> {
                try (java.io.InputStream errors = running.getErrorStream()) {
                    byte[] buffer = new byte[512];
                    while (errors.read(buffer) != -1) { }
                } catch (IOException ignored) { }
            }, "renzo-root-check-stderr");
            reader.setDaemon(true);
            errorDrainer.setDaemon(true);
            reader.start();
            errorDrainer.start();
            // Do not time out or kill the su request while a root manager approval dialog is open.
            process.waitFor();
            reader.join();
            errorDrainer.join();
            lastRootCheckUid0 = process.exitValue() == 0 && "0".equals(result.toString().trim());
            return lastRootCheckUid0;
        } catch (IOException | InterruptedException | SecurityException error) {
            if (error instanceof InterruptedException) Thread.currentThread().interrupt();
            if (process != null) process.destroy();
            lastRootCheckUid0 = false;
            return false;
        } finally {
            lastRootCheckElapsedMs = Math.max(0L,
                    (System.nanoTime() - startedNanos) / 1_000_000L);
        }
    }

    static long lastRootCheckElapsedMs() {
        return lastRootCheckElapsedMs;
    }

    static boolean lastRootCheckUid0() {
        return lastRootCheckUid0;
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
        long timeout = deepScan ? DEEP_SCAN_TIMEOUT_MS
                : (Provider.SINGULAR.equals(onlyProvider) ? 8000L : SCAN_TIMEOUT_MS);
        return scan(packageNames, onlyProvider, deepScan, timeout);
    }

    static Report scan(List<String> packageNames, String onlyProvider, boolean deepScan,
                       long timeoutMs) throws IOException, InterruptedException {
        return scanInternal(packageNames, onlyProvider, deepScan, timeoutMs, false, null);
    }

    /** Foreground selection path: retain full command and candidate telemetry for COPY DEBUG LOG. */
    static Report scanWithDiagnostics(List<String> packageNames, String onlyProvider,
                                      boolean deepScan) throws IOException, InterruptedException {
        long timeout = deepScan ? DEEP_SCAN_TIMEOUT_MS
                : (Provider.SINGULAR.equals(onlyProvider) ? 8000L : SCAN_TIMEOUT_MS);
        return scanWithDiagnostics(packageNames, onlyProvider, deepScan, timeout);
    }

    static Report scanWithDiagnostics(List<String> packageNames, String onlyProvider,
                                      boolean deepScan, long timeoutMs)
            throws IOException, InterruptedException {
        return scanWithDiagnostics(packageNames, onlyProvider, deepScan, timeoutMs, null);
    }

    static Report scanWithDiagnostics(List<String> packageNames, String onlyProvider,
                                      boolean deepScan, long timeoutMs, File scriptDirectory)
            throws IOException, InterruptedException {
        return scanInternal(packageNames, onlyProvider, deepScan, timeoutMs, true, scriptDirectory);
    }

    static Report scanWithDiagnostics(List<String> packageNames, String onlyProvider,
                                      boolean deepScan, File scriptDirectory)
            throws IOException, InterruptedException {
        long timeout = deepScan ? DEEP_SCAN_TIMEOUT_MS
                : (Provider.SINGULAR.equals(onlyProvider) ? 8000L : SCAN_TIMEOUT_MS);
        return scanWithDiagnostics(packageNames, onlyProvider, deepScan, timeout, scriptDirectory);
    }

    private static Report scanInternal(List<String> packageNames, String onlyProvider,
                                       boolean deepScan, long timeoutMs, boolean detailed,
                                       File scriptDirectory)
            throws IOException, InterruptedException {
        ScanTraceLogger trace = detailed ? new ScanTraceLogger(
                ScanTraceLogger.joinValues(validPackages(packageNames)), onlyProvider, deepScan) : null;
        String command = buildCommand(packageNames, onlyProvider, deepScan);
        RootShellExecutor.Result result = executeRootCommand(command, scriptDirectory, timeoutMs);
        if (trace != null) trace.command("FAST / PRIMARY", command, result);
        Report primary = trace == null
                ? parseOutput(result.stdout, result.stderr, result.exitCode, result.timedOut,
                packageNames, onlyProvider, deepScan, false)
                : parseOutput(result.stdout, result.stderr, result.exitCode, result.timedOut,
                packageNames, onlyProvider, deepScan, false, false, trace);
        if (shouldRunAppsFlyerFallback(onlyProvider, deepScan) && primary.rootAvailable) {
            List<String> missingAppsFlyerIds = appsFlyerFallbackTargets(packageNames, primary);
            if (!missingAppsFlyerIds.isEmpty()) {
                if (trace != null) {
                    trace.section("APPSFLYER FALLBACK DECISION");
                    trace.add("Missing AppsFlyer IDs", ScanTraceLogger.joinValues(missingAppsFlyerIds));
                }
                String fallbackCommand = buildCommand(missingAppsFlyerIds, Provider.APPSFLYER, true);
                RootShellExecutor.Result fallbackResult = executeRootCommand(
                        fallbackCommand, scriptDirectory, DEEP_SCAN_TIMEOUT_MS);
                if (trace != null) trace.command(
                        "APPSFLYER FALLBACK • COMPLETE STORAGE", fallbackCommand, fallbackResult);
                Report fallback = trace == null
                        ? parseOutput(fallbackResult.stdout, fallbackResult.stderr,
                        fallbackResult.exitCode, fallbackResult.timedOut,
                        missingAppsFlyerIds, Provider.APPSFLYER, true, false)
                        : parseOutput(fallbackResult.stdout, fallbackResult.stderr,
                        fallbackResult.exitCode, fallbackResult.timedOut,
                        missingAppsFlyerIds, Provider.APPSFLYER, true, false, false, trace);
                primary = mergeAppsFlyerFallback(primary, fallback);
            }
        }
        if (Provider.SINGULAR.equals(onlyProvider) && !deepScan && primary.rootAvailable) {
            List<String> missingSdid = singularFallbackTargets(packageNames, primary);
            if (!missingSdid.isEmpty()) {
                if (trace != null) {
                    trace.section("FALLBACK DECISION");
                    trace.add("Missing SDID packages", ScanTraceLogger.joinValues(missingSdid));
                }
                if (usesLightFirstSingularFallback(missingSdid)) {
                    long fallbackStartedNanos = System.nanoTime();
                    String lightCommand = buildSingularFallbackLightCommand(missingSdid);
                    RootShellExecutor.Result lightResult = executeRootCommand(
                            lightCommand, scriptDirectory, SINGULAR_LIGHT_SCAN_TIMEOUT_MS);
                    if (trace != null) trace.command("SINGULAR FALLBACK • LIGHT STORAGE",
                            lightCommand, lightResult);
                    Report lightFallback = trace == null
                            ? parseOutput(lightResult.stdout, lightResult.stderr,
                            lightResult.exitCode, lightResult.timedOut,
                            missingSdid, Provider.SINGULAR, false, false, true)
                            : parseOutput(lightResult.stdout, lightResult.stderr,
                            lightResult.exitCode, lightResult.timedOut,
                            missingSdid, Provider.SINGULAR, false, false, true, trace);

                    Report fallback = lightFallback;
                    List<String> stillMissing = packagesMissingSingularSdid(missingSdid, lightFallback);
                    // Phase two restores the comprehensive legacy search when the cheap pass misses.
                    // Large Unity payloads, binary/encoded files, and databases remain available.
                    if (!stillMissing.isEmpty() && lightFallback.rootAvailable) {
                        long elapsedMs = Math.max(0L,
                                (System.nanoTime() - fallbackStartedNanos) / 1_000_000L);
                        long remainingMs = SINGULAR_FALLBACK_SCAN_TIMEOUT_MS - elapsedMs;
                        if (remainingMs > 0L) {
                            String rescueCommand = buildSingularFallbackCommand(stillMissing);
                            RootShellExecutor.Result rescueResult = executeRootCommand(
                                    rescueCommand, scriptDirectory, remainingMs);
                            if (trace != null) trace.command("ARROWS SINGULAR FALLBACK • COMPLETE STORAGE RESCUE",
                                    rescueCommand, rescueResult);
                            Report rescueFallback = trace == null
                                    ? parseOutput(rescueResult.stdout, rescueResult.stderr,
                                    rescueResult.exitCode, rescueResult.timedOut,
                                    stillMissing, Provider.SINGULAR, false, false, true)
                                    : parseOutput(rescueResult.stdout, rescueResult.stderr,
                                    rescueResult.exitCode, rescueResult.timedOut,
                                    stillMissing, Provider.SINGULAR, false, false, true, trace);
                            fallback = mergeSingularFallback(lightFallback, rescueFallback);
                        }
                    }
                    primary = mergeSingularFallback(primary, fallback);
                } else {
                    // Preserve the original single-command fallback for every other Singular app.
                    String fallbackCommand = buildSingularFallbackCommand(missingSdid);
                    RootShellExecutor.Result fallbackResult = executeRootCommand(
                            fallbackCommand, scriptDirectory, SINGULAR_FALLBACK_SCAN_TIMEOUT_MS);
                    if (trace != null) trace.command("SINGULAR FALLBACK", fallbackCommand, fallbackResult);
                    Report fallback = trace == null
                            ? parseOutput(fallbackResult.stdout, fallbackResult.stderr,
                            fallbackResult.exitCode, fallbackResult.timedOut,
                            missingSdid, Provider.SINGULAR, false, false, true)
                            : parseOutput(fallbackResult.stdout, fallbackResult.stderr,
                            fallbackResult.exitCode, fallbackResult.timedOut,
                            missingSdid, Provider.SINGULAR, false, false, true, trace);
                    primary = mergeSingularFallback(primary, fallback);
                }
            }
        }
        if (trace == null) return primary;
        trace.section("SCAN RESULT");
        trace.add("UID 0 confirmed", primary.rootAvailable);
        trace.add("Scanned packages", primary.scannedPackages);
        trace.add("Diagnostic", primary.diagnostic);
        trace.add("Providers from files", primary.providersByPackage);
        trace.add("Records extracted", primary.recordsByPackage);
        return new Report(primary.rootAvailable, primary.providersByPackage,
                primary.recordsByPackage, primary.scannedPackages, primary.diagnostic,
                primary.deviceGaid, primary.timedOut, primary.commandSucceeded, trace.build(),
                primary.appNotOpenedPackages, primary.packagesWithProviderStorage);
    }

    /** Called only by the explicit INSTALL ID card; SDID scans never request this field. */
    static Report scanInstallId(List<String> packageNames) throws IOException, InterruptedException {
        return scanInstallId(packageNames, null);
    }

    static Report scanInstallId(List<String> packageNames, File scriptDirectory)
            throws IOException, InterruptedException {
        ScanTraceLogger trace = new ScanTraceLogger(
                ScanTraceLogger.joinValues(validPackages(packageNames)), Provider.SINGULAR, false);
        String command = buildCommandForPaths(packageNames,
                "/data/data", "/data/user/0", "/data/user_de/0",
                "/data/system/users/0/settings_ssaid.xml",
                "/data/data/com.google.android.gms",
                "/data/system/users/0/settings_secure.xml",
                true, Provider.SINGULAR, false, Collections.emptyList(), true);
        RootShellExecutor.Result result = executeRootCommand(
                command, scriptDirectory, INSTALL_ID_SCAN_TIMEOUT_MS);
        trace.command("TARGETED INSTALL ID", command, result);
        Report parsed = parseOutput(result.stdout, result.stderr, result.exitCode, result.timedOut,
                packageNames, Provider.SINGULAR, false, true, false, trace);
        return new Report(parsed.rootAvailable, parsed.providersByPackage, parsed.recordsByPackage,
                parsed.scannedPackages, parsed.diagnostic, parsed.deviceGaid, parsed.timedOut,
                parsed.commandSucceeded, trace.build(),
                parsed.appNotOpenedPackages, parsed.packagesWithProviderStorage);
    }

    static long installIdScanTimeoutMs() {
        return INSTALL_ID_SCAN_TIMEOUT_MS;
    }

    static String buildCommand(List<String> packageNames) {
        return buildCommand(packageNames, "all", false);
    }

    static String buildCommand(List<String> packageNames, String onlyProvider) {
        return buildCommand(packageNames, onlyProvider, false);
    }

    static String buildCommand(List<String> packageNames, String onlyProvider, boolean deepScan) {
        return buildCommandForPaths(packageNames, "/data/data", "/data/user/0",
                "/data/user_de/0", "/data/system/users/0/settings_ssaid.xml",
                "/data/data/com.google.android.gms",
                "/data/system/users/0/settings_secure.xml", true, onlyProvider, deepScan);
    }

    /** Path-injectable command builder retained for deterministic JVM fixtures. */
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
                gmsDataRoot, secureSettingsFile, enforceRoot, onlyProvider, false);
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
        return buildCommandForPaths(packageNames, dataRoot, userDataRoot, userDeRoot,
                ssaidFile, gmsDataRoot, secureSettingsFile, enforceRoot, onlyProvider, deepScan,
                (deepScan || Provider.SINGULAR.equals(onlyProvider)
                        || Provider.APPSFLYER.equals(onlyProvider)
                        || Provider.ADJUST.equals(onlyProvider) || "all".equals(onlyProvider))
                        ? java.util.Arrays.asList("/sdcard/Android/data",
                                "/storage/emulated/0/Android/data")
                        : Collections.emptyList());
    }

    static String buildCommandForPaths(List<String> packageNames, String dataRoot,
                                       String userDataRoot, String userDeRoot, String ssaidFile,
                                       String gmsDataRoot, String secureSettingsFile,
                                       boolean enforceRoot, String onlyProvider, boolean deepScan,
                                       List<String> externalAppDataRoots) {
        return buildCommandForPaths(packageNames, dataRoot, userDataRoot, userDeRoot, ssaidFile,
                gmsDataRoot, secureSettingsFile, enforceRoot, onlyProvider, deepScan,
                externalAppDataRoots, false);
    }

    static String buildCommandForPaths(List<String> packageNames, String dataRoot,
                                       String userDataRoot, String userDeRoot, String ssaidFile,
                                       String gmsDataRoot, String secureSettingsFile,
                                       boolean enforceRoot, String onlyProvider, boolean deepScan,
                                       List<String> externalAppDataRoots, boolean extractInstallId) {
        String provider = Provider.isSupported(onlyProvider) ? onlyProvider : "all";
        List<String> packages = validPackages(packageNames);
        LinkedHashSet<String> appBases = new LinkedHashSet<>();
        String normalizedDataRoot = trimTrailingSlash(dataRoot);
        String normalizedUserRoot = trimTrailingSlash(userDataRoot);
        if (Provider.SINGULAR.equals(provider)) {
            // The explicit Install ID action checks both API-visible data roots.
            // Keep the ordinary SDID scan's alias de-duplication unchanged.
            if (extractInstallId) {
                if (!normalizedDataRoot.isEmpty()) appBases.add(normalizedDataRoot);
                if (!normalizedUserRoot.isEmpty()) appBases.add(normalizedUserRoot);
            } else {
                if (!("/data/data".equals(normalizedDataRoot)
                        && "/data/user/0".equals(normalizedUserRoot))
                        && !normalizedDataRoot.isEmpty()) {
                    appBases.add(normalizedDataRoot);
                }
                if (!normalizedUserRoot.isEmpty()) appBases.add(normalizedUserRoot);
            }
        } else {
            // Preserve the established path order/behavior for AppsFlyer and Adjust.
            if (!normalizedDataRoot.isEmpty()) appBases.add(normalizedDataRoot);
            if (!normalizedUserRoot.isEmpty()) appBases.add(normalizedUserRoot);
        }
        String normalizedUserDeRoot = trimTrailingSlash(userDeRoot);
        if (!normalizedUserDeRoot.isEmpty()) appBases.add(normalizedUserDeRoot);

        List<String> relativeFiles = new ArrayList<>();
        if (!Provider.SINGULAR.equals(provider)) {
            relativeFiles.add("shared_prefs/appsflyer-data.xml");
            relativeFiles.add("shared_prefs/com.appsflyer.AppsFlyerLib.xml");
            relativeFiles.add("no_backup/appsflyer-data.xml");
            relativeFiles.add("no_backup/com.appsflyer.AppsFlyerLib.xml");
            relativeFiles.add("files/AF_INSTALLATION");
            relativeFiles.add("no_backup/AF_INSTALLATION");
        }
        if (!Provider.APPSFLYER.equals(provider) && !Provider.ADJUST.equals(provider)
                && !Provider.SINGULAR.equals(provider)) {
            // The targeted Singular scan already reads every shared_prefs XML file below.
            // Keep the explicit known-file list only for the lightweight "all" prewarm mode.
            relativeFiles.add("shared_prefs/pref-singular-id.xml");
            relativeFiles.add("shared_prefs/singular-pref-session.xml");
            relativeFiles.add("shared_prefs/singular_install_id.xml");
            relativeFiles.add("shared_prefs/singular_pref.xml");
            relativeFiles.add("shared_prefs/com.singular.sdk.prefs.xml");
        }

        if (Provider.ADJUST.equals(provider) || "all".equals(provider)) {
            relativeFiles.add("shared_prefs/adjust_preferences.xml");
            relativeFiles.add("shared_prefs/AdjustIoPreferences.xml");
            relativeFiles.add("shared_prefs/AdjustIoPreferences");
            relativeFiles.add("shared_prefs/AdjustIoActivityState.xml");
            relativeFiles.add("shared_prefs/AdjustIoActivityState");
            relativeFiles.add("shared_prefs/AdjustIoPackageQueue.xml");
            relativeFiles.add("shared_prefs/AdjustIoPackageQueue");
            relativeFiles.add("shared_prefs/AdjustIoSessionCallbackParameters");
            relativeFiles.add("shared_prefs/AdjustIoSessionPartnerParameters");
            relativeFiles.add("shared_prefs/AdjustAttribution.xml");
            relativeFiles.add("shared_prefs/adjust.xml");
            relativeFiles.add("files/AdjustIoActivityState");
            relativeFiles.add("files/AdjustIoPackageQueue");
            relativeFiles.add("files/AdjustIoSessionCallbackParameters");
            relativeFiles.add("files/AdjustIoSessionPartnerParameters");
            relativeFiles.add("no_backup/AdjustIoActivityState");
            relativeFiles.add("no_backup/AdjustIoPackageQueue");
            relativeFiles.add("no_backup/AdjustIoSessionCallbackParameters");
            relativeFiles.add("no_backup/AdjustIoSessionPartnerParameters");
        }

        StringBuilder command = new StringBuilder(1500);
        if (enforceRoot) {
            command.append("if [ \"$(id -u 2>/dev/null)\" != 0 ]; then ")
                    .append("printf 'RENZO_ROOT_DENIED\\n'; exit 77; fi; ");
        }
        command.append("printf '").append(ROOT_MARKER).append("\\n'; ")
                .append("rf(){ f=\"$1\"; [ -r \"$f\" ] || return; ")
                .append("printf '\\n").append(FILE_BASE64_BEGIN).append("\\t%s\\n' \"$f\"; ")
                .append("base64 \"$f\" 2>/dev/null | tr -d '\\r\\n'; ")
                .append("printf '\\n").append(FILE_END).append("\\n'; }\n");

        boolean singularQuick = (Provider.SINGULAR.equals(provider) || "all".equals(provider))
                && !deepScan;
        boolean singularTargetQuick = singularQuick;

        boolean appsFlyerQuick = (Provider.APPSFLYER.equals(provider) || "all".equals(provider))
                && !deepScan;
        boolean adjustQuick = (Provider.ADJUST.equals(provider) || "all".equals(provider))
                && !deepScan;
        if (!deepScan) {
            command.append("rs(){ f=\"$1\"; [ -f \"$f\" ] || return; ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); ")
                    .append("[ -n \"$n\" ] && [ \"$n\" -lt 65536 ] 2>/dev/null || return; ")
                    .append("rf \"$f\"; }; ");
        }
        if (singularTargetQuick && extractInstallId) {
            String installIdSearchPattern =
                    "(persisted_asid|singular_install_id|singular-install-id|singularInstallId"
                            + "|custom_user_id|install_id|installId|siid|first_install_id"
                            + "|attribution_install_id)[^A-Za-z0-9]{0,96}"
                            + "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                            + "|[0-9a-f]{32})";
            command.append("ir=").append(shellQuote(installIdSearchPattern)).append("; ")
                    .append("ri(){ f=\"$1\"; [ -f \"$f\" ] || return; ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); ")
                    .append("[ -n \"$n\" ] && [ \"$n\" -lt 524288 ] 2>/dev/null || return; ")
                    .append("rf \"$f\"; }; ")
                    .append("si(){ f=\"$1\"; [ -f \"$f\" ] || return; ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); ")
                    .append("[ -n \"$n\" ] && [ \"$n\" -lt 4194304 ] 2>/dev/null || return; ")
                    .append("case \"$f\" in *.db|*.sqlite|*.sqlite3) ")
                    .append("if command -v sqlite3 >/dev/null 2>&1; then x=$(sqlite3 -readonly \"$f\" .dump 2>/dev/null); ")
                    .append("if [ -n \"$x\" ]; then case \"$x\" in ")
                    .append("*singular*|*install_id*|*persisted_asid*|*custom_user_id*|*sdid*|*__INSTALL__*) ")
                    .append("printf '\\n").append(FILE_BEGIN)
                    .append("\\t%s\\n' \"$f\"; printf '%s\\n' \"$x\"; ")
                    .append("printf '\\n").append(FILE_END).append("\\n'; return ;; esac; fi; fi ;; esac; ")
                    .append("rf \"$f\"; }; ")
                    .append("rg(){ f=\"$1\"; [ -f \"$f\" ] || return; ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); ")
                    .append("[ -n \"$n\" ] && [ \"$n\" -lt 262144 ] 2>/dev/null || return; ")
                    .append("x=$(grep -aoEi \"$ir\" \"$f\" 2>/dev/null | head -n 8); ")
                    .append("[ -n \"$x\" ] || return; ")
                    .append("printf '\\n").append(FILE_TEXT_BEGIN)
                    .append("\\t%s\\n' \"$f\"; printf '%s\\n' \"$x\"; ")
                    .append("printf '\\n").append(FILE_END).append("\\n'; }; ");
        }

        if (appsFlyerQuick) {
            command.append("ua(){ root=\"$1\"; [ -d \"$root\" ] || return; ")
                    .append("for f in \"$root/\"*appsflyer* \"$root/\"*AppsFlyer* ")
                    .append("\"$root/\"*webview* \"$root/\"*WebView* ")
                    .append("\"$root/\"*browser* \"$root/\"*Browser* ")
                    .append("\"$root/\"*prefs* \"$root/\"*Prefs*; do ")
                    .append("[ -f \"$f\" ] || continue; ")
                    .append("case \"$f\" in *google_app_measurement*|*facebook*|*firebase*|*applovin*) continue ;; esac; ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); ")
                    .append("[ -n \"$n\" ] && [ \"$n\" -lt 32768 ] 2>/dev/null || continue; ")
                    .append("grep -qaiF 'Mozilla/5.0' \"$f\" 2>/dev/null && rf \"$f\"; done; }\n");
        }

        if (!packages.isEmpty() && !appBases.isEmpty()
                && (!relativeFiles.isEmpty() || singularTargetQuick)) {
            command.append("for p in ");
            for (String pkg : packages) command.append(shellQuote(pkg)).append(' ');
            command.append("; do for b in ");
            for (String base : appBases) {
                if (!base.isEmpty()) command.append(shellQuote(base)).append(' ');
            }
            command.append("; do d=\"$b/$p\"; [ -d \"$d\" ] || continue; ")
                    .append("printf 'RENZO_APP_DIR\\t%s\\n' \"$p\"; ");
            if (!relativeFiles.isEmpty()) {
                command.append("for r in ");
                for (String relative : relativeFiles) command.append(shellQuote(relative)).append(' ');
                if (appsFlyerQuick || adjustQuick) {
                    command.append("; do rs \"$d/$r\"; done; ");
                } else {
                    command.append("; do rf \"$d/$r\"; done; ");
                }
            }
            if (singularTargetQuick) {
                String[] explicitSingularFiles = new String[]{
                        "files/datastore/pref-singular-id.preferences_pb",
                        "shared_prefs/pref-singular-id.xml",
                        "no_backup/pref-singular-id.xml",
                        "files/datastore/pref_persisted_asid.preferences_pb",
                        "shared_prefs/pref_persisted_asid.xml",
                        "shared_prefs/singular_install_id.xml",
                        "shared_prefs/singular-pref-session.xml",
                        "files/datastore/singular-pref-session.preferences_pb",
                        "no_backup/singular-pref-session.xml"
                };
                for (String relative : explicitSingularFiles) {
                    command.append(extractInstallId ? "ri \"$d/" : "rs \"$d/")
                            .append(relative).append("\"; ");
                }
                if (extractInstallId) {
                    command.append("ri \"$d/shared_prefs/$p.v2.playerprefs.xml\"; ")
                            .append("ri \"$d/shared_prefs/UnityPlayer.xml\"; ")
                            .append("for f in \"$d/databases/\"*singular* \"$d/databases/\"*Singular*; do ")
                            .append("[ -f \"$f\" ] || continue; si \"$f\"; done; ")
                            .append("direct_install_id=0; ")
                            .append("for f in \"$d/files/datastore/pref_persisted_asid.preferences_pb\" ")
                            .append("\"$d/shared_prefs/pref_persisted_asid.xml\" ")
                            .append("\"$d/files/datastore/singular-pref-session.preferences_pb\" ")
                            .append("\"$d/shared_prefs/singular-pref-session.xml\" ")
                            .append("\"$d/no_backup/singular-pref-session.xml\" ")
                            .append("\"$d/shared_prefs/singular_install_id.xml\" ")
                            .append("\"$d/shared_prefs/$p.v2.playerprefs.xml\" ")
                            .append("\"$d/shared_prefs/UnityPlayer.xml\"; do ")
                            .append("[ -f \"$f\" ] || continue; ")
                            .append("if grep -aqEi \"$ir\" \"$f\" 2>/dev/null; then direct_install_id=1; fi; done; ")
                            .append("if [ \"$direct_install_id\" -eq 0 ]; then ")
                            .append("for f in \"$d/shared_prefs/\"* \"$d/shared_prefs/\".* ")
                            .append("\"$d/files/\"* \"$d/files/\".* ")
                            .append("\"$d/files/\"*/* \"$d/files/\".*/* ")
                            .append("\"$d/no_backup/\"* \"$d/no_backup/\".* ")
                            .append("\"$d/no_backup/\"*/* \"$d/no_backup/\".*/*; do ")
                            .append("rg \"$f\"; done; fi; ");
                }
            }
            if ((Provider.SINGULAR.equals(provider) && !singularTargetQuick)
                    || Provider.APPSFLYER.equals(provider) || "all".equals(provider)) {
                command.append(singularQuick || appsFlyerQuick
                        ? "rs \"$d/shared_prefs/$p.v2.playerprefs.xml\"; "
                        : "rf \"$d/shared_prefs/$p.v2.playerprefs.xml\"; ")
                        .append(singularQuick || appsFlyerQuick
                        ? "rs \"$d/shared_prefs/UnityPlayer.xml\"; "
                        : "rf \"$d/shared_prefs/UnityPlayer.xml\"; ");
            }
            if (singularTargetQuick) {
                // The exact eight Singular files above are the complete fast path.
                // scanInternal alone decides whether a legacy fallback is needed.
            } else if (singularQuick) {
                // Keep the existing lightweight prewarm path unchanged for the all-provider scan.
                command.append("for f in ")
                        .append("\"$d/shared_prefs/\"*singular* ")
                        .append("\"$d/shared_prefs/\"*Singular* ")
                        .append("\"$d/shared_prefs/\"*UnityPlayer* ")
                        .append("\"$d/shared_prefs/\"*unityplayer* ")
                        .append("\"$d/shared_prefs/\"*sdid* ")
                        .append("\"$d/shared_prefs/\"*SDID* ")
                        .append("\"$d/files/\"*singular* ")
                        .append("\"$d/files/\"*Singular* ")
                        .append("\"$d/files/\"*sdid* ")
                        .append("\"$d/files/\"*SDID* ")
                        .append("\"$d/no_backup/\"*singular* ")
                        .append("\"$d/no_backup/\"*Singular* ")
                        .append("\"$d/no_backup/\"*UnityPlayer* ")
                        .append("\"$d/no_backup/\"*unityplayer* ")
                        .append("\"$d/no_backup/\"*sdid* ")
                        .append("\"$d/no_backup/\"*SDID*; do ")
                        .append("[ -f \"$f\" ] || continue; rs \"$f\"; done; ");
            }
            command.append("done; ");

            // Conservative first-open check: any existing app state file prevents this alert.
            command.append("app_data_initialized=0; for b in ");
            for (String base : appBases) {
                if (!base.isEmpty()) command.append(shellQuote(base)).append(' ');
            }
            command.append("; do d=\"$b/$p\"; ")
                    .append("for r in shared_prefs files no_backup databases cache code_cache; do ")
                    .append("for f in \"$d/$r/\"* \"$d/$r/\".* ")
                    .append("\"$d/$r/\"*/* \"$d/$r/\".*/*; do ")
                    .append("[ -f \"$f\" ] && app_data_initialized=1; done; done; done; ");
            if (externalAppDataRoots != null) {
                List<String> probeExternalRoots = new ArrayList<>();
                for (String externalRoot : externalAppDataRoots) {
                    if (externalRoot != null && !externalRoot.trim().isEmpty()) {
                        probeExternalRoots.add(trimTrailingSlash(externalRoot));
                    }
                }
                if (!probeExternalRoots.isEmpty()) {
                    command.append("for b in ");
                    for (String externalRoot : probeExternalRoots) {
                        command.append(shellQuote(externalRoot)).append(' ');
                    }
                    command.append("; do d=\"$b/$p\"; ")
                            .append("for r in files cache; do ")
                            .append("for f in \"$d/$r/\"* \"$d/$r/\".* ")
                            .append("\"$d/$r/\"*/* \"$d/$r/\".*/*; do ")
                            .append("[ -f \"$f\" ] && app_data_initialized=1; ")
                            .append("done; done; done; ");
                }
            }
            command.append("if [ \"$app_data_initialized\" -eq 0 ]; then ")
                    .append("printf 'RENZO_APP_NOT_OPENED\\t%s\\n' \"$p\"; fi; ");

            if (((singularQuick && !singularTargetQuick) || appsFlyerQuick || adjustQuick)
                    && externalAppDataRoots != null && !externalAppDataRoots.isEmpty()) {
                List<String> quickExternalRoots = new ArrayList<>();
                for (String externalRoot : externalAppDataRoots) {
                    if (externalRoot != null && !externalRoot.trim().isEmpty()) {
                        String normalized = trimTrailingSlash(externalRoot);
                        if (!normalized.isEmpty()) quickExternalRoots.add(normalized);
                    }
                }
                if (!quickExternalRoots.isEmpty()) {
                    command.append("for b in ");
                    for (String externalRoot : quickExternalRoots) {
                        command.append(shellQuote(externalRoot)).append(' ');
                    }
                    command.append("; do d=\"$b/$p/files\"; ");
                    if (singularQuick) {
                        command.append("for f in \"$d/\"*singular* \"$d/\"*Singular* ")
                                .append("\"$d/\"*sdid* \"$d/\"*SDID* ")
                                .append("\"$d/.singular\" \"$d/.singular/\"* \"$d/.singular/\".*; do ")
                                .append("rs \"$f\"; done; ");
                    }
                    if (appsFlyerQuick) {
                        command.append("for f in \"$d/\"*AF_INSTALLATION \"$d/\"*appsflyer* \"$d/\"*AppsFlyer*; do ")
                                .append("[ -f \"$f\" ] || continue; rs \"$f\"; done; ");
                    }
                    if (adjustQuick) {
                        command.append("for f in \"$d/\"*AdjustIo* \"$d/\"*adjust*; do ")
                                .append("[ -f \"$f\" ] || continue; rs \"$f\"; done; ");
                    }
                    command.append("done; ");
                }
            }
            if (!deepScan && !Provider.SINGULAR.equals(provider)) {
                command.append("real_d=$(dumpsys package \"$p\" 2>/dev/null | ")
                        .append("grep -m1 'dataDir=' | cut -d= -f2 | tr -d '\\r'); ")
                        .append("case \"$real_d\" in */\"$p\") d=\"$real_d\" ;; *) d='' ;; esac; ")
                        .append("case \"$d\" in ");
                for (String base : appBases) {
                    String normalized = trimTrailingSlash(base);
                    if (!normalized.isEmpty()) {
                        command.append(shellQuote(normalized + "/")).append("\"$p\"|");
                    }
                }
                if (command.charAt(command.length() - 1) == '|') {
                    command.setLength(command.length() - 1);
                }
                command.append(") d='' ;; esac; ")
                        .append("if [ -n \"$d\" ] && [ -d \"$d\" ]; then ")
                        .append("printf 'RENZO_APP_DIR\\t%s\\n' \"$p\"; ");
                command.append("for r in ");
                for (String relative : relativeFiles) command.append(shellQuote(relative)).append(' ');
                command.append("; do rs \"$d/$r\"; done; ");
                if (appsFlyerQuick) {
                    command.append("for f in \"$d/databases/\"AF* \"$d/databases/\"af*; do ")
                            .append("[ -f \"$f\" ] || continue; ")
                            .append("printf 'RENZO_APPSFLYER_FILE\\t%s\\t%s\\n' \"$p\" \"$f\"; ")
                            .append("rs \"$f\"; done; ua \"$d/shared_prefs\"; ua \"$d/files\"; ");
                }
                command.append("fi; ");
            }
            command.append("done; ");
        }

        LinkedHashSet<String> systemFiles = new LinkedHashSet<>();
        String gmsRoot = trimTrailingSlash(gmsDataRoot);
        if (!gmsRoot.isEmpty()) systemFiles.add(gmsRoot + "/shared_prefs/adid_settings.xml");
        systemFiles.add("/data/user/0/com.google.android.gms/shared_prefs/adid_settings.xml");

        if (deepScan && !packages.isEmpty()) {
            command.append("ed(){ f=\"$1\"; case \"$f\" in *.db|*.sqlite|*.sqlite3) ")
                    .append("if command -v sqlite3 >/dev/null 2>&1; then x=$(sqlite3 -readonly \"$f\" .dump 2>/dev/null); ")
                    .append("if [ -n \"$x\" ]; then printf '\\n").append(FILE_BEGIN)
                    .append("\\t%s\\n' \"$f\"; printf '%s\\n' \"$x\"; ")
                    .append("printf '\\n").append(FILE_END).append("\\n'; return; fi; fi ;; esac; rf \"$f\"; }\n");
            LinkedHashSet<String> deepBases = new LinkedHashSet<>(appBases);
            if (externalAppDataRoots != null) {
                for (String externalRoot : externalAppDataRoots) {
                    if (externalRoot != null && !externalRoot.trim().isEmpty()) {
                        deepBases.add(trimTrailingSlash(externalRoot));
                    }
                }
            }
            if (!deepBases.isEmpty()) {
                command.append("for p in ");
                for (String pkg : packages) command.append(shellQuote(pkg)).append(' ');
                command.append("; do for b in ");
                for (String base : deepBases) {
                    if (!base.isEmpty()) command.append(shellQuote(base)).append(' ');
                }
                command.append("; do d=\"$b/$p\"; [ -d \"$d\" ] || continue; ")
                        .append("find \"$d/shared_prefs\" \"$d/files\" \"$d/no_backup\" ")
                        .append("\"$d/databases\" \"$d/cache\" -type f -size -")
                        .append(DEEP_FILE_LIMIT_BYTES).append("c 2>/dev/null | ")
                        .append("while IFS= read -r f; do ed \"$f\"; done; done; done; ");
                if (!Provider.SINGULAR.equals(provider)) {
                    command.append("for p in ");
                    for (String pkg : packages) command.append(shellQuote(pkg)).append(' ');
                    command.append("; do real_d=$(dumpsys package \"$p\" 2>/dev/null | ")
                            .append("grep -m1 'dataDir=' | cut -d= -f2 | tr -d '\\r'); ")
                            .append("case \"$real_d\" in */\"$p\") d=\"$real_d\" ;; *) d='' ;; esac; ")
                            .append("if [ -n \"$d\" ] && [ -d \"$d\" ]; then ")
                            .append("find \"$d/shared_prefs\" \"$d/files\" \"$d/no_backup\" ")
                            .append("\"$d/databases\" \"$d/cache\" -type f -size -")
                            .append(DEEP_FILE_LIMIT_BYTES).append("c 2>/dev/null | ")
                            .append("while IFS= read -r f; do ed \"$f\"; done; fi; done; ");
            }
            }
        }

        if (!systemFiles.isEmpty()) {
            command.append("for f in ");
            for (String systemPath : systemFiles) command.append(shellQuote(systemPath)).append(' ');
            command.append("; do [ -r \"$f\" ] || continue; ")
                    .append("printf '\\n").append(FILE_BEGIN).append("\\t%s\\n' \"$f\"; ")
                    .append("cat \"$f\" 2>/dev/null; printf '\\n").append(FILE_END).append("\\n'; done; ");
        }
        // Send complete settings_ssaid.xml files to Java; Android 12+ stores them as ABX.
        // A text grep cannot match package attributes inside the ABX wire format.
        if (!Provider.SINGULAR.equals(provider) && !packages.isEmpty()) {
            String ssaidPath = trimTrailingSlash(ssaidFile);
            if (!ssaidPath.isEmpty()) {
                String usersRoot = ssaidUsersRoot(ssaidPath);
                command.append("for f in ");
                if (!usersRoot.isEmpty()) {
                    command.append(shellQuote(usersRoot)).append("/*/settings_ssaid.xml ");
                } else {
                    command.append(shellQuote(ssaidPath)).append(' ');
                }
                command.append("; do [ -r \"$f\" ] || continue; rf \"$f\"; done; ");
            }
        }
        // Fixed ID/GAID/SSAID files have already been read above. Search only candidate
        // small preference files for User-Agent after those direct reads have completed.
        if (appsFlyerQuick && !packages.isEmpty() && !appBases.isEmpty()) {
            command.append("for p in ");
            for (String pkg : packages) command.append(shellQuote(pkg)).append(' ');
            command.append("; do for b in ");
            for (String base : appBases) {
                if (!base.isEmpty()) command.append(shellQuote(base)).append(' ');
            }
            command.append("; do ua \"$b/$p/shared_prefs\"; ua \"$b/$p/files\"; done; done; ");
        }
        command.append("exit 0");
        return command.toString();
    }

    /** Runs only after the fixed-file Singular quick scan failed to return an SDID. */
    private static String buildSingularFallbackCommand(List<String> packageNames) {
        return buildSingularFallbackCommandForPaths(packageNames,
                "/data/user/0", "/data/data", "/data/user_de/0",
                "/sdcard/Android/data", "/storage/emulated/0/Android/data", true);
    }

    private static String buildSingularFallbackLightCommand(List<String> packageNames) {
        return buildSingularFallbackLightCommandForPaths(packageNames,
                "/data/user/0", "/data/data", "/data/user_de/0",
                "/sdcard/Android/data", "/storage/emulated/0/Android/data", true);
    }

    private static String buildSingularFallbackDatabaseCommand(List<String> packageNames) {
        return buildSingularFallbackDatabaseCommandForPaths(packageNames,
                "/data/user/0", "/data/data", "/data/user_de/0",
                "/sdcard/Android/data", "/storage/emulated/0/Android/data", true);
    }

    /** Compatibility builder: returns both phases for deterministic command tests. */
    static String buildSingularFallbackCommandForPaths(List<String> packageNames,
                                                        String userDataRoot,
                                                        String dataRoot,
                                                        String userDeRoot,
                                                        String externalDataRoot,
                                                        String alternateExternalDataRoot,
                                                        boolean enforceRoot) {
        return buildSingularFallbackPhaseCommandForPaths(packageNames, userDataRoot, dataRoot,
                userDeRoot, externalDataRoot, alternateExternalDataRoot, enforceRoot, true, true);
    }

    /** Light first pass: grep small text files and stop at the first candidate. */
    static String buildSingularFallbackLightCommandForPaths(List<String> packageNames,
                                                             String userDataRoot,
                                                             String dataRoot,
                                                             String userDeRoot,
                                                             String externalDataRoot,
                                                             String alternateExternalDataRoot,
                                                             boolean enforceRoot) {
        List<String> packages = validPackages(packageNames);
        if (!usesLightFirstSingularFallback(packages)) {
            return buildSingularFallbackPhaseCommandForPaths(packageNames, userDataRoot, dataRoot,
                    userDeRoot, externalDataRoot, alternateExternalDataRoot, enforceRoot, true, false);
        }

        StringBuilder command = new StringBuilder(2400);
        if (enforceRoot) {
            command.append("if [ \"$(id -u 2>/dev/null)\" != 0 ]; then ")
                    .append("printf 'RENZO_ROOT_DENIED\\n'; exit 77; fi; ");
        }
        command.append("printf '").append(ROOT_MARKER).append("\\n'; ")
                .append("fastf(){ f=\"$1\"; [ -r \"$f\" ] || return 1; ")
                .append("n=$(wc -c < \"$f\" 2>/dev/null); ")
                .append("[ -n \"$n\" ] && [ \"$n\" -le 65536 ] 2>/dev/null || return 1; ")
                .append("case \"$f\" in *.abx|*.ABX) ")
                .append("printf '\\n").append(FILE_BASE64_BEGIN).append("\\t%s\\n' \"$f\"; ")
                .append("base64 \"$f\" 2>/dev/null | tr -d '\\r\\n'; ")
                .append("printf '\\n").append(FILE_END).append("\\n'; return 0 ;; esac; ")
                .append("hit=$(tr -d '\\000' < \"$f\" 2>/dev/null | ")
                .append("grep -aoEi '.{0,80}(sdid|singular|install_id|install_receipt_id|attribution_install_id|siid|device_id|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32}).{0,100}' 2>/dev/null | head -n 8); ")
                .append("[ -n \"$hit\" ] || return 1; ")
                .append("printf '\\n").append(FILE_TEXT_BEGIN).append("\\t%s\\n' \"$f\"; ")
                .append("printf '%s\\n' \"$hit\"; ")
                .append("printf '\\n").append(FILE_END).append("\\n'; return 0; }; ")
                .append("quick(){ f=\"$1\"; lower=$(printf '%s' \"$f\" | tr '[:upper:]' '[:lower:]'); ")
                .append("case \"$lower\" in *.ogg|*.mp3|*.wav|*.png|*.jpg|*.jpeg|*.webp|*.bundle|*.asset|*.ress|*.obb|*.so|*.apk|*.jar) return 1 ;; esac; return 0; }; ")
                .append("scan_dir(){ root=\"$1\"; [ -d \"$root\" ] || return 1; ")
                .append("find \"$root\" -maxdepth 4 -type f -size -65537c 2>/dev/null | while IFS= read -r f; do ")
                .append("quick \"$f\" || continue; fastf \"$f\" && exit 23; done; [ \"$?\" -eq 23 ]; }; ")
                .append("scan_app(){ d=\"$1\"; [ -d \"$d\" ] || return 1; ")
                .append("printf 'RENZO_APP_DIR\\t%s\\n' \"$p\"; ")
                .append("scan_dir \"$d/shared_prefs\" && return 0; ")
                .append("scan_dir \"$d/.singular\" && return 0; ")
                .append("scan_dir \"$d/files\" && return 0; ")
                .append("scan_dir \"$d/no_backup\" && return 0; return 1; }; ");

        for (String pkg : packages) {
            command.append("p=").append(shellQuote(pkg)).append("; ");
            for (String base : distinctAppDataRoots(userDataRoot, dataRoot, userDeRoot)) {
                String trimmed = trimTrailingSlash(base);
                if (!trimmed.isEmpty()) {
                    command.append("if scan_app ")
                            .append(shellQuote(trimmed + "/" + pkg))
                            .append("; then exit 0; fi; ");
                }
            }
            command.append("real_d=$(dumpsys package \"$p\" 2>/dev/null | ")
                    .append("grep -m1 'dataDir=' | cut -d= -f2 | tr -d '\\r'); ")
                    .append("case \"$real_d\" in */\"$p\") if scan_app \"$real_d\"; then exit 0; fi ;; esac; ");
            for (String base : new String[]{externalDataRoot, alternateExternalDataRoot}) {
                String trimmed = trimTrailingSlash(base);
                if (trimmed.isEmpty()) continue;
                command.append("ext=").append(shellQuote(trimmed + "/" + pkg)).append("; ")
                        .append("[ -d \"$ext/.singular\" ] 2>/dev/null || true; ")
                        .append("if scan_app \"$ext\"; then exit 0; fi; ");
            }
        }
        command.append("exit 0");
        return command.toString();
    }

    /** Expensive database pass; called only when the light pass has no valid SDID. */
    static String buildSingularFallbackDatabaseCommandForPaths(List<String> packageNames,
                                                                 String userDataRoot,
                                                                 String dataRoot,
                                                                 String userDeRoot,
                                                                 String externalDataRoot,
                                                                 String alternateExternalDataRoot,
                                                                 boolean enforceRoot) {
        return buildSingularFallbackPhaseCommandForPaths(packageNames, userDataRoot, dataRoot,
                userDeRoot, externalDataRoot, alternateExternalDataRoot, enforceRoot, false, true);
    }

    private static String buildSingularFallbackPhaseCommandForPaths(
            List<String> packageNames, String userDataRoot, String dataRoot, String userDeRoot,
            String externalDataRoot, String alternateExternalDataRoot, boolean enforceRoot,
            boolean includeLightFiles, boolean includeDatabases) {
        List<String> packages = validPackages(packageNames);
        StringBuilder command = new StringBuilder(2200);
        if (enforceRoot) {
            command.append("if [ \"$(id -u 2>/dev/null)\" != 0 ]; then ")
                    .append("printf 'RENZO_ROOT_DENIED\\n'; exit 77; fi; ");
        }
        command.append("printf '").append(ROOT_MARKER).append("\\n'; ")
                .append("rf(){ f=\"$1\"; [ -r \"$f\" ] || return; ")
                .append("n=$(wc -c < \"$f\" 2>/dev/null); ")
                .append("[ -n \"$n\" ] && [ \"$n\" -le 65536 ] 2>/dev/null || return; ")
                .append("printf '\\n").append(FILE_BASE64_BEGIN).append("\\t%s\\n' \"$f\"; ")
                .append("base64 \"$f\" 2>/dev/null | tr -d '\\r\\n'; ")
                .append("printf '\\n").append(FILE_END).append("\\n'; }; ")
                .append("tf(){ f=\"$1\"; [ -r \"$f\" ] || return; ")
                .append("printf '\\n").append(FILE_TEXT_BEGIN).append("\\t%s\\n' \"$f\"; ")
                .append("(tr -d '\\000' < \"$f\" 2>/dev/null | ")
                .append("grep -aoEi '.{0,80}(sdid|singular|install_id|install_receipt_id|attribution_install_id|siid|device_id|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32}).{0,100}' 2>/dev/null | ")
                .append("head -c 16384); ")
                .append("printf '\\n").append(FILE_END).append("\\n'; }; ")
                .append("bf(){ f=\"$1\"; [ -r \"$f\" ] || return; ")
                .append("grep -aobEi 'singular|sdid|install_id|install_receipt_id|attribution_install_id|siid|device_id' \"$f\" 2>/dev/null | head -n 8 | ")
                .append("while IFS=: read -r off match; do [ -n \"$off\" ] || continue; ")
                .append("start=$((off > 32 ? off - 32 : 0)); ")
                .append("printf '\\n").append(FILE_HEX_BEGIN).append("\\t%s#raw_%s\\n' \"$f\" \"$off\"; ")
                .append("dd if=\"$f\" bs=1 skip=\"$start\" count=256 2>/dev/null | ")
                .append("od -An -v -tx1 2>/dev/null | tr -d ' \\r\\n'; ")
                .append("printf '\\n").append(FILE_END).append("\\n'; done; }; ");
        if (includeLightFiles && !includeDatabases) {
            command.append("quick(){ f=\"$1\"; lower=$(printf '%s' \"$f\" | tr '[:upper:]' '[:lower:]'); ")
                    .append("case \"$lower\" in *.ogg|*.mp3|*.wav|*.png|*.jpg|*.jpeg|*.webp|*.bundle|*.asset|*.ress|*.obb|*.so|*.apk|*.jar) return 1 ;; esac; return 0; }; ")
                    .append("sf(){ root=\"$1\"; [ -d \"$root\" ] || return; ")
                    .append("find \"$root\" -maxdepth 4 -type f -size -65537c 2>/dev/null | while IFS= read -r f; do ")
                    .append("quick \"$f\" || continue; rf \"$f\"; done; }; ")
                    .append("ff(){ root=\"$1\"; [ -d \"$root\" ] || return; ")
                    .append("find \"$root\" -maxdepth 4 -type f -size -65537c 2>/dev/null | while IFS= read -r f; do ")
                    .append("quick \"$f\" || continue; ")
                    .append("case \"$f\" in */.*|*/.*/*|*singular*|*sdid*|*install*|*playerprefs*|*UnityPlayer*) rf \"$f\" ;; ")
                    .append("*) tf \"$f\"; bf \"$f\" ;; esac; done; }; ");
        } else {
            command.append("sf(){ root=\"$1\"; [ -d \"$root\" ] || return; ")
                    .append("find \"$root\" -maxdepth 4 -type f 2>/dev/null | while IFS= read -r f; do ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); [ -n \"$n\" ] || continue; ")
                    .append("if [ \"$n\" -le 65536 ] 2>/dev/null; then rf \"$f\"; else tf \"$f\"; fi; done; }; ")
                    .append("ff(){ root=\"$1\"; [ -d \"$root\" ] || return; ")
                    .append("find \"$root\" -maxdepth 4 -type f 2>/dev/null | while IFS= read -r f; do ")
                    .append("case \"$f\" in */.*|*/.*/*|*singular*|*sdid*|*install*|*playerprefs*|*UnityPlayer*|*.xml|*.json|*.txt|*.conf|*.properties|*.db*|*.sqlite*) ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); [ -n \"$n\" ] || continue; ")
                    .append("if [ \"$n\" -le 65536 ] 2>/dev/null && ")
                    .append("case \"$f\" in */.*|*/.*/*|*singular*|*sdid*|*install*|*playerprefs*|*UnityPlayer*) true ;; *) false ;; esac; ")
                    .append("then rf \"$f\"; else tf \"$f\"; bf \"$f\"; fi ;; esac; done; ")
                    .append("find \"$root\" -maxdepth 4 -type f 2>/dev/null | while IFS= read -r f; do ")
                    .append("case \"$f\" in */.*|*/.*/*|*singular*|*sdid*|*install*|*playerprefs*|*UnityPlayer*|*.xml|*.json|*.txt|*.conf|*.properties|*.db*|*.sqlite*) continue ;; esac; ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); [ -n \"$n\" ] || continue; ")
                    .append("if [ \"$n\" -le 65536 ] 2>/dev/null; then rf \"$f\"; else tf \"$f\"; bf \"$f\"; fi; done; }; ");
        }
        if (includeDatabases) {
            command.append("df(){ root=\"$1\"; [ -d \"$root\" ] || return; ")
                    .append("find \"$root\" -maxdepth 4 -type f 2>/dev/null | while IFS= read -r f; do ")
                    .append("n=$(wc -c < \"$f\" 2>/dev/null); [ -n \"$n\" ] || continue; ")
                    .append("case \"$f\" in *.db|*.sqlite|*.sqlite3) ")
                    .append("if [ \"$n\" -le 4194304 ] 2>/dev/null && command -v sqlite3 >/dev/null 2>&1; then ")
                    .append("found=0; rows=$(sqlite3 -readonly \"$f\" \"SELECT * FROM singular_events LIMIT 50;\" 2>/dev/null | head -c 16384); ")
                    .append("if [ -n \"$rows\" ]; then printf '\\n").append(FILE_TEXT_BEGIN)
                    .append("\\t%s#singular_events\\n' \"$f\"; printf '%s\\n' \"$rows\"; ")
                    .append("printf '\\n").append(FILE_END).append("\\n'; found=1; fi; ")
                    .append("for t in events sessions attributes; do ")
                    .append("rows=$(sqlite3 -readonly \"$f\" \"SELECT * FROM $t LIMIT 50;\" 2>/dev/null | head -c 16384); ")
                    .append("if [ -n \"$rows\" ]; then printf '\\n").append(FILE_TEXT_BEGIN)
                    .append("\\t%s#%s\\n' \"$f\" \"$t\"; printf '%s\\n' \"$rows\"; ")
                    .append("printf '\\n").append(FILE_END).append("\\n'; found=1; fi; done; ")
                    .append("[ \"$found\" -eq 1 ] && continue; fi ;; esac; ")
                    .append("if [ \"$n\" -le 65536 ] 2>/dev/null; then rf \"$f\"; else tf \"$f\"; bf \"$f\"; fi; done; }; ");
        }
        if (includeLightFiles && !includeDatabases) {
            command.append("lf(){ root=\"$1\"; base=\"$2\"; [ -d \"$root\" ] || return; ")
                    .append("find \"$root\" -maxdepth 4 -type f -size -65537c 2>/dev/null | ")
                    .append("while IFS= read -r f; do quick \"$f\" || continue; ")
                    .append("rel=$(printf '%s' \"$f\" | sed \"s#^$base/##\"); ")
                    .append("printf 'RENZO_SINGULAR_FILE\\t%s\\t%s\\n' \"$p\" \"$rel\"; done; }; ");
        } else {
            command.append("lf(){ root=\"$1\"; base=\"$2\"; [ -d \"$root\" ] || return; ")
                    .append("find \"$root\" -maxdepth 4 -type f 2>/dev/null | head -n 40 | ")
                    .append("while IFS= read -r f; do rel=$(printf '%s' \"$f\" | sed \"s#^$base/##\"); ")
                    .append("printf 'RENZO_SINGULAR_FILE\\t%s\\t%s\\n' \"$p\" \"$rel\"; done; }; ");
        }
        command.append("scanapp(){ d=\"$1\"; [ -d \"$d\" ] || return; ")
                .append("printf 'RENZO_APP_DIR\\t%s\\n' \"$p\"; ");
        if (includeLightFiles) {
            command.append("sf \"$d/shared_prefs\"; lf \"$d/shared_prefs\" \"$d\"; ")
                    .append("ff \"$d/.singular\"; lf \"$d/.singular\" \"$d\"; ")
                    .append("ff \"$d/files\"; lf \"$d/files\" \"$d\"; ")
                    .append("sf \"$d/no_backup\"; lf \"$d/no_backup\" \"$d\"; ")
                    .append("ff \"$d/cache\"; lf \"$d/cache\" \"$d\"; ");
        }
        if (includeDatabases) {
            command.append("df \"$d/databases\"; lf \"$d/databases\" \"$d\"; ");
        }
        command.append("}; ");
        for (String pkg : packages) {
            command.append("p=").append(shellQuote(pkg)).append("; ");
            for (String base : distinctAppDataRoots(userDataRoot, dataRoot, userDeRoot)) {
                String trimmed = trimTrailingSlash(base);
                if (!trimmed.isEmpty()) {
                    command.append("scanapp ").append(shellQuote(trimmed + "/" + pkg)).append("; ");
                }
            }
            command.append("real_d=$(dumpsys package \"$p\" 2>/dev/null | ")
                    .append("grep -m1 'dataDir=' | cut -d= -f2 | tr -d '\\r'); ")
                    .append("case \"$real_d\" in */\"$p\") scanapp \"$real_d\" ;; esac; ");
            for (String base : new String[]{externalDataRoot, alternateExternalDataRoot}) {
                String trimmed = trimTrailingSlash(base);
                if (trimmed.isEmpty()) continue;
                command.append("ext=").append(shellQuote(trimmed + "/" + pkg)).append("; ");
                if (includeLightFiles) {
                    command.append("sf \"$ext/shared_prefs\"; lf \"$ext/shared_prefs\" \"$ext\"; ")
                            .append("ff \"$ext/.singular\"; lf \"$ext/.singular\" \"$ext\"; ")
                            .append("ff \"$ext/files\"; lf \"$ext/files\" \"$ext\"; ")
                            .append("sf \"$ext/no_backup\"; lf \"$ext/no_backup\" \"$ext\"; ")
                            .append("ff \"$ext/cache\"; lf \"$ext/cache\" \"$ext\"; ");
                }
                if (includeDatabases) command.append("df \"$ext/databases\"; lf \"$ext/databases\" \"$ext\"; ");
            }
        }
        command.append("exit 0");
        return command.toString();
    }

    private static List<String> distinctAppDataRoots(String userDataRoot,
                                                        String dataRoot,
                                                        String userDeRoot) {
        LinkedHashSet<String> roots = new LinkedHashSet<>();
        String user = trimTrailingSlash(userDataRoot);
        String legacy = trimTrailingSlash(dataRoot);
        if (!("/data/data".equals(legacy) && "/data/user/0".equals(user))) {
            if (!legacy.isEmpty()) roots.add(legacy);
        }
        if (!user.isEmpty()) roots.add(user);
        String deviceEncrypted = trimTrailingSlash(userDeRoot);
        if (!deviceEncrypted.isEmpty()) roots.add(deviceEncrypted);
        return new ArrayList<>(roots);
    }

    static boolean shouldRunAppsFlyerFallback(String onlyProvider, boolean deepScan) {
        return !deepScan && Provider.APPSFLYER.equals(onlyProvider);
    }

    static boolean usesLightFirstSingularFallback(List<String> packageNames) {
        return validPackages(packageNames).size() == 1;
    }

    static List<String> packagesMissingSingularSdid(List<String> packageNames, Report report) {
        List<String> missing = new ArrayList<>();
        for (String pkg : validPackages(packageNames)) {
            if (report != null && report.appNotOpenedPackages.contains(pkg)) continue;
            Map<String, String> records = report == null ? null : report.recordsByPackage.get(pkg);
            String record = records == null ? null : records.get(Provider.SINGULAR);
            if (SelectionExport.singularSdid(record) == null
                    && SelectionExport.singularInstallId(record) == null) missing.add(pkg);
        }
        return missing;
    }

    /**
     * The expensive storage fallback is a foreground rescue path for one selected game only.
     * Multi-package prewarm/batch reads must stay on the bounded quick path.
     */
    static List<String> appsFlyerFallbackTargets(List<String> packageNames, Report primary) {
        List<String> selectedPackages = validPackages(packageNames);
        if (selectedPackages.size() != 1 || primary == null || !primary.rootAvailable) {
            return Collections.emptyList();
        }
        String pkg = selectedPackages.get(0);
        if (primary.appNotOpenedPackages.contains(pkg)) return Collections.emptyList();
        Map<String, String> appRecords = primary.recordsByPackage.get(pkg);
        String record = appRecords == null ? null : appRecords.get(Provider.APPSFLYER);
        return SelectionExport.appsFlyerId(record) == null
                ? selectedPackages : Collections.emptyList();
    }

    static List<String> singularFallbackTargets(List<String> packageNames, Report primary) {
        List<String> selectedPackages = validPackages(packageNames);
        if (selectedPackages.size() != 1 || primary == null || !primary.rootAvailable) {
            return Collections.emptyList();
        }
        return packagesMissingSingularSdid(selectedPackages, primary);
    }

    static Report mergeAppsFlyerFallback(Report primary, Report fallback) {
        Map<String, Set<String>> providers = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> entry : primary.providersByPackage.entrySet()) {
            providers.put(entry.getKey(), new LinkedHashSet<>(entry.getValue()));
        }
        for (Map.Entry<String, Set<String>> entry : fallback.providersByPackage.entrySet()) {
            providers.computeIfAbsent(entry.getKey(), ignored -> new LinkedHashSet<>())
                    .addAll(entry.getValue());
        }
        Map<String, Map<String, String>> records = new LinkedHashMap<>();
        for (Map.Entry<String, Map<String, String>> entry : primary.recordsByPackage.entrySet()) {
            records.put(entry.getKey(), new LinkedHashMap<>(entry.getValue()));
        }
        int recovered = 0;
        for (Map.Entry<String, Map<String, String>> app : fallback.recordsByPackage.entrySet()) {
            String incoming = app.getValue().get(Provider.APPSFLYER);
            if (SelectionExport.appsFlyerId(incoming) == null) continue;
            Map<String, String> appRecords = records.computeIfAbsent(
                    app.getKey(), ignored -> new LinkedHashMap<>());
            String merged = ProviderRecordMerger.merge(
                    Provider.APPSFLYER, appRecords.get(Provider.APPSFLYER), incoming);
            appRecords.put(Provider.APPSFLYER, merged);
            providers.computeIfAbsent(app.getKey(), ignored -> new LinkedHashSet<>())
                    .add(Provider.APPSFLYER);
            recovered++;
        }
        String diagnostic = recovered > 0
                ? "ROOT OK • APPSFLYER FALLBACK READ " + recovered + " ID RECORDS"
                : (primary.diagnostic == null || primary.diagnostic.isEmpty()
                ? fallback.diagnostic : primary.diagnostic);
        Set<String> appNotOpened = new LinkedHashSet<>(primary.appNotOpenedPackages);
        appNotOpened.addAll(fallback.appNotOpenedPackages);
        Set<String> providerStorage = new LinkedHashSet<>(primary.packagesWithProviderStorage);
        providerStorage.addAll(fallback.packagesWithProviderStorage);
        appNotOpened.removeAll(providerStorage);
        return new Report(primary.rootAvailable || fallback.rootAvailable,
                providers, records, Math.max(primary.scannedPackages, fallback.scannedPackages),
                diagnostic, primary.deviceGaid != null ? primary.deviceGaid : fallback.deviceGaid,
                fallback.timedOut, primary.commandSucceeded && fallback.commandSucceeded,
                fallback.trace.isEmpty() ? primary.trace : fallback.trace,
                appNotOpened, providerStorage);
    }

    static Report mergeSingularFallback(Report primary, Report fallback) {
        Map<String, Set<String>> providers = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> entry : primary.providersByPackage.entrySet()) {
            providers.put(entry.getKey(), new LinkedHashSet<>(entry.getValue()));
        }
        Map<String, Map<String, String>> records = new LinkedHashMap<>();
        for (Map.Entry<String, Map<String, String>> entry : primary.recordsByPackage.entrySet()) {
            records.put(entry.getKey(), new LinkedHashMap<>(entry.getValue()));
        }

        int recovered = 0;
        for (Map.Entry<String, Map<String, String>> app : fallback.recordsByPackage.entrySet()) {
            String incoming = app.getValue().get(Provider.SINGULAR);
            if (SelectionExport.singularSdid(incoming) == null) continue;
            Map<String, String> appRecords = records.computeIfAbsent(
                    app.getKey(), ignored -> new LinkedHashMap<>());
            String merged = ProviderRecordMerger.merge(
                    Provider.SINGULAR, appRecords.get(Provider.SINGULAR), incoming);
            if (SelectionExport.singularSdid(merged) != null) {
                appRecords.put(Provider.SINGULAR, merged);
                providers.computeIfAbsent(app.getKey(), ignored -> new LinkedHashSet<>())
                        .add(Provider.SINGULAR);
                recovered++;
            }
        }

        String diagnostic = recovered > 0
                ? "ROOT OK • SINGULAR FALLBACK READ " + recovered + " SDID RECORDS"
                : (fallback.diagnostic != null && fallback.diagnostic.startsWith("NO SDID")
                ? fallback.diagnostic
                : (primary.diagnostic != null && !primary.diagnostic.isEmpty()
                ? primary.diagnostic : fallback.diagnostic));
        boolean timedOut = fallback.timedOut || (primary.timedOut && recovered == 0);
        boolean commandSucceeded = primary.commandSucceeded || fallback.commandSucceeded;
        Set<String> appNotOpened = new LinkedHashSet<>(primary.appNotOpenedPackages);
        appNotOpened.addAll(fallback.appNotOpenedPackages);
        Set<String> providerStorage = new LinkedHashSet<>(primary.packagesWithProviderStorage);
        providerStorage.addAll(fallback.packagesWithProviderStorage);
        appNotOpened.removeAll(providerStorage);
        return new Report(primary.rootAvailable || fallback.rootAvailable,
                providers, records, Math.max(primary.scannedPackages, fallback.scannedPackages),
                diagnostic, primary.deviceGaid != null ? primary.deviceGaid : fallback.deviceGaid,
                timedOut, commandSucceeded, fallback.trace.isEmpty() ? primary.trace : fallback.trace,
                appNotOpened, providerStorage);
    }

    private static List<String> validPackages(List<String> packages) {
        if (packages == null || packages.isEmpty()) return Collections.emptyList();
        LinkedHashSet<String> valid = new LinkedHashSet<>();
        for (String pkg : packages) {
            if (pkg != null && PACKAGE_NAME.matcher(pkg).matches()) valid.add(pkg);
        }
        return new ArrayList<>(valid);
    }

    private static String ssaidUsersRoot(String settingsPath) {
        String normalized = normalizePath(settingsPath);
        int marker = normalized.lastIndexOf("/users/");
        return marker >= 0 ? normalized.substring(0, marker + "/users".length()) : "";
    }

    private static String trimTrailingSlash(String path) {
        if (path == null) return "";
        String value = path.trim();
        while (value.endsWith("/") && value.length() > 1) {
            value = value.substring(0, value.length() - 1);
        }
        return value;
    }

    private static String shellQuote(String value) {
        return "'" + (value == null ? "" : value).replace("'", "'\"'\"'") + "'";
    }

    static Report parseOutput(String output, int exitCode) {
        return parseOutput(output, "", exitCode, false, Collections.emptyList());
    }

    static Report parseOutput(String output, int exitCode, boolean timedOut) {
        return parseOutput(output, "", exitCode, timedOut, Collections.emptyList());
    }

    static Report parseOutput(String output, String stderr, int exitCode, boolean timedOut) {
        return parseOutput(output, stderr, exitCode, timedOut, Collections.emptyList());
    }

    static Report parseOutput(String output, String stderr, int exitCode,
                              boolean timedOut, List<String> packageNames) {
        return parseOutput(output, stderr, exitCode, timedOut, packageNames, "all", false);
    }

    static Report parseOutput(String output, String stderr, int exitCode,
                              boolean timedOut, List<String> packageNames,
                              String requestedProvider, boolean deepScan) {
        return parseOutput(output, stderr, exitCode, timedOut, packageNames,
                requestedProvider, deepScan, false);
    }

    static Report parseOutput(String output, String stderr, int exitCode,
                              boolean timedOut, List<String> packageNames,
                              String requestedProvider, boolean deepScan,
                              boolean extractInstallId) {
        return parseOutput(output, stderr, exitCode, timedOut, packageNames,
                requestedProvider, deepScan, extractInstallId, false);
    }

    /** Broad UUID heuristics are restricted to the targeted fallback after the quick scan misses. */
    static Report parseOutput(String output, String stderr, int exitCode,
                              boolean timedOut, List<String> packageNames,
                              String requestedProvider, boolean deepScan,
                              boolean extractInstallId, boolean singularFallback) {
        return parseOutput(output, stderr, exitCode, timedOut, packageNames,
                requestedProvider, deepScan, extractInstallId, singularFallback, null);
    }

    static Report parseOutput(String output, String stderr, int exitCode,
                              boolean timedOut, List<String> packageNames,
                              String requestedProvider, boolean deepScan,
                              boolean extractInstallId, boolean singularFallback,
                              ScanTraceLogger traceLogger) {
        Map<String, Set<String>> providers = new LinkedHashMap<>();
        Map<String, Map<String, String>> records = new LinkedHashMap<>();
        Map<String, Map<String, String>> appFiles = new LinkedHashMap<>();
        Map<String, String> systemFiles = new LinkedHashMap<>();
        Map<String, Set<String>> singularFileNames = new LinkedHashMap<>();
        Set<String> scannedPackages = new LinkedHashSet<>();
        Set<String> appNotOpenedCandidates = new LinkedHashSet<>();
        Set<String> packagesWithProviderStorage = new LinkedHashSet<>();
        List<String> packages = validPackages(packageNames);
        boolean root = false;
        String diagnostic = "";
        String[] lines = output == null ? new String[0] : output.split("\\r?\\n", -1);

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (ROOT_MARKER.equals(line)) {
                root = true;
                continue;
            }
            if (line.startsWith("RENZO_ROOT_DENIED")) {
                diagnostic = "Root permission denied";
                continue;
            }
            if (line.startsWith("RENZO_APPSFLYER_FILE\t")) {
                String[] fields = line.split("\\t", 3);
                if (fields.length == 3 && PACKAGE_NAME.matcher(fields[1]).matches()) {
                    addProvider(providers, fields[1], Provider.APPSFLYER);
                    scannedPackages.add(fields[1]);
                }
                continue;
            }
            if (line.startsWith("RENZO_SINGULAR_FILE\t")) {
                String[] fields = line.split("\\t", 3);
                if (fields.length == 3 && PACKAGE_NAME.matcher(fields[1]).matches()) {
                    String name = fields[2].replaceAll("[\\r\\n\\t]", "").trim();
                    if (!name.isEmpty()) singularFileNames
                            .computeIfAbsent(fields[1], ignored -> new LinkedHashSet<>()).add(name);
                }
                continue;
            }
            if (line.startsWith("RENZO_APP_DIR\t")) {
                String[] fields = line.split("\\t", 2);
                if (fields.length == 2 && PACKAGE_NAME.matcher(fields[1]).matches()) {
                    scannedPackages.add(fields[1]);
                }
                continue;
            }
            if (line.startsWith("RENZO_APP_NOT_OPENED\t")) {
                String[] fields = line.split("\\t", 2);
                if (fields.length == 2 && PACKAGE_NAME.matcher(fields[1]).matches()) {
                    appNotOpenedCandidates.add(fields[1]);
                    scannedPackages.add(fields[1]);
                }
                continue;
            }
            boolean base64File = line.startsWith(FILE_BASE64_BEGIN + "\t");
            boolean hexFile = line.startsWith(FILE_HEX_BEGIN + "\t");
            boolean textFile = line.startsWith(FILE_TEXT_BEGIN + "\t");
            boolean plainFile = line.startsWith(FILE_BEGIN + "\t");
            if (base64File || hexFile || textFile || plainFile) {
                int markerTab = line.indexOf('\t');
                String path = line.substring(markerTab + 1);
                StringBuilder body = new StringBuilder();
                boolean ended = false;
                while (++i < lines.length) {
                    if (FILE_END.equals(lines[i])) {
                        ended = true;
                        break;
                    }
                    if (body.length() > 0) body.append('\n');
                    body.append(lines[i]);
                }
                if (ended) {
                    String value = body.toString();
                    String pkg = packageForPath(path, packages);
                    if (pkg != null) {
                        if (base64File) value = decodeAppFilePayload(path, decodeBase64Payload(value),
                                Provider.SINGULAR.equals(requestedProvider));
                        else if (hexFile) value = decodeAppFilePayload(path, decodeHexPayload(value),
                                Provider.SINGULAR.equals(requestedProvider));
                        else if (textFile) value = value.replace((char) 0, ' ');
                        appFiles.computeIfAbsent(pkg, ignored -> new LinkedHashMap<>())
                                .put(path, value == null ? "" : value);
                        scannedPackages.add(pkg);
                    } else {
                        if (base64File) value = BASE64_PAYLOAD_PREFIX + value;
                        else if (hexFile) value = HEX_PAYLOAD_PREFIX + value;
                        systemFiles.put(path, value);
                    }
                }
            }
        }

        String deviceGaid = readDeviceGaid(systemFiles);
        for (String pkg : packages) {
            Map<String, String> files = appFiles.get(pkg);
            if (files == null || files.isEmpty()) continue;

            boolean hasAppsFlyerStorage = false;
            boolean hasSingularStorage = false;
            boolean hasAdjustStorage = false;
            for (String path : files.keySet()) {
                String normalized = normalizePath(path);
                if (normalized.endsWith("/shared_prefs/appsflyer-data.xml")
                        || normalized.endsWith("/shared_prefs/com.appsflyer.AppsFlyerLib.xml")
                        || normalized.endsWith("/no_backup/appsflyer-data.xml")
                        || normalized.endsWith("/no_backup/com.appsflyer.AppsFlyerLib.xml")
                        || normalized.endsWith("/files/AF_INSTALLATION")
                        || normalized.endsWith("/no_backup/AF_INSTALLATION")
                        || normalized.toLowerCase(java.util.Locale.ROOT).contains("/databases/af")) {
                    hasAppsFlyerStorage = true;
                }
                if (normalized.endsWith("/shared_prefs/pref-singular-id.xml")
                        || normalized.endsWith("/no_backup/pref-singular-id.xml")
                        || normalized.endsWith("/files/datastore/pref-singular-id.preferences_pb")
                        || normalized.endsWith("/files/datastore/pref_persisted_asid.preferences_pb")
                        || normalized.endsWith("/shared_prefs/pref_persisted_asid.xml")
                        || normalized.endsWith("/files/datastore/singular-pref-session.preferences_pb")
                        || normalized.endsWith("/shared_prefs/singular-pref-session.xml")
                        || normalized.endsWith("/no_backup/singular-pref-session.xml")
                        || (extractInstallId && isUnityPlayerPrefsPath(normalized))
                        || normalized.endsWith("/shared_prefs/singular_install_id.xml")
                        || normalized.endsWith("/shared_prefs/singular_pref.xml")
                        || normalized.endsWith("/shared_prefs/com.singular.sdk.prefs.xml")
                        || looksSingularPayload(normalized, files.get(path))) {
                    hasSingularStorage = true;
                }
                if (looksAppsFlyerPayload(normalized, files.get(path))) hasAppsFlyerStorage = true;
                if (looksAdjustStorage(normalized)) hasAdjustStorage = true;
            }

            if (hasAppsFlyerStorage || deepScan) {
                String appsFlyerId = firstAppsFlyerValue(files,
                        new String[]{"AF_INSTALLATION", "appsflyer_id", "af_uid",
                                "appsFlyerId", "af_id", "uid", "install_id"},
                        RootAttributionScanner::isValidAppsFlyerId);
                if (appsFlyerId == null) {
                    String rawInstallation = firstFileEnding(files, "/files/AF_INSTALLATION");
                    if (rawInstallation == null) {
                        rawInstallation = firstFileEnding(files, "/no_backup/AF_INSTALLATION");
                    }
                    if (rawInstallation != null) {
                        String candidate = firstNonEmptyLine(rawInstallation);
                        if (isValidAppsFlyerId(candidate)) appsFlyerId = candidate;
                    }
                }

                String cachedAndroidId = firstAppsFlyerValue(files,
                        new String[]{"androidIdCached", "android_id_cached"},
                        RootAttributionScanner::isValidSafeIdentifier);
                String appSsaid = readPerAppSsaid(systemFiles, pkg);
                String userAgent = readUserAgent(files);

                if (appsFlyerId != null) {
                    hasAppsFlyerStorage = true;
                    String record = cleanField(appsFlyerId) + "|"
                            + cleanField(cachedAndroidId) + "|"
                            + cleanField(appSsaid) + "|"
                            + cleanField(userAgent);
                    records.computeIfAbsent(pkg, ignored -> new LinkedHashMap<>())
                            .put(Provider.APPSFLYER, record);
                    addProvider(providers, pkg, Provider.APPSFLYER);
                }
            }

            if (hasSingularStorage || deepScan || singularFallback || extractInstallId) {
                String singularGaid = firstValidValue(files,
                        new String[]{"aifa", "gaid", "advertising_id", "google_aid"},
                        SingularValueValidator::isValidGaid);
                String sdid = singularFallback
                        ? firstSingularValue(files, new String[]{"sdid", "singular-id", "singular_id",
                                "singular_device_id", "singularDeviceId", "singularId",
                                "singular_sdid", "singular.sdid", "device_id", "deviceId",
                                "d", "id", "uid"}, deviceGaid, singularGaid)
                        : firstSingularValue(files, new String[]{"sdid", "singular-id", "singular_id",
                                "singular_device_id", "singularDeviceId", "singularId", "singular_sdid",
                                "singular.sdid", "device_id"});

                // Some Singular SDK integrations persist their primary device identifier under
                // an Install-ID key. Read this small, explicit key family during the same app scan.
                // Only a non-zero UUID/32-hex value distinct from GAID is eligible for promotion.
                String installKeyCandidate = singularFallback
                        ? firstSingularValue(files, new String[]{"persisted_asid", "install_id",
                                "singular_install_id", "singular-install-id", "singularInstallId",
                                "installId", "siid", "first_install_id", "first_install",
                                "first_install_time", "singular_first_install",
                                "singular_first_install_id", "singular.install_id",
                                "install_receipt_id", "attribution_install_id"}, deviceGaid, singularGaid)
                        : firstSingularValue(files, new String[]{"persisted_asid", "install_id",
                                "singular_install_id", "singular-install-id", "singularInstallId",
                                "installId", "siid", "first_install_id"});
                if (sdid == null) {
                    sdid = promoteSingularInstallKeyToSdid(
                            files, installKeyCandidate, deviceGaid, singularGaid);
                }

                boolean hasExplicitInstallStore = hasExplicitSingularInstallStore(files);
                String installId = firstSingularValue(files,
                        new String[]{"persisted_asid"}, deviceGaid, singularGaid);
                if (installId == null && (extractInstallId || hasExplicitInstallStore)) {
                    installId = firstSingularValue(files,
                            new String[]{"persisted_asid", "custom_user_id", "asid", "singular",
                                    "singular_install_id", "singular-install-id", "singularInstallId",
                                    "install_id", "installId", "siid", "first_install_id",
                                    "attribution_install_id", "first_install", "first_install_time",
                                    "singular_first_install", "singular_first_install_id",
                                    "singular.install_id", "install_receipt_id", "install_time", "i"},
                            deviceGaid, singularGaid, extractInstallId && !deepScan);
                }
                if (sdid == null) {
                    sdid = firstUuidFromExplicitSingularFile(files, deviceGaid, singularGaid,
                            singularFallback);
                }
                if (sdid == null && singularFallback) {
                    sdid = firstUuidFromBase64SingularPayload(files, deviceGaid, singularGaid);
                }
                if (sdid != null || installId != null) {
                    hasSingularStorage = true;
                    String record = cleanField(sdid) + "|" + cleanField(installId)
                            + "|" + cleanField(singularGaid);
                    records.computeIfAbsent(pkg, ignored -> new LinkedHashMap<>())
                            .put(Provider.SINGULAR, record);
                    addProvider(providers, pkg, Provider.SINGULAR);
                }
            }

            Map<String, String> activeRecords = records.get(pkg);
            boolean activeAppsFlyer = activeRecords != null
                    && activeRecords.containsKey(Provider.APPSFLYER);
            boolean activeSingular = activeRecords != null
                    && activeRecords.containsKey(Provider.SINGULAR);
            // An Adjust adapter must not lose to empty/leftover first-party preference files.
            if (hasAppsFlyerStorage || hasSingularStorage || hasAdjustStorage) {
                packagesWithProviderStorage.add(pkg);
            }
            if (hasAdjustStorage && !activeAppsFlyer && !activeSingular) {
                addProvider(providers, pkg, Provider.ADJUST);
            }
        }

        Set<String> appNotOpenedPackages = new LinkedHashSet<>(appNotOpenedCandidates);
        appNotOpenedPackages.removeAll(packagesWithProviderStorage);

        if (deepScan && Provider.SINGULAR.equals(requestedProvider)) {
            boolean foundSingular = providers.values().stream()
                    .anyMatch(set -> set.contains(Provider.SINGULAR));
            if (!foundSingular) {
                diagnostic = "NO SINGULAR STORAGE FILES ON DISK";
            } else {
                boolean hasValues = records.values().stream().anyMatch(map -> {
                    String record = map.get(Provider.SINGULAR);
                    return SelectionExport.singularSdid(record) != null
                            || SelectionExport.singularInstallId(record) != null;
                });
                if (!hasValues) diagnostic = "SINGULAR FILES FOUND • NO VALID IDS / POSSIBLY ENCRYPTED";
            }
        }

        if (singularFallback && Provider.SINGULAR.equals(requestedProvider)) {
            for (String pkg : packages) {
                Map<String, String> appRecords = records.get(pkg);
                String singularRecord = appRecords == null ? null : appRecords.get(Provider.SINGULAR);
                if (SelectionExport.singularSdid(singularRecord) != null) continue;
                Set<String> names = singularFileNames.get(pkg);
                String fileList = names == null || names.isEmpty()
                        ? "" : ScanTraceLogger.joinValues(names);
                if (fileList.length() > 220) fileList = fileList.substring(0, 217) + "...";
                diagnostic = "NO SDID • FILES: [" + fileList + "]";
                break;
            }
        }

        String device = deviceGaid;
        boolean commandSucceeded = !timedOut && exitCode == 0;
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
        if (traceLogger != null) {
            traceCandidateDecisions(packages, appFiles, records, deviceGaid, traceLogger);
        }
        return new Report(root, providers, records, scannedPackages.size(), diagnostic,
                device, timedOut, commandSucceeded, traceLogger == null ? "" : traceLogger.build(),
                appNotOpenedPackages, packagesWithProviderStorage);
    }

    static void traceCandidateDecisions(List<String> packages,
                                                  Map<String, Map<String, String>> appFiles,
                                                  Map<String, Map<String, String>> records,
                                                  String deviceGaid,
                                                  ScanTraceLogger logger) {
        for (String pkg : packages) {
            Map<String, String> files = appFiles.get(pkg);
            if (files == null) continue;
            Map<String, String> appRecords = records.get(pkg);
            String singularRecord = appRecords == null ? null : appRecords.get(Provider.SINGULAR);
            String acceptedSdid = SelectionExport.singularSdid(singularRecord);
            String acceptedInstallId = SelectionExport.singularInstallId(singularRecord);
            String singularGaid = firstValidValue(files,
                    new String[]{"aifa", "gaid", "advertising_id", "google_aid"},
                    SingularValueValidator::isValidGaid);
            for (Map.Entry<String, String> entry : files.entrySet()) {
                String content = decodeUrlEncoded(decodeXml(entry.getValue()))
                        .replace((char) 0, ' ');
                traceUuidMatches(entry.getKey(), content, "FILE TEXT", deviceGaid,
                        singularGaid, acceptedSdid, acceptedInstallId, logger);

                Matcher encoded = BASE64_TOKEN.matcher(content);
                while (encoded.find()) {
                    byte[] decodedBytes = decodeBase64Payload(encoded.group());
                    if (decodedBytes == null) continue;
                    if (decodedBytes.length == 16) {
                        String binaryUuid = uuidFromBinary(decodedBytes, 0, false);
                        if (binaryUuid == null) binaryUuid = uuidFromBinary(decodedBytes, 0, true);
                        if (binaryUuid != null) {
                            traceCandidateDecision(binaryUuid, entry.getKey(),
                                    "Base64 decoded 16-byte UUID payload",
                                    deviceGaid, singularGaid, acceptedSdid, acceptedInstallId,
                                    logger);
                        }
                    }
                    String decoded = new String(decodedBytes, StandardCharsets.UTF_8)
                            .replace((char) 0, ' ');
                    traceUuidMatches(entry.getKey(), decoded, "BASE64 DECODED",
                            deviceGaid, singularGaid, acceptedSdid, acceptedInstallId, logger);
                }
            }
        }
    }

    private static void traceUuidMatches(String path, String content, String source,
                                         String deviceGaid, String singularGaid,
                                         String acceptedSdid, String acceptedInstallId,
                                         ScanTraceLogger logger) {
        if (content == null || content.isEmpty()) return;
        Matcher matcher = UUID_OR_HEX32.matcher(content);
        while (matcher.find()) {
            String candidate = normalizeUuidCandidate(matcher.group());
            int from = Math.max(0, matcher.start() - 100);
            int to = Math.min(content.length(), matcher.end() + 100);
            String nearby = content.substring(from, to);
            traceCandidateDecision(candidate == null ? matcher.group() : candidate, path,
                    source + " • " + nearby, deviceGaid, singularGaid,
                    acceptedSdid, acceptedInstallId, logger);
        }
    }

    private static void traceCandidateDecision(String candidate, String path, String context,
                                               String deviceGaid, String singularGaid,
                                               String acceptedSdid, String acceptedInstallId,
                                               ScanTraceLogger logger) {
        String normalized = normalizeUuidCandidate(candidate);
        String decision;
        if (normalized == null) {
            decision = "REJECTED: invalid, malformed, or all-zero UUID/Hex32";
        } else if (deviceGaid != null && normalized.equalsIgnoreCase(deviceGaid)) {
            decision = "REJECTED: matched device GAID";
        } else if (singularGaid != null && normalized.equalsIgnoreCase(singularGaid)) {
            decision = "REJECTED: matched Singular GAID";
        } else {
            String excluded = excludedUuidContextName(context);
            if (excluded != null) {
                decision = "REJECTED: excluded key/context " + excluded;
            } else if (acceptedSdid != null && normalized.equalsIgnoreCase(acceptedSdid)) {
                decision = "ACCEPTED: selected by Singular SDID extraction";
            } else if (acceptedInstallId != null && normalized.equalsIgnoreCase(acceptedInstallId)) {
                decision = "ACCEPTED: selected as Singular Install ID (not promoted to SDID)";
            } else if (context != null && Pattern.compile(
                    "(?i)(sdid|singular|install[_ .-]?id|siid|device[_ .-]?id)")
                    .matcher(context).find()) {
                decision = "REJECTED: UUID was present near Singular terms but no accepted key matched";
            } else {
                decision = "REJECTED: no recognized Singular key/source context";
            }
        }
        logger.candidate(candidate, path, context, decision);
    }

    private static String excludedUuidContextName(String context) {
        if (context == null) return null;
        String lower = context.toLowerCase(java.util.Locale.ROOT);
        String[] excluded = new String[]{
                "custom_user_id", "custom-user-id", "customuserid",
                "session_id", "session-id", "sessionid",
                "event_id", "event-id", "eventid",
                "ad_unit", "ad-unit", "adunit", "applovin", "unity"
        };
        for (String token : excluded) {
            if (lower.contains(token)) return token;
        }
        return null;
    }

    private static RootShellExecutor.Result executeRootCommand(
            String command, File scriptDirectory, long timeoutMs) throws InterruptedException {
        return scriptDirectory == null
                ? RootShellExecutor.executeDirect(command, timeoutMs)
                : RootShellExecutor.executeScriptFile(command, scriptDirectory, timeoutMs);
    }

    /** Full recursive inventory is deliberately on-demand, invoked only by COPY DEBUG LOG. */
    static String buildDiagnosticInventoryCommand(String packageName) {
        List<String> packages = validPackages(Collections.singletonList(packageName));
        if (packages.isEmpty()) throw new IllegalArgumentException("Invalid package name");
        String pkg = shellQuote(packages.get(0));
        StringBuilder command = new StringBuilder(2400);
        command.append("printf 'RENZO_DIAG_BEGIN\\n'; ")
                .append("if [ \"$(id -u 2>/dev/null)\" != 0 ]; then ")
                .append("printf 'RENZO_DIAG_ROOT_DENIED\\n'; exit 77; fi; ")
                .append("printf 'RENZO_DIAG_ROOT_UID0\\n'; p=").append(pkg).append("; ")
                .append("for spec in data_user_0 data_data data_user_de_0 sdcard_android_data; do ")
                .append("case \"$spec\" in data_user_0) root=\"/data/user/0/$p\" ;; ")
                .append("data_data) root=\"/data/data/$p\" ;; ")
                .append("data_user_de_0) root=\"/data/user_de/0/$p\" ;; ")
                .append("sdcard_android_data) root=\"/sdcard/Android/data/$p\" ;; esac; ")
                .append("if [ ! -d \"$root\" ]; then printf 'RENZO_DIAG_ROOT\\t%s\\tMISSING\\n' \"$spec\"; continue; fi; ")
                .append("printf 'RENZO_DIAG_ROOT\\t%s\\tFOUND\\n' \"$spec\"; ")
                .append("for section in shared_prefs databases files no_backup; do dir=\"$root/$section\"; ")
                .append("[ -d \"$dir\" ] || continue; ")
                .append("find \"$dir\" -maxdepth 7 -type f -print 2>/dev/null | head -n 1500 | ")
                .append("while IFS= read -r f; do ")
                .append("n=$(stat -c %s \"$f\" 2>/dev/null); ")
                .append("[ -n \"$n\" ] || n=$(wc -c < \"$f\" 2>/dev/null); ")
                .append("magic=$(dd if=\"$f\" bs=1 count=16 2>/dev/null | od -An -v -tx1 2>/dev/null | tr -d ' \\r\\n'); ")
                .append("case \"$magic\" in 41425800*) typ='Binary ABX' ;; ")
                .append("53514c69746520666f726d6174203300*) typ='SQLite DB' ;; *) ")
                .append("case \"$f\" in *.xml) if head -c 512 \"$f\" 2>/dev/null | grep -aEq '(<\\?xml|<(map|preferences|resources|config)([ >]))'; ")
                .append("then typ='Plain XML'; else typ='Binary/Other'; fi ;; ")
                .append("*) typ='Binary/Other' ;; esac ;; esac; ")
                .append("hidden=NO; case \"$f\" in */.*|*/.*/*) hidden=YES ;; esac; ")
                .append("keys=''; tables=''; ")
                .append("case \"$f\" in *.xml) keys=$(grep -aoE '(name|key)=\\\"[^\\\"]+\\\"' \"$f\" 2>/dev/null | head -n 80 | tr '\\n' ',');; esac; ")
                .append("case \"$typ\" in 'SQLite DB') if command -v sqlite3 >/dev/null 2>&1; then ")
                .append("tables=$(sqlite3 -readonly \"$f\" \"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;\" 2>/dev/null | head -n 80 | tr '\\n' ','); ")
                .append("else tables='sqlite3 unavailable; table names not queryable'; fi ;; esac; ")
                .append("case \"$typ\" in 'Binary ABX') if [ \"$n\" -le 65536 ] 2>/dev/null; then ")
                .append("printf 'RENZO_DIAG_ABX_BEGIN\\t%s\\n' \"$f\"; ")
                .append("base64 \"$f\" 2>/dev/null | tr -d '\\r\\n'; ")
                .append("printf '\\nRENZO_DIAG_ABX_END\\n'; fi ;; esac; ")
                .append("skip=''; if [ \"$n\" -gt 65536 ] 2>/dev/null; then skip=' >64KB: not Base64-transferred'; fi; ")
                .append("printf 'RENZO_DIAG_FILE\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' ")
                .append("\"$spec\" \"$section\" \"$hidden\" \"$f\" \"$n\" \"$typ\" \"$keys\" \"$tables$skip\"; ")
                .append("done; done; done; printf 'RENZO_DIAG_DONE\\n'; exit 0");
        return command.toString();
    }

    static String collectDiagnosticInventory(String packageName)
            throws IOException, InterruptedException {
        return collectDiagnosticInventory(packageName, null);
    }

    static String collectDiagnosticInventory(String packageName, File scriptDirectory)
            throws IOException, InterruptedException {
        String command = buildDiagnosticInventoryCommand(packageName);
        RootShellExecutor.Result result = executeRootCommand(command, scriptDirectory, 30000L);
        ScanTraceLogger trace = new ScanTraceLogger(packageName, "inventory", true);
        trace.command("FULL FILE INVENTORY", command, result);
        trace.section("FULL FILE INVENTORY • PATH / SIZE / TYPE / KEYS / TABLES");
        String[] lines = result.stdout == null ? new String[0] : result.stdout.split("\\r?\\n");
        int fileCount = 0;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line.startsWith("RENZO_DIAG_ABX_BEGIN\t")) {
                String path = line.substring("RENZO_DIAG_ABX_BEGIN\t".length());
                StringBuilder payload = new StringBuilder();
                boolean ended = false;
                while (++i < lines.length) {
                    if ("RENZO_DIAG_ABX_END".equals(lines[i])) {
                        ended = true;
                        break;
                    }
                    payload.append(lines[i].trim());
                }
                if (ended) {
                    byte[] bytes = decodeBase64Payload(payload.toString());
                    String decoded = decodeAbxKeyValues(bytes);
                    LinkedHashSet<String> keys = new LinkedHashSet<>();
                    if (decoded != null) {
                        Matcher keyMatcher = Pattern.compile("(?:name|key)=\\\"([^\\\"]+)\\\"")
                                .matcher(decoded);
                        while (keyMatcher.find() && keys.size() < 120) keys.add(keyMatcher.group(1));
                    }
                    trace.inventory("ABX_KEYS path=" + path + " | keys="
                            + (keys.isEmpty() ? "none decoded" : ScanTraceLogger.joinValues(keys)));
                } else {
                    trace.inventory("ABX_KEYS path=" + path + " | payload incomplete");
                }
            } else if (line.startsWith("RENZO_DIAG_FILE\t")) {
                String[] fields = line.split("\\t", -1);
                if (fields.length >= 9) {
                    trace.inventory("ROOT=" + fields[1] + " | DIR=" + fields[2]
                            + " | HIDDEN=" + fields[3] + " | PATH=" + fields[4]
                            + " | SIZE=" + fields[5] + " bytes | TYPE=" + fields[6]
                            + " | XML_KEYS=" + fields[7] + " | SQLITE_TABLES="
                            + fields[8]);
                } else trace.inventory(line);
                fileCount++;
            } else if (line.startsWith("RENZO_DIAG_ROOT\t")) {
                trace.inventory(line);
            }
        }
        trace.add("Files inventoried", fileCount);
        trace.add("Inventory exitCode", result.exitCode);
        trace.add("Inventory timedOut", result.timedOut);
        if (result.stdout != null && result.stdout.contains("RENZO_DIAG_ROOT_UID0")) {
            trace.add("Inventory root UID 0", "confirmed");
        }
        return trace.build();
    }

    private static String decodeAppFilePayload(String path, byte[] bytes,
                                               boolean decodeSingularUtf16Le) {
        if (bytes == null) return "";
        String lowerPath = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        if (lowerPath.endsWith(".preferences_pb")) {
            String preferences = decodeDataStorePreferences(bytes);
            if (preferences != null && !preferences.isEmpty()) return preferences;
        }
        String rawUuid = decodeSingularUtf16Le ? findRawUuidNearSingularMarker(bytes) : null;
        String rawEvidence = rawUuid == null ? "" : "\nsingular_sdid=" + rawUuid;
        if (bytes.length >= 4 && bytes[0] == 0x41 && bytes[1] == 0x42
                && bytes[2] == 0x58 && bytes[3] == 0x00) {
            String decoded = decodeAbxKeyValues(bytes);
            return (decoded == null ? "" : decoded) + rawEvidence;
        }
        String utf8 = new String(bytes, StandardCharsets.UTF_8);
        if (!decodeSingularUtf16Le) return utf8;
        // Decode UTF-16LE text runs for small files too. Unity games can store compact,
        // extensionless PlayerPrefs/state payloads in files/ or no_backup/.
        String utf16Le = decodeUtf16LeTextRuns(bytes);
        return (utf16Le.isEmpty() ? utf8 : utf8 + "\n" + utf16Le) + rawEvidence;
    }

    /**
     * Reads AndroidX PreferencesProto without adding a protobuf dependency to the APK.
     * PreferenceMap.preferences is field 1; map entries contain key=1/value=2;
     * Value.string is field 5 in the AndroidX PreferencesProto schema.
     */
    private static String decodeDataStorePreferences(byte[] bytes) {
        if (bytes == null || bytes.length == 0 || bytes.length > 65536) return null;
        StringBuilder output = new StringBuilder();
        int[] cursor = new int[]{0};
        while (cursor[0] < bytes.length) {
            long tag = readProtoVarint(bytes, cursor, bytes.length);
            if (tag <= 0) break;
            int field = (int) (tag >>> 3);
            int wire = (int) (tag & 7);
            if (field <= 0) break;
            if (wire == 2) {
                long size = readProtoVarint(bytes, cursor, bytes.length);
                if (size < 0 || size > bytes.length - cursor[0]) break;
                int start = cursor[0];
                int end = start + (int) size;
                if (field == 1) appendDataStoreEntry(bytes, start, end, output);
                cursor[0] = end;
            } else if (!skipProtoValue(bytes, cursor, bytes.length, wire)) {
                break;
            }
        }
        return output.length() == 0 ? null : output.toString();
    }

    private static void appendDataStoreEntry(byte[] bytes, int start, int end,
                                             StringBuilder output) {
        int[] cursor = new int[]{start};
        String key = null;
        byte[] valueMessage = null;
        while (cursor[0] < end) {
            long tag = readProtoVarint(bytes, cursor, end);
            if (tag <= 0) return;
            int field = (int) (tag >>> 3);
            int wire = (int) (tag & 7);
            if (wire == 2) {
                long size = readProtoVarint(bytes, cursor, end);
                if (size < 0 || size > end - cursor[0]) return;
                int valueStart = cursor[0];
                int valueEnd = valueStart + (int) size;
                if (field == 1) key = printableProtoString(bytes, valueStart, valueEnd);
                else if (field == 2) valueMessage = java.util.Arrays.copyOfRange(
                        bytes, valueStart, valueEnd);
                cursor[0] = valueEnd;
            } else if (!skipProtoValue(bytes, cursor, end, wire)) {
                return;
            }
        }
        if (key == null || key.isEmpty() || valueMessage == null) return;
        String value = decodeDataStoreStringValue(valueMessage);
        if (value == null || value.isEmpty()) return;
        output.append(key).append('=').append(value).append('\n');
    }

    private static String decodeDataStoreStringValue(byte[] bytes) {
        int[] cursor = new int[]{0};
        while (cursor[0] < bytes.length) {
            long tag = readProtoVarint(bytes, cursor, bytes.length);
            if (tag <= 0) return null;
            int field = (int) (tag >>> 3);
            int wire = (int) (tag & 7);
            if (wire == 2) {
                long size = readProtoVarint(bytes, cursor, bytes.length);
                if (size < 0 || size > bytes.length - cursor[0]) return null;
                int valueStart = cursor[0];
                int valueEnd = valueStart + (int) size;
                if (field == 5) return printableProtoString(bytes, valueStart, valueEnd);
                cursor[0] = valueEnd;
            } else if (!skipProtoValue(bytes, cursor, bytes.length, wire)) {
                return null;
            }
        }
        return null;
    }

    private static String printableProtoString(byte[] bytes, int start, int end) {
        if (start < 0 || end > bytes.length || end <= start) return null;
        String value = new String(bytes, start, end - start, StandardCharsets.UTF_8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == 0 || (Character.isISOControl(c) && c != '\r'
                    && c != '\n' && c != '\t')) return null;
        }
        return value.trim();
    }

    private static long readProtoVarint(byte[] bytes, int[] cursor, int limit) {
        long value = 0L;
        int shift = 0;
        while (cursor[0] < limit && shift < 64) {
            int next = bytes[cursor[0]++] & 0xff;
            value |= (long) (next & 0x7f) << shift;
            if ((next & 0x80) == 0) return value;
            shift += 7;
        }
        return -1L;
    }

    private static boolean skipProtoValue(byte[] bytes, int[] cursor, int limit, int wire) {
        switch (wire) {
            case 0:
                return readProtoVarint(bytes, cursor, limit) >= 0;
            case 1:
                if (limit - cursor[0] < 8) return false;
                cursor[0] += 8;
                return true;
            case 2: {
                long size = readProtoVarint(bytes, cursor, limit);
                if (size < 0 || size > limit - cursor[0]) return false;
                cursor[0] += (int) size;
                return true;
            }
            case 5:
                if (limit - cursor[0] < 4) return false;
                cursor[0] += 4;
                return true;
            default:
                return false;
        }
    }

    /** Finds a 16-byte UUID immediately adjacent to an explicit Singular marker in a binary file. */
    private static String findRawUuidNearSingularMarker(byte[] bytes) {
        if (bytes == null || bytes.length < 20) return null;
        String[] markers = new String[]{
                "singular_install_id", "singular_sdid", "singular-id",
                "singular_id", "persisted_asid", "singular", "install_id", "install_receipt_id",
                "attribution_install_id", "sdid"
        };
        for (String marker : markers) {
            String found = findRawUuidNearMarker(bytes, marker.getBytes(StandardCharsets.US_ASCII));
            if (found != null) return found;
            found = findRawUuidNearMarker(bytes, marker.getBytes(StandardCharsets.UTF_16LE));
            if (found != null) return found;
        }
        return null;
    }

    private static String findRawUuidNearMarker(byte[] bytes, byte[] marker) {
        if (marker.length == 0 || marker.length > bytes.length) return null;
        for (int markerAt = indexOfIgnoreCase(bytes, marker, 0);
             markerAt >= 0;
             markerAt = indexOfIgnoreCase(bytes, marker, markerAt + 1)) {
            int afterStart = markerAt + marker.length;
            int afterEnd = Math.min(bytes.length - 16, afterStart + 96);
            for (int at = afterStart; at <= afterEnd; at++) {
                String candidate = uuidFromBinary(bytes, at, false);
                if (candidate != null) return candidate;
                candidate = uuidFromBinary(bytes, at, true);
                if (candidate != null) return candidate;
            }
            int beforeStart = Math.max(0, markerAt - 32);
            for (int at = beforeStart; at + 16 <= markerAt; at++) {
                String candidate = uuidFromBinary(bytes, at, false);
                if (candidate != null) return candidate;
                candidate = uuidFromBinary(bytes, at, true);
                if (candidate != null) return candidate;
            }
        }
        return null;
    }

    private static int indexOfIgnoreCase(byte[] bytes, byte[] needle, int from) {
        int limit = bytes.length - needle.length;
        for (int i = Math.max(0, from); i <= limit; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                int actual = bytes[i + j] & 0xff;
                int expected = needle[j] & 0xff;
                if (actual >= 'A' && actual <= 'Z') actual += 'a' - 'A';
                if (expected >= 'A' && expected <= 'Z') expected += 'a' - 'A';
                if (actual != expected) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
    }

    private static String uuidFromBinary(byte[] bytes, int offset, boolean dotNetByteOrder) {
        if (offset < 0 || offset + 16 > bytes.length) return null;
        byte[] value = new byte[16];
        System.arraycopy(bytes, offset, value, 0, 16);
        if (dotNetByteOrder) {
            byte a = value[0]; value[0] = value[3]; value[3] = a;
            a = value[1]; value[1] = value[2]; value[2] = a;
            a = value[4]; value[4] = value[5]; value[5] = a;
            a = value[6]; value[6] = value[7]; value[7] = a;
        }
        int version = (value[6] >>> 4) & 0x0f;
        int variant = value[8] & 0xc0;
        if (version < 1 || version > 8 || variant != 0x80) return null;
        String hex = toHex(value);
        String candidate = hex.substring(0, 8) + "-" + hex.substring(8, 12) + "-"
                + hex.substring(12, 16) + "-" + hex.substring(16, 20) + "-"
                + hex.substring(20);
        return normalizeUuidCandidate(candidate);
    }

    /** Extract printable UTF-16LE runs at both byte alignments; SQLite cell text may not
     * start at the same file offset as the database header. This also handles UTF-16LE
     * Unity preference payloads embedded in otherwise binary files. */
    private static String decodeUtf16LeTextRuns(byte[] bytes) {
        if (bytes == null || bytes.length < 8) return "";
        StringBuilder output = new StringBuilder();
        appendUtf16LeTextRuns(output, bytes, 0);
        appendUtf16LeTextRuns(output, bytes, 1);
        return output.toString();
    }

    private static void appendUtf16LeTextRuns(StringBuilder output, byte[] bytes, int offset) {
        int length = (bytes.length - offset) & ~1;
        if (length < 8) return;
        String decoded = new String(bytes, offset, length, StandardCharsets.UTF_16LE);
        StringBuilder run = new StringBuilder();
        for (int i = 0; i < decoded.length(); i++) {
            char value = decoded.charAt(i);
            if (value >= 0x20 && value != 0x7F && !Character.isISOControl(value)) {
                run.append(value);
            } else {
                appendUtf16LeRun(output, run);
            }
        }
        appendUtf16LeRun(output, run);
    }

    private static void appendUtf16LeRun(StringBuilder output, StringBuilder run) {
        if (run.length() >= 4) output.append(run).append('\n');
        run.setLength(0);
    }

    private static final class AbxElement {
        final String tag;
        final Map<String, String> attributes;
        final StringBuilder text = new StringBuilder();
        AbxElement(String tag, Map<String, String> attributes) {
            this.tag = tag;
            this.attributes = new LinkedHashMap<>(attributes);
        }
    }

    /** Converts app ABX SharedPreferences into XML-like key/value text for the common parser. */
    private static String decodeAbxKeyValues(byte[] bytes) {
        if (bytes == null || bytes.length < 5 || bytes[0] != 0x41
                || bytes[1] != 0x42 || bytes[2] != 0x58 || bytes[3] != 0x00) return null;
        StringBuilder output = new StringBuilder();
        List<String> interned = new ArrayList<>();
        List<AbxElement> stack = new ArrayList<>();
        Map<String, String> pendingAttributes = new LinkedHashMap<>();
        String pendingTag = null;
        boolean awaitingAttributes = false;
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(bytes))) {
            input.skipBytes(4);
            int tokenCount = 0;
            while (input.available() > 0 && tokenCount++ < 500000) {
                int event = input.readUnsignedByte();
                int token = event & 0x0F;
                int type = event & 0xF0;
                if (token != ABX_ATTRIBUTE && awaitingAttributes) {
                    stack.add(new AbxElement(pendingTag, pendingAttributes));
                    pendingAttributes.clear();
                    awaitingAttributes = false;
                    pendingTag = null;
                }
                switch (token) {
                    case ABX_START_DOCUMENT: break;
                    case ABX_END_DOCUMENT: return output.length() == 0 ? null : output.toString();
                    case ABX_START_TAG:
                        pendingTag = readAbxInternedUtf(input, interned);
                        if (pendingTag == null) return output.length() == 0 ? null : output.toString();
                        pendingAttributes.clear();
                        awaitingAttributes = true;
                        break;
                    case ABX_END_TAG: {
                        String closing = readAbxInternedUtf(input, interned);
                        if (!stack.isEmpty()) {
                            AbxElement element = stack.remove(stack.size() - 1);
                            if (element.tag.equals(closing)) appendAbxEntry(output, element);
                        }
                        break;
                    }
                    case ABX_ATTRIBUTE: {
                        if (!awaitingAttributes) return output.length() == 0 ? null : output.toString();
                        String name = readAbxInternedUtf(input, interned);
                        if (name == null) return output.length() == 0 ? null : output.toString();
                        pendingAttributes.put(name, readAbxValue(input, type, interned));
                        break;
                    }
                    case ABX_TEXT:
                    case ABX_CDATA:
                    case ABX_IGNORABLE_WHITESPACE: {
                        String value = readAbxValue(input, type, interned);
                        if (value != null && !stack.isEmpty()) stack.get(stack.size() - 1).text.append(value);
                        break;
                    }
                    case ABX_PROCESSING_INSTRUCTION:
                    case ABX_COMMENT:
                    case ABX_DOCDECL:
                    case ABX_ENTITY_REF: readAbxValue(input, type, interned); break;
                    default: return output.length() == 0 ? null : output.toString();
                }
            }
        } catch (IOException | RuntimeException ignored) {
            return output.length() == 0 ? null : output.toString();
        }
        return output.length() == 0 ? null : output.toString();
    }

    private static void appendAbxEntry(StringBuilder output, AbxElement element) {
        if (element == null) return;
        String key = element.attributes.get("name");
        if (key == null) key = element.attributes.get("key");
        String value = element.attributes.get("value");
        if (value == null) value = element.text.toString();
        if (key != null && value != null && !value.isEmpty()) {
            output.append("<string name=\"").append(key.replace("&", "&amp;")
                    .replace("\"", "&quot;")).append("\">")
                    .append(value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
                    .append("</string>\n").append(key).append('=').append(value).append('\n');
        }
        for (Map.Entry<String, String> attribute : element.attributes.entrySet()) {
            if (attribute.getValue() != null) {
                output.append(attribute.getKey()).append('=').append(attribute.getValue()).append('\n');
            }
        }
    }

    private static boolean looksAdjustStorage(String path) {
        String lower = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        String name = lower.substring(lower.lastIndexOf('/') + 1);
        return name.contains("adjustioactivitystate") || name.contains("adjustiopackagequeue")
                || name.contains("adjustiopreferences")
                || name.contains("adjustiosessioncallbackparameters")
                || name.contains("adjustiosessionpartnerparameters")
                || name.contains("adjust_preferences") || name.contains("adjustattribution")
                || name.equals("adjust.xml") || lower.contains("/files/adjust/")
                || lower.contains("/shared_prefs/adjust") || lower.contains("/no_backup/adjust");
    }

    private static String packageForPath(String path, List<String> packages) {
        String normalized = normalizePath(path);
        for (String pkg : packages) {
            if (normalized.contains("/" + pkg + "/")) return pkg;
        }
        return null;
    }

    private static String normalizePath(String path) {
        return path == null ? "" : path.replace('\\', '/');
    }

    private static void addProvider(Map<String, Set<String>> providers, String pkg, String provider) {
        providers.computeIfAbsent(pkg, ignored -> new LinkedHashSet<>()).add(provider);
    }

    private static String readDeviceGaid(Map<String, String> systemFiles) {
        for (Map.Entry<String, String> entry : systemFiles.entrySet()) {
            if (!normalizePath(entry.getKey()).endsWith("/adid_settings.xml")) continue;
            String candidate = extractValue(entry.getValue(), "adid_key");
            if (SingularValueValidator.isValidGaid(candidate)) return candidate;
        }
        return null;
    }

    /**
     * Reads the target package's SSAID from plain XML or Java-decoded Android Binary XML.
     * Never substitutes "settings get secure android_id" from a root shell: that query
     * executes as UID 0 and is not the selected application's per-app SSAID.
     */
    private static String readPerAppSsaid(Map<String, String> systemFiles, String packageName) {
        for (Map.Entry<String, String> entry : systemFiles.entrySet()) {
            if (!normalizePath(entry.getKey()).endsWith("/settings_ssaid.xml")) continue;
            String captured = entry.getValue();
            if (captured == null) continue;

            byte[] encodedBytes = null;
            if (captured.startsWith(BASE64_PAYLOAD_PREFIX)) {
                encodedBytes = decodeBase64Payload(
                        captured.substring(BASE64_PAYLOAD_PREFIX.length()));
            } else if (captured.startsWith(HEX_PAYLOAD_PREFIX)) {
                encodedBytes = decodeHexPayload(captured.substring(HEX_PAYLOAD_PREFIX.length()));
            }

            if (encodedBytes != null) {
                String abxValue = readAbxSsaid(encodedBytes, packageName);
                if (isValidSafeIdentifier(abxValue)) return abxValue;
                // Some ROMs keep this file as plain XML even when the converter is absent.
                captured = new String(encodedBytes, StandardCharsets.UTF_8);
            } else if (captured.startsWith(BASE64_PAYLOAD_PREFIX)
                    || captured.startsWith(HEX_PAYLOAD_PREFIX)) {
                continue;
            }

            Matcher tags = XML_TAG.matcher(decodeXml(captured));
            while (tags.find()) {
                String tag = tags.group();
                String owner = xmlAttribute(tag, "package");
                if (!packageName.equals(owner)) continue;
                String value = xmlAttribute(tag, "value");
                if (isValidSafeIdentifier(value)) return value;
            }
        }
        return null;
    }

    /**
     * Decodes the AOSP ABX wire format only far enough to read the package/value
     * attributes from settings_ssaid.xml. The shell never has to interpret binary XML.
     */
    private static String readAbxSsaid(byte[] bytes, String packageName) {
        if (bytes == null || bytes.length < 5 || bytes[0] != 0x41
                || bytes[1] != 0x42 || bytes[2] != 0x58 || bytes[3] != 0x00) {
            return null;
        }
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(bytes))) {
            byte[] magic = new byte[4];
            input.readFully(magic);
            List<String> interned = new ArrayList<>();
            Map<String, String> attributes = new LinkedHashMap<>();
            String currentTag = null;
            boolean awaitingAttributes = false;
            int tokenCount = 0;

            while (input.available() > 0 && tokenCount++ < 250000) {
                int event = input.readUnsignedByte();
                int token = event & 0x0F;
                int type = event & 0xF0;

                if (token != ABX_ATTRIBUTE && awaitingAttributes) {
                    String candidate = packageName.equals(attributes.get("package"))
                            ? attributes.get("value") : null;
                    if (isValidSafeIdentifier(candidate)) return candidate;
                    awaitingAttributes = false;
                    currentTag = null;
                    attributes.clear();
                }

                switch (token) {
                    case ABX_START_DOCUMENT:
                        break;
                    case ABX_END_DOCUMENT:
                        return null;
                    case ABX_START_TAG:
                        currentTag = readAbxInternedUtf(input, interned);
                        if (currentTag == null) return null;
                        awaitingAttributes = true;
                        attributes.clear();
                        break;
                    case ABX_END_TAG:
                        readAbxInternedUtf(input, interned);
                        break;
                    case ABX_ATTRIBUTE:
                        if (!awaitingAttributes) return null;
                        String name = readAbxInternedUtf(input, interned);
                        if (name == null) return null;
                        attributes.put(name, readAbxValue(input, type, interned));
                        break;
                    case ABX_TEXT:
                    case ABX_CDATA:
                    case ABX_IGNORABLE_WHITESPACE:
                    case ABX_PROCESSING_INSTRUCTION:
                    case ABX_COMMENT:
                    case ABX_DOCDECL:
                    case ABX_ENTITY_REF:
                        input.readUTF();
                        break;
                    default:
                        return null;
                }
            }

            if (awaitingAttributes && packageName.equals(attributes.get("package"))) {
                String candidate = attributes.get("value");
                if (isValidSafeIdentifier(candidate)) return candidate;
            }
        } catch (IOException | RuntimeException ignored) {
            return null;
        }
        return null;
    }

    private static String readAbxInternedUtf(DataInputStream input, List<String> interned)
            throws IOException {
        int reference = input.readUnsignedShort();
        if (reference == ABX_INTERNED_NEW) {
            String value = input.readUTF();
            if (interned.size() < ABX_INTERNED_NEW) interned.add(value);
            return value;
        }
        return reference >= 0 && reference < interned.size() ? interned.get(reference) : null;
    }

    private static String readAbxValue(DataInputStream input, int type, List<String> interned)
            throws IOException {
        switch (type) {
            case ABX_TYPE_NULL:
                return null;
            case ABX_TYPE_STRING:
                return input.readUTF();
            case ABX_TYPE_STRING_INTERNED:
                return readAbxInternedUtf(input, interned);
            case ABX_TYPE_BYTES_HEX:
            case ABX_TYPE_BYTES_BASE64: {
                int length = input.readUnsignedShort();
                byte[] value = new byte[length];
                input.readFully(value);
                return type == ABX_TYPE_BYTES_HEX ? toHex(value)
                        : new String(value, StandardCharsets.UTF_8);
            }
            case ABX_TYPE_INT:
                return Integer.toString(input.readInt());
            case ABX_TYPE_INT_HEX:
                return Integer.toHexString(input.readInt());
            case ABX_TYPE_LONG:
                return Long.toString(input.readLong());
            case ABX_TYPE_LONG_HEX:
                return Long.toHexString(input.readLong());
            case ABX_TYPE_FLOAT:
                return Float.toString(input.readFloat());
            case ABX_TYPE_DOUBLE:
                return Double.toString(input.readDouble());
            case ABX_TYPE_BOOLEAN_TRUE:
                return "true";
            case ABX_TYPE_BOOLEAN_FALSE:
                return "false";
            default:
                throw new IOException("Unknown ABX value type " + type);
        }
    }

    private static String toHex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] output = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xFF;
            output[i * 2] = digits[value >>> 4];
            output[i * 2 + 1] = digits[value & 0x0F];
        }
        return new String(output);
    }

    private static byte[] decodeBase64Payload(String encoded) {
        if (encoded == null) return null;
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < encoded.length(); i++) {
            char c = encoded.charAt(i);
            if (c == '=') break;
            if (Character.isWhitespace(c)) continue;
            if (c == '-') c = '+';
            if (c == '_') c = '/';
            int value = alphabet.indexOf(c);
            if (value < 0) return null;
            buffer = (buffer << 6) | value;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                output.write((buffer >>> bits) & 0xFF);
                buffer &= (1 << bits) - 1;
            }
        }
        return output.size() == 0 ? null : output.toByteArray();
    }

    private static byte[] decodeHexPayload(String encoded) {
        if (encoded == null) return null;
        StringBuilder digits = new StringBuilder(encoded.length());
        for (int i = 0; i < encoded.length(); i++) {
            char c = encoded.charAt(i);
            if (!Character.isWhitespace(c)) digits.append(c);
        }
        if (digits.length() == 0 || (digits.length() & 1) != 0) return null;
        byte[] output = new byte[digits.length() / 2];
        for (int i = 0; i < output.length; i++) {
            int high = Character.digit(digits.charAt(i * 2), 16);
            int low = Character.digit(digits.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) return null;
            output[i] = (byte) ((high << 4) | low);
        }
        return output;
    }


    private static String readUserAgent(Map<String, String> files) {
        for (String content : files.values()) {
            if (content == null) continue;
            Matcher matcher = USER_AGENT.matcher(decodeUrlEncoded(decodeXml(content)));
            if (matcher.find()) {
                String value = matcher.group().trim();
                if (value.length() > 512) value = value.substring(0, 512);
                return value;
            }
        }
        return null;
    }

    private static String firstUuidFromExplicitSingularFile(Map<String, String> files,
                                                            String deviceGaid,
                                                            String singularGaid,
                                                            boolean broadFallback) {
        for (Map.Entry<String, String> entry : files.entrySet()) {
            String path = normalizePath(entry.getKey()).toLowerCase(java.util.Locale.ROOT);
            String name = path.substring(path.lastIndexOf('/') + 1);
            String content = decodeUrlEncoded(decodeXml(removeNulCharacters(entry.getValue())));
            // Filename/content evidence is restricted to Singular stores and Unity PlayerPrefs.
            if (!name.contains("singular") && !hasSingularKeyContext(content)
                    && !(broadFallback && isUnityPlayerPrefsPath(path))) continue;
            Matcher matcher = (broadFallback ? UUID_OR_HEX32 : UUID_VALUE).matcher(content);
            while (matcher.find()) {
                String candidate = broadFallback ? normalizeUuidCandidate(matcher.group())
                        : matcher.group();
                if (candidate == null || candidate.equalsIgnoreCase(deviceGaid)
                        || candidate.equalsIgnoreCase(singularGaid)) continue;
                if (broadFallback) {
                    if (hasExcludedUuidContext(content, matcher.start(), matcher.end())) continue;
                } else {
                    int from = Math.max(0, matcher.start() - 64);
                    int to = Math.min(content.length(), matcher.end() + 64);
                    String nearby = content.substring(from, to).toLowerCase(java.util.Locale.ROOT);
                    if (nearby.contains("custom_user_id") || nearby.contains("custom-user-id")
                            || nearby.contains("customuserid")) continue;
                }
                return candidate;
            }
        }
        return null;
    }

    private static boolean hasExplicitSingularInstallStore(Map<String, String> files) {
        if (files == null || files.isEmpty()) return false;
        for (String path : files.keySet()) {
            String normalized = normalizePath(path);
            if (normalized.endsWith("/files/datastore/pref_persisted_asid.preferences_pb")
                    || normalized.endsWith("/shared_prefs/pref_persisted_asid.xml")
                    || normalized.endsWith("/shared_prefs/singular_install_id.xml")
                    || normalized.endsWith("/shared_prefs/singular-pref-session.xml")
                    || normalized.endsWith("/no_backup/singular-pref-session.xml")
                    || normalized.endsWith("/files/datastore/singular-pref-session.preferences_pb")) {
                return true;
            }
        }
        return false;
    }

    private static String firstSingularValue(Map<String, String> files, String[] keys) {
        for (String key : keys) {
            for (Map.Entry<String, String> entry : files.entrySet()) {
                String path = normalizePath(entry.getKey()).toLowerCase(java.util.Locale.ROOT);
                String content = decodeUrlEncoded(decodeXml(removeNulCharacters(entry.getValue())));
                if (!isSingularSearchSource(path, content)) continue;
                if ("device_id".equals(key) && !hasExplicitSingularContext(path, content)) continue;
                if (("i".equals(key) || "install_time".equals(key))
                        && !isSingularInstallEvent(path, content)) continue;

                String candidate = extractSingularCandidate(content, key);
                if (!SingularValueValidator.isValidIdentifier(candidate) && isSingularSdidKey(key)) {
                    candidate = extractContextualSingularIdentifier(content);
                }
                if (SingularValueValidator.isValidIdentifier(candidate)) return candidate.trim();

                Matcher encoded = BASE64_TOKEN.matcher(content);
                while (encoded.find()) {
                    String decoded = decodeBase64Text(encoded.group());
                    if (decoded == null) continue;
                    decoded = decodeUrlEncoded(decodeXml(decoded));
                    candidate = extractSingularCandidate(decoded, key);
                    if (SingularValueValidator.isValidIdentifier(candidate)) return candidate.trim();
                }
            }
        }
        return null;
    }

    private static String firstSingularValue(Map<String, String> files, String[] keys,
                                              String deviceGaid, String singularGaid) {
        return firstSingularValue(files, keys, deviceGaid, singularGaid, false);
    }

    private static String firstSingularValue(Map<String, String> files, String[] keys,
                                              String deviceGaid, String singularGaid,
                                              boolean allowCustomUserIdFromSelectedApp) {
        for (String key : keys) {
            for (Map.Entry<String, String> entry : files.entrySet()) {
                String path = normalizePath(entry.getKey()).toLowerCase(java.util.Locale.ROOT);
                // Remove UTF-16LE interleaved NULs before URL decoding; spaces break %xx sequences.
                String content = decodeUrlEncoded(decodeXml(removeNulCharacters(entry.getValue())));
                boolean customUserInstallKey = "custom_user_id".equalsIgnoreCase(key);
                if (customUserInstallKey
                        && ((!isExplicitSingularCustomUserInstallSource(path)
                        && !allowCustomUserIdFromSelectedApp)
                        || !SingularValueValidator.isExplicitCustomUserInstallId(
                        extractSingularCandidate(content, key)))) continue;
                if (!isSingularSearchSource(path, content)
                        && !(isUnityPlayerPrefsPath(path))
                        && !(isSingularInstallIdKey(key))) continue;
                if (("device_id".equalsIgnoreCase(key) || "deviceId".equalsIgnoreCase(key))
                        && !hasExplicitSingularContext(path, content)) continue;
                if (isGenericSingularKey(key)
                        && !hasExplicitSingularContext(path, content)
                        && !isUnityPlayerPrefsPath(path)) continue;
                if (("i".equals(key) || "install_time".equals(key))
                        && !isSingularInstallEvent(path, content)) continue;

                String candidate = extractSingularCandidate(content, key);
                if (!SingularValueValidator.isValidIdentifier(candidate) && isSingularSdidKey(key)) {
                    candidate = extractContextualSingularIdentifier(content);
                }
                String normalizedUuid = normalizeUuidCandidate(candidate);
                if (normalizedUuid != null) candidate = normalizedUuid;
                if (customUserInstallKey && normalizedUuid == null) continue;
                if (isGenericSingularKey(key) && normalizedUuid == null) continue;
                if (SingularValueValidator.isValidIdentifier(candidate)
                        && !candidate.equalsIgnoreCase(deviceGaid)
                        && !candidate.equalsIgnoreCase(singularGaid)
                        && !hasExcludedUuidContextForValue(content, candidate, customUserInstallKey)) {
                    return candidate.trim();
                }

                Matcher encoded = BASE64_TOKEN.matcher(content);
                while (encoded.find()) {
                    String decoded = decodeBase64Text(encoded.group());
                    if (decoded == null) continue;
                    decoded = decodeUrlEncoded(decodeXml(decoded));
                    candidate = extractSingularCandidate(decoded, key);
                    normalizedUuid = normalizeUuidCandidate(candidate);
                    if (normalizedUuid != null) candidate = normalizedUuid;
                    if (customUserInstallKey && normalizedUuid == null) continue;
                    if (isGenericSingularKey(key) && normalizedUuid == null) continue;
                    if (SingularValueValidator.isValidIdentifier(candidate)
                            && !candidate.equalsIgnoreCase(deviceGaid)
                            && !candidate.equalsIgnoreCase(singularGaid)
                            && !hasExcludedUuidContextForValue(decoded, candidate, customUserInstallKey)) {
                        return candidate.trim();
                    }
                }
            }
        }
        return null;
    }

    private static String firstUuidFromBase64SingularPayload(Map<String, String> files,
                                                               String deviceGaid,
                                                               String singularGaid) {
        String[] keys = new String[]{
                "sdid", "singular-id", "singular_id", "singular_device_id",
                "singularDeviceId", "singular_sdid", "singular.sdid",
                "install_id", "singular_install_id", "singular-install-id",
                "singularInstallId", "installId", "siid", "first_install_id",
                "first_install", "first_install_time", "singular_first_install",
                "singular_first_install_id", "singular.install_id",
                "install_receipt_id", "attribution_install_id"
        };
        for (Map.Entry<String, String> entry : files.entrySet()) {
            String path = normalizePath(entry.getKey()).toLowerCase(java.util.Locale.ROOT);
            String content = decodeUrlEncoded(decodeXml(entry.getValue()));
            boolean sourceEvidence = path.contains("singular") || isUnityPlayerPrefsPath(path)
                    || hasSingularKeyContext(content);
            if (!sourceEvidence) continue;
            Matcher tokens = BASE64_TOKEN.matcher(content);
            while (tokens.find()) {
                String token = tokens.group();
                if (token.length() < 20 || token.length() > 512) continue;
                byte[] decodedBytes = decodeBase64Payload(token);
                if (decodedBytes == null) continue;

                if (decodedBytes.length == 16) {
                    String binaryUuid = uuidFromBinary(decodedBytes, 0, false);
                    if (binaryUuid == null) binaryUuid = uuidFromBinary(decodedBytes, 0, true);
                    if (binaryUuid != null && !binaryUuid.equalsIgnoreCase(deviceGaid)
                            && !binaryUuid.equalsIgnoreCase(singularGaid)) return binaryUuid;
                }

                String decoded = new String(decodedBytes, StandardCharsets.UTF_8);
                decoded = decodeUrlEncoded(decodeXml(removeNulCharacters(decoded)));
                for (String key : keys) {
                    String candidate = normalizeUuidCandidate(extractSingularCandidate(decoded, key));
                    if (candidate != null && !candidate.equalsIgnoreCase(deviceGaid)
                            && !candidate.equalsIgnoreCase(singularGaid)
                            && !hasExcludedUuidContextForValue(decoded, candidate)) return candidate;
                }

                Matcher uuids = UUID_OR_HEX32.matcher(decoded);
                while (uuids.find()) {
                    String candidate = normalizeUuidCandidate(uuids.group());
                    if (candidate == null || candidate.equalsIgnoreCase(deviceGaid)
                            || candidate.equalsIgnoreCase(singularGaid)) continue;
                    if (hasExcludedUuidContext(decoded, uuids.start(), uuids.end())) continue;
                    return candidate;
                }
            }
        }
        return null;
    }

    private static boolean isSingularInstallIdKey(String key) {
        return SingularValueValidator.isInstallIdKey(key);
    }

    private static boolean isExplicitSingularCustomUserInstallSource(String path) {
        if (path == null) return false;
        String normalized = normalizePath(path).toLowerCase(java.util.Locale.ROOT);
        return normalized.endsWith("/shared_prefs/singular-pref-session.xml")
                || normalized.endsWith("/files/datastore/singular-pref-session.preferences_pb")
                || normalized.endsWith("/no_backup/singular-pref-session.xml")
                || normalized.endsWith("/shared_prefs/pref_persisted_asid.xml")
                || normalized.endsWith("/files/datastore/pref_persisted_asid.preferences_pb");
    }

    private static String promoteSingularInstallKeyToSdid(Map<String, String> files,
                                                            String candidate,
                                                            String deviceGaid,
                                                            String singularGaid) {
        String normalized = normalizeUuidCandidate(candidate);
        if (normalized == null || normalized.equalsIgnoreCase(deviceGaid)
                || normalized.equalsIgnoreCase(singularGaid)) return null;
        // Do not turn a game/account/session/event UUID into an attribution ID merely because
        // its field is named install_id. Reject excluded context wherever this candidate occurs.
        for (String content : files.values()) {
            if (hasExcludedUuidContextForValue(
                    decodeUrlEncoded(decodeXml(removeNulCharacters(content))), normalized)) {
                return null;
            }
        }
        return normalized;
    }

    private static boolean isGenericSingularKey(String key) {
        if (key == null) return false;
        String normalized = key.toLowerCase(java.util.Locale.ROOT);
        return "d".equals(normalized) || "id".equals(normalized) || "uid".equals(normalized);
    }

    private static String normalizeUuidCandidate(String candidate) {
        if (candidate == null) return null;
        String value = candidate.trim();
        if (value.matches("(?i)[0-9a-f]{32}")) {
            String hex = value.toLowerCase(java.util.Locale.ROOT);
            value = hex.substring(0, 8) + "-" + hex.substring(8, 12) + "-"
                    + hex.substring(12, 16) + "-" + hex.substring(16, 20) + "-"
                    + hex.substring(20);
        }
        if (!UUID_VALUE.matcher(value).matches()
                || "00000000-0000-0000-0000-000000000000".equalsIgnoreCase(value)) return null;
        return value.toLowerCase(java.util.Locale.ROOT);
    }

    private static boolean isUnityPlayerPrefsPath(String path) {
        String lower = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        return lower.endsWith(".v2.playerprefs.xml") || lower.endsWith("/unityplayer.xml");
    }

    private static boolean hasExcludedUuidContext(String content, int start, int end) {
        return hasExcludedUuidContext(content, start, end, false);
    }

    private static boolean hasExcludedUuidContext(String content, int start, int end,
                                                  boolean allowCustomUserId) {
        if (content == null) return false;
        int from = Math.max(0, start - 100);
        int to = Math.min(content.length(), end + 100);
        String nearby = content.substring(from, to).toLowerCase(java.util.Locale.ROOT);
        String[] excluded = allowCustomUserId
                ? new String[]{"session_id", "session-id", "sessionid",
                        "event_id", "event-id", "eventid",
                        "ad_unit", "ad-unit", "adunit", "applovin", "unity"}
                : new String[]{"custom_user_id", "custom-user-id", "customuserid",
                        "session_id", "session-id", "sessionid",
                        "event_id", "event-id", "eventid",
                        "ad_unit", "ad-unit", "adunit", "applovin", "unity"};
        for (String token : excluded) if (nearby.contains(token)) return true;
        return false;
    }

    private static boolean hasExcludedUuidContextForValue(String content, String candidate) {
        return hasExcludedUuidContextForValue(content, candidate, false);
    }

    private static boolean hasExcludedUuidContextForValue(String content, String candidate,
                                                          boolean allowCustomUserId) {
        if (content == null || candidate == null) return false;
        Matcher matcher = UUID_OR_HEX32.matcher(content);
        while (matcher.find()) {
            String normalized = normalizeUuidCandidate(matcher.group());
            if (candidate.equalsIgnoreCase(normalized)
                    && hasExcludedUuidContext(content, matcher.start(), matcher.end(),
                    allowCustomUserId)) return true;
        }
        return false;
    }

    private static boolean isSingularSdidKey(String key) {
        if (key == null) return false;
        switch (key.toLowerCase(java.util.Locale.ROOT)) {
            case "sdid":
            case "singular-id":
            case "singular_id":
            case "singular_device_id":
            case "singulardeviceid":
            case "singular_sdid":
            case "singular.sdid":
            case "singularid":
            case "device_id":
            case "deviceid":
            case "d":
            case "id":
            case "uid":
                return true;
            default:
                return false;
        }
    }

    private static String extractSingularCandidate(String content, String key) {
        String raw = extractValue(content, key);
        if (raw == null && content != null && key != null) {
            // grep -o fallback snippets start at the key, not at the opening XML tag.
            // Recover only a strict UUID/Hex32 immediately associated with that key.
            Pattern keyedIdentifier = Pattern.compile("(?i)" + Pattern.quote(key)
                    + "[^A-Za-z0-9]{0,96}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                    + "[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})");
            Matcher keyedMatch = keyedIdentifier.matcher(content);
            if (keyedMatch.find()) raw = keyedMatch.group(1);
        }
        if (raw == null) return null;
        String decoded = decodeBase64Text(raw);
        if (SingularValueValidator.isValidIdentifier(decoded)) return decoded.trim();
        return SingularValueValidator.isValidIdentifier(raw) ? raw.trim() : null;
    }

    private static String extractContextualSingularIdentifier(String content) {
        String decoded = decodeUrlEncoded(decodeXml(content == null ? "" : content));
        Matcher matcher = SINGULAR_ID_WITH_CONTEXT.matcher(decoded);
        while (matcher.find()) {
            String candidate = cleanCandidate(matcher.group(1));
            if (SingularValueValidator.isValidIdentifier(candidate)) return candidate;
        }
        return null;
    }

    private static String decodeBase64Text(String value) {
        if (value == null) return null;
        String token = value.trim();
        if (token.length() < 12 || !token.matches("[A-Za-z0-9+/_=-]{12,}")) return null;
        byte[] bytes = decodeBase64Payload(token.replace('-', '+').replace('_', '/'));
        if (bytes == null || bytes.length == 0) return null;
        String decoded = new String(bytes, StandardCharsets.UTF_8).trim();
        if (decoded.isEmpty()) return null;
        int printable = 0;
        for (int i = 0; i < decoded.length(); i++) {
            char c = decoded.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t' || c >= 0x20) printable++;
        }
        return printable * 100 >= decoded.length() * 85 ? decoded : null;
    }

    private static boolean hasSingularKeyContext(String content) {
        String lower = decodeUrlEncoded(decodeXml(content == null ? "" : content))
                .toLowerCase(java.util.Locale.ROOT);
        return lower.contains("singular") || lower.contains("sdid")
                || lower.contains("singular_id") || lower.contains("singular-id")
                || lower.contains("singular_device_id") || lower.contains("singulardeviceid")
                || lower.contains("singular_sdid") || lower.contains("singular.sdid")
                || lower.contains("persisted_asid");
    }

    private static boolean isSingularSearchSource(String path, String content) {
        String lowerPath = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        if (lowerPath.contains("singular")) return true;
        // Unity PlayerPrefs is only evidence when its contents contain a Singular key.
        return hasSingularKeyContext(content);
    }

    private static boolean hasExplicitSingularContext(String path, String content) {
        String lowerPath = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        return lowerPath.contains("singular") || hasSingularKeyContext(content);
    }

    private static boolean isSingularInstallEvent(String path, String content) {
        String lowerPath = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        String lower = decodeUrlEncoded(decodeXml(content == null ? "" : content))
                .toLowerCase(java.util.Locale.ROOT);
        boolean singularContext = lowerPath.contains("singular")
                || lower.contains("singular") || lower.contains("sdid")
                || lower.contains("singular_id") || lower.contains("singular-id");
        return singularContext && (lower.contains("__install__")
                || lower.contains("session_start") || lower.contains("install_id")
                || lower.contains("singular_install_id") || lower.contains("persisted_asid")
                || lowerPath.contains("singular") || lowerPath.contains("persisted_asid"));
    }

    private static boolean looksSingularPayload(String path, String content) {
        String lowerPath = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        return lowerPath.contains("singular") || hasSingularKeyContext(content);
    }

    private static boolean looksAppsFlyerPayload(String path, String content) {
        String lowerPath = path == null ? "" : path.toLowerCase(java.util.Locale.ROOT);
        String lower = content == null ? "" : content.toLowerCase(java.util.Locale.ROOT);
        return lowerPath.contains("appsflyer") || lowerPath.endsWith("/af_installation")
                || lowerPath.contains("/databases/af")
                || lower.contains("af_installation") || lower.contains("appsflyer_id")
                || lower.contains("af_uid") || lower.contains("androididcached");
    }

    private static String decodeUrlEncoded(String value) {
        if (value == null || value.indexOf('%') < 0) return value == null ? "" : value;
        try {
            // Preserve literal plus signs while decoding %xx sequences in Unity PlayerPrefs/JSON.
            return java.net.URLDecoder.decode(value.replace("+", "%2B"),
                    java.nio.charset.StandardCharsets.UTF_8.name());
        } catch (java.io.UnsupportedEncodingException ignored) {
            return value;
        } catch (IllegalArgumentException ignored) {
            return value;
        }
    }


    private interface ValueCheck {
        boolean isValid(String value);
    }

    private static String firstValidValue(Map<String, String> files, String[] keys,
                                          ValueCheck validator) {
        for (String key : keys) {
            for (String content : files.values()) {
                String candidate = extractValue(content, key);
                if (validator.isValid(candidate)) return candidate.trim();
            }
        }
        return null;
    }

    private static String firstAppsFlyerValue(Map<String, String> files, String[] keys,
                                              ValueCheck validator) {
        if (files == null || keys == null) return null;
        for (String key : keys) {
            String lowerKey = key == null ? "" : key.toLowerCase(java.util.Locale.ROOT);
            boolean explicitAfKey = "af_installation".equals(lowerKey)
                    || "appsflyer_id".equals(lowerKey) || "af_uid".equals(lowerKey)
                    || "appsflyerid".equals(lowerKey) || "af_id".equals(lowerKey);
            for (Map.Entry<String, String> entry : files.entrySet()) {
                String path = normalizePath(entry.getKey()).toLowerCase(java.util.Locale.ROOT);
                boolean afPath = path.contains("appsflyer")
                        || path.endsWith("/af_installation") || path.contains("/databases/af");
                if (!afPath && !explicitAfKey) continue;
                String candidate = extractValue(removeNulCharacters(entry.getValue()), key);
                if (validator.isValid(candidate)) return candidate.trim();
            }
        }
        return null;
    }

    private static String firstFileEnding(Map<String, String> files, String suffix) {
        for (Map.Entry<String, String> entry : files.entrySet()) {
            if (normalizePath(entry.getKey()).endsWith(suffix)) return entry.getValue();
        }
        return null;
    }

    private static String firstNonEmptyLine(String content) {
        if (content == null) return null;
        for (String line : content.split("\\r?\\n")) {
            String candidate = line.trim();
            if (!candidate.isEmpty()) return candidate;
        }
        return null;
    }

    /** Reads XML SharedPreferences, JSON embedded in XML strings, and simple key=value text. */
    static String extractValue(String content, String key) {
        if (content == null || content.isEmpty() || key == null || key.isEmpty()) return null;
        String decoded = decodeUrlEncoded(decodeXml(content));

        Matcher elements = XML_ELEMENT.matcher(decoded);
        while (elements.find()) {
            if (key.equals(xmlAttribute(elements.group(2), "name"))) {
                String candidate = cleanCandidate(elements.group(3));
                if (candidate != null) return candidate;
            }
        }

        Matcher emptyElements = XML_EMPTY_ELEMENT.matcher(decoded);
        while (emptyElements.find()) {
            if (key.equals(xmlAttribute(emptyElements.group(2), "name"))) {
                String candidate = cleanCandidate(xmlAttribute(emptyElements.group(2), "value"));
                if (candidate != null) return candidate;
            }
        }

        String quotedKey = Pattern.quote(key);
        Pattern json = Pattern.compile("[\\\"']?" + quotedKey
                + "[\\\"']?\\s*:\\s*[\\\"']?([^\\\"'\\s,}\\]]+)",
                Pattern.CASE_INSENSITIVE);
        Matcher jsonMatch = json.matcher(decoded);
        if (jsonMatch.find()) {
            String candidate = cleanCandidate(jsonMatch.group(1));
            if (candidate != null) return candidate;
        }

        Pattern property = Pattern.compile("(?im)(?:^|[\\s;,{])" + quotedKey
                + "\\s*[=:]\\s*[\\\"']?([^\\\"'\\s,;}<>]+)",
                Pattern.CASE_INSENSITIVE);
        Matcher propertyMatch = property.matcher(decoded);
        if (propertyMatch.find()) return cleanCandidate(propertyMatch.group(1));
        return null;
    }

    private static String xmlAttribute(String tagAttributes, String name) {
        if (tagAttributes == null || name == null) return null;
        Pattern attribute = Pattern.compile("\\b" + Pattern.quote(name)
                + "\\s*=\\s*([\\\"'])(.*?)\\1",
                Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
        Matcher matcher = attribute.matcher(tagAttributes);
        return matcher.find() ? cleanCandidate(matcher.group(2)) : null;
    }

    private static String removeNulCharacters(String value) {
        return value == null ? "" : value.replace(String.valueOf((char) 0), "");
    }

    private static String decodeXml(String value) {
        return value == null ? "" : value.replace("&quot;", String.valueOf((char) 34))
                .replace("&apos;", "'").replace("&#39;", "'")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    private static String cleanCandidate(String raw) {
        if (raw == null) return null;
        String value = decodeXml(raw).trim();
        while (value.length() >= 2) {
            int first = value.charAt(0);
            int last = value.charAt(value.length() - 1);
            if (!((first == 34 && last == 34) || (first == 39 && last == 39))) break;
            value = value.substring(1, value.length() - 1).trim();
        }
        return value.isEmpty() ? null : value;
    }

    private static boolean isValidAppsFlyerId(String raw) {
        if (!isValidSafeIdentifier(raw)) return false;
        String lower = raw.trim().toLowerCase(java.util.Locale.ROOT);
        return !lower.equals("null") && !lower.equals("undefined")
                && !lower.equals("unknown") && !lower.contains("custom_user_id");
    }

    private static boolean isValidSafeIdentifier(String raw) {
        if (raw == null) return false;
        String value = raw.trim();
        if (!value.equals(raw) || value.length() < 8 || value.length() > 160) return false;
        if (!value.matches("[A-Za-z0-9][A-Za-z0-9._:-]{7,159}")) return false;
        String lower = value.toLowerCase(java.util.Locale.ROOT);
        return !lower.equals("null") && !lower.equals("undefined")
                && !lower.equals("none") && !lower.equals("unknown");
    }

    private static String cleanField(String value) {
        if (value == null) return "";
        return value.replace('|', ' ').replace((char) 9, ' ')
                .replace((char) 13, ' ').replace((char) 10, ' ').trim();
    }

    private static String diagnosticSuffix(String stderr) {
        if (stderr == null || stderr.trim().isEmpty()) return "";
        String cleaned = stderr.replaceAll("[\\r\\n\\t]+", " ").trim();
        if (cleaned.length() > 260) cleaned = cleaned.substring(0, 260);
        return " • " + cleaned;
    }
}
