package com.renzo.idscanner;

import java.io.IOException;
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
    private static final long SCAN_TIMEOUT_MS = 3000L;
    private static final String ROOT_MARKER = "RENZO_ROOT_OK";
    private static final String FILE_BEGIN = "RENZO_FILE_BEGIN";
    private static final String FILE_END = "RENZO_FILE_END";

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
               Map<String, Map<String, String>> recordsByPackage, int scannedPackages,
               String diagnostic, String deviceGaid, boolean timedOut, boolean commandSucceeded) {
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

    /** Permission prompts are allowed to remain open until the user responds. */
    static boolean checkRoot() {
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
            return process.exitValue() == 0 && "0".equals(result.toString().trim());
        } catch (IOException | InterruptedException | SecurityException error) {
            if (error instanceof InterruptedException) Thread.currentThread().interrupt();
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
        String command = buildCommand(packageNames, onlyProvider, deepScan);
        RootShellExecutor.Result result =
                RootShellExecutor.executeDirect(command, SCAN_TIMEOUT_MS);
        return parseOutput(result.stdout, result.stderr, result.exitCode, result.timedOut,
                packageNames);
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
        String provider = Provider.isSupported(onlyProvider) ? onlyProvider : "all";
        List<String> packages = validPackages(packageNames);
        LinkedHashSet<String> appBases = new LinkedHashSet<>();
        appBases.add(trimTrailingSlash(dataRoot));
        appBases.add(trimTrailingSlash(userDataRoot));
        appBases.add(trimTrailingSlash(userDeRoot));

        List<String> relativeFiles = new ArrayList<>();
        if (!Provider.SINGULAR.equals(provider)) {
            relativeFiles.add("shared_prefs/appsflyer-data.xml");
            relativeFiles.add("no_backup/appsflyer-data.xml");
            relativeFiles.add("files/AF_INSTALLATION");
        }
        if (!Provider.APPSFLYER.equals(provider) && !Provider.ADJUST.equals(provider)) {
            relativeFiles.add("shared_prefs/pref-singular-id.xml");
            relativeFiles.add("shared_prefs/singular-pref-session.xml");
            relativeFiles.add("shared_prefs/singular_install_id.xml");
        }

        StringBuilder command = new StringBuilder(1600);
        if (enforceRoot) {
            command.append("uid=$(id -u 2>/dev/null); ")
                    .append("if [ \"$uid\" != \"0\" ]; then ")
                    .append("printf 'RENZO_ROOT_DENIED\\t%s\\n' \"$uid\"; exit 77; fi; ");
        }
        command.append("printf '").append(ROOT_MARKER).append("\\n'; ");

        if (!packages.isEmpty() && !relativeFiles.isEmpty()) {
            command.append("for pkg in ");
            for (String pkg : packages) command.append(shellQuote(pkg)).append(' ');
            command.append("; do for base in ");
            for (String base : appBases) {
                if (!base.isEmpty()) command.append(shellQuote(base)).append(' ');
            }
            command.append("; do d=\"$base/$pkg\"; [ -d \"$d\" ] || continue; ")
                    .append("printf 'RENZO_APP_DIR\\t%s\\n' \"$pkg\"; for rel in ");
            for (String relative : relativeFiles) command.append(shellQuote(relative)).append(' ');
            command.append("; do f=\"$d/$rel\"; [ -r \"$f\" ] || continue; ")
                    .append("printf '\\n").append(FILE_BEGIN).append("\\t%s\\n' \"$f\"; ")
                    .append("cat \"$f\" 2>/dev/null; ")
                    .append("printf '\\n").append(FILE_END).append("\\n'; ")
                    .append("done; done; done; ");
        }

        LinkedHashSet<String> systemFiles = new LinkedHashSet<>();
        if (!Provider.SINGULAR.equals(provider)) {
            if (ssaidFile != null && !ssaidFile.trim().isEmpty()) systemFiles.add(ssaidFile);
        }
        if (!Provider.APPSFLYER.equals(provider) || Provider.ADJUST.equals(provider)
                || "all".equals(provider)) {
            String gmsRoot = trimTrailingSlash(gmsDataRoot);
            if (!gmsRoot.isEmpty()) {
                systemFiles.add(gmsRoot + "/shared_prefs/adid_settings.xml");
            }
            systemFiles.add("/data/user/0/com.google.android.gms/shared_prefs/adid_settings.xml");
        }

        if (!systemFiles.isEmpty()) {
            command.append("for f in ");
            for (String path : systemFiles) command.append(shellQuote(path)).append(' ');
            command.append("; do [ -r \"$f\" ] || continue; ")
                    .append("printf '\\n").append(FILE_BEGIN).append("\\t%s\\n' \"$f\"; ")
                    .append("case \"$f\" in *settings_ssaid.xml) ")
                    .append("if command -v abx2xml >/dev/null 2>&1; then ")
                    .append("abx2xml \"$f\" - 2>/dev/null || cat \"$f\" 2>/dev/null; ")
                    .append("else cat \"$f\" 2>/dev/null; fi ;; ")
                    .append("*) cat \"$f\" 2>/dev/null ;; esac; ")
                    .append("printf '\\n").append(FILE_END).append("\\n'; done; ");
        }
        command.append("exit 0");
        return command.toString();
    }

    private static List<String> validPackages(List<String> packages) {
        if (packages == null || packages.isEmpty()) return Collections.emptyList();
        LinkedHashSet<String> valid = new LinkedHashSet<>();
        for (String pkg : packages) {
            if (pkg != null && PACKAGE_NAME.matcher(pkg).matches()) valid.add(pkg);
        }
        return new ArrayList<>(valid);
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
        Map<String, Set<String>> providers = new LinkedHashMap<>();
        Map<String, Map<String, String>> records = new LinkedHashMap<>();
        Map<String, Map<String, String>> appFiles = new LinkedHashMap<>();
        Map<String, String> systemFiles = new LinkedHashMap<>();
        Set<String> scannedPackages = new LinkedHashSet<>();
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
            if (line.startsWith("RENZO_APP_DIR\t")) {
                String[] fields = line.split("\\t", 2);
                if (fields.length == 2 && PACKAGE_NAME.matcher(fields[1]).matches()) {
                    scannedPackages.add(fields[1]);
                }
                continue;
            }
            if (line.startsWith(FILE_BEGIN + "\t")) {
                String path = line.substring(FILE_BEGIN.length() + 1);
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
                        appFiles.computeIfAbsent(pkg, ignored -> new LinkedHashMap<>())
                                .put(path, value);
                        scannedPackages.add(pkg);
                    } else {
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
            for (String path : files.keySet()) {
                String normalized = normalizePath(path);
                if (normalized.endsWith("/shared_prefs/appsflyer-data.xml")
                        || normalized.endsWith("/no_backup/appsflyer-data.xml")
                        || normalized.endsWith("/files/AF_INSTALLATION")) {
                    hasAppsFlyerStorage = true;
                }
                if (normalized.endsWith("/shared_prefs/pref-singular-id.xml")
                        || normalized.endsWith("/shared_prefs/singular-pref-session.xml")
                        || normalized.endsWith("/shared_prefs/singular_install_id.xml")) {
                    hasSingularStorage = true;
                }
            }

            if (hasAppsFlyerStorage) {
                addProvider(providers, pkg, Provider.APPSFLYER);
                String appsFlyerId = firstValidValue(files,
                        new String[]{"AF_INSTALLATION", "uid", "appsflyer_id",
                                "af_uid", "appsFlyerId", "af_id"},
                        RootAttributionScanner::isValidAppsFlyerId);
                if (appsFlyerId == null) {
                    String rawInstallation = firstFileEnding(files, "/files/AF_INSTALLATION");
                    if (rawInstallation != null) {
                        String candidate = firstNonEmptyLine(rawInstallation);
                        if (isValidAppsFlyerId(candidate)) appsFlyerId = candidate;
                    }
                }

                String cachedAndroidId = firstValidValue(files,
                        new String[]{"androidIdCached", "android_id_cached"},
                        RootAttributionScanner::isValidSafeIdentifier);
                String appSsaid = readPerAppSsaid(systemFiles, pkg);
                String userAgent = readUserAgent(files);

                if (appsFlyerId != null) {
                    String record = cleanField(appsFlyerId) + "|"
                            + cleanField(cachedAndroidId) + "|"
                            + cleanField(appSsaid) + "|"
                            + cleanField(userAgent);
                    records.computeIfAbsent(pkg, ignored -> new LinkedHashMap<>())
                            .put(Provider.APPSFLYER, record);
                }
            }

            if (hasSingularStorage) {
                addProvider(providers, pkg, Provider.SINGULAR);
                String sdid = firstSingularValue(files,
                        new String[]{"sdid", "singular-id", "singular_device_id",
                                "singularDeviceId", "singular_sdid", "singular.sdid", "device_id"});
                String installId = firstValidValue(files,
                        new String[]{"install_id", "singular_install_id", "singularInstallId",
                                "installId", "siid", "first_install_id", "singular.install_id"},
                        SingularValueValidator::isValidIdentifier);
                String singularGaid = firstValidValue(files,
                        new String[]{"aifa", "gaid", "advertising_id", "google_aid"},
                        SingularValueValidator::isValidGaid);
                if (sdid != null || installId != null) {
                    String record = cleanField(sdid) + "|" + cleanField(installId)
                            + "|" + cleanField(singularGaid);
                    records.computeIfAbsent(pkg, ignored -> new LinkedHashMap<>())
                            .put(Provider.SINGULAR, record);
                }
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
        return new Report(root, providers, records, scannedPackages.size(), diagnostic,
                device, timedOut, commandSucceeded);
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
     * Reads the target package's SSAID from plain XML or XML text produced by abx2xml.
     * Never substitutes "settings get secure android_id" from a root shell: that query
     * executes as UID 0 and is not the selected application's per-app SSAID.
     */
    private static String readPerAppSsaid(Map<String, String> systemFiles, String packageName) {
        for (Map.Entry<String, String> entry : systemFiles.entrySet()) {
            if (!normalizePath(entry.getKey()).endsWith("/settings_ssaid.xml")) continue;
            Matcher tags = XML_TAG.matcher(decodeXml(entry.getValue()));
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

    private static String readUserAgent(Map<String, String> files) {
        for (String content : files.values()) {
            if (content == null) continue;
            Matcher matcher = USER_AGENT.matcher(decodeXml(content));
            if (matcher.find()) {
                String value = matcher.group().trim();
                if (value.length() > 512) value = value.substring(0, 512);
                return value;
            }
        }
        return null;
    }

    private static String firstSingularValue(Map<String, String> files, String[] keys) {
        for (String key : keys) {
            for (Map.Entry<String, String> entry : files.entrySet()) {
                if ("device_id".equals(key)
                        && !normalizePath(entry.getKey()).contains("singular")) continue;
                String candidate = extractValue(entry.getValue(), key);
                if (SingularValueValidator.isValidIdentifier(candidate)) return candidate;
            }
        }
        return null;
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
        String decoded = decodeXml(content);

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
