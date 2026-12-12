package com.renzo.idscanner;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * In-memory, local-only diagnostic trace for a single selected-app scan.
 * It never uploads data. The UI copies/saves the completed text only on user request.
 */
final class ScanTraceLogger {
    private static final int MAX_CONTEXT = 240;
    private static final int MAX_STDERR = 6000;
    private final StringBuilder report = new StringBuilder(4096);
    private final long startedAtMs = System.currentTimeMillis();

    ScanTraceLogger(String packageName, String requestedProvider, boolean deepScan) {
        line("RENZOSCAN DEEP DIAGNOSTIC LOG");
        line("Started: " + timestamp(startedAtMs));
        line("Package: " + safe(packageName));
        line("Requested provider: " + safe(requestedProvider));
        line("Scan mode: " + (deepScan ? "DEEP" : "QUICK"));
        line("Telemetry: LOCAL ONLY • NOT UPLOADED");
    }

    synchronized void section(String title) {
        line("");
        line("=== " + safe(title) + " ===");
    }

    synchronized void add(String key, Object value) {
        line(safe(key) + ": " + safe(String.valueOf(value)));
    }

    synchronized void command(String stage, String command, RootShellExecutor.Result result) {
        section("EXECUTION TRACE • " + stage);
        add("Command", command);
        if (result == null) {
            add("Result", "No process result returned");
            return;
        }
        add("Execution command", result.executionCommand.isEmpty()
                ? command : result.executionCommand);
        add("Execution mode", result.executionCommand.contains("(stdin; closed)")
                ? "su-stdin-closed" : (result.usedScriptFile ? "script-file" : "direct"));
        add("usedScriptFile", result.usedScriptFile);
        add("Temporary script path", result.scriptPath);
        add("Script length", result.scriptBody == null ? "0 chars" : result.scriptBody.length() + " chars");
        add("Script start marker", result.stdout != null
                && result.stdout.contains("RENZO_SCRIPT_FILE_STARTED"));
        add("Elapsed", result.elapsedMs + " ms");
        add("exitCode", result.exitCode);
        add("timedOut", result.timedOut);
        add("fallbackUsed", result.fallbackUsed);
        add("rootUID0", result.stdout != null
                && (result.stdout.contains("RENZO_ROOT_OK")
                || result.stdout.contains("RENZO_DIAG_ROOT_UID0")));
        add("stdoutBytes", result.stdout == null ? 0
                : result.stdout.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
        add("stdoutMarkers", markerSummary(result.stdout));
        add("stderr", truncate(result.stderr, MAX_STDERR));
        if (!result.scriptBody.isEmpty()) {
            report.append("Script source BEGIN\\n")
                    .append(result.scriptBody)
                    .append("\\nScript source END\\n");
        }
    }

    synchronized void candidate(String value, String path, String context, String decision) {
        section("UUID / HEX32 CANDIDATE");
        add("Value", value);
        add("File", path);
        add("Nearby context", truncate(context, MAX_CONTEXT));
        add("Decision", decision);
    }

    synchronized void inventory(String rawRecord) {
        line(safe(rawRecord));
    }

    synchronized String build() {
        return report.toString() + "Total elapsed: "
                + Math.max(0L, System.currentTimeMillis() - startedAtMs) + " ms\n";
    }

    static String withEnvironment(String trace, String appLabel, String packageName,
                                  int sdkInt, String[] supportedAbis,
                                  Iterable<String> dexProviders, String selectedProvider) {
        StringBuilder header = new StringBuilder(512);
        header.append("=== DEVICE / APP ENVIRONMENT ===\n")
                .append("App: ").append(safe(appLabel)).append('\n')
                .append("Package: ").append(safe(packageName)).append('\n')
                .append("SDK_INT: ").append(sdkInt).append('\n')
                .append("ABI: ").append(supportedAbis == null ? "unknown"
                        : safe(join(supportedAbis))).append('\n')
                .append("DEX providers: ").append(safe(join(dexProviders))).append('\n')
                .append("Selected provider: ").append(safe(selectedProvider)).append('\n')
                .append("Last root preflight UID 0: ").append(RootAttributionScanner.lastRootCheckUid0()).append('\n')
                .append("Last root preflight response: ").append(rootCheckElapsed()).append('\n');
        return header + (trace == null ? "" : trace);
    }

    static String selectionHeader(String appLabel, String packageName, int sdkInt,
                                  String[] supportedAbis, Iterable<String> dexProviders,
                                  String selectedProvider, boolean rootPreviouslyVerified) {
        StringBuilder result = new StringBuilder();
        result.append("RENZOSCAN DEEP DIAGNOSTIC LOG\n")
                .append("Started: ").append(timestamp(System.currentTimeMillis())).append('\n')
                .append("App: ").append(safe(appLabel)).append('\n')
                .append("Package: ").append(safe(packageName)).append('\n')
                .append("SDK_INT: ").append(sdkInt).append('\n')
                .append("ABI: ").append(supportedAbis == null ? "unknown"
                        : safe(join(supportedAbis))).append('\n')
                .append("DEX providers: ").append(safe(join(dexProviders))).append('\n')
                .append("Selected provider: ").append(safe(selectedProvider)).append('\n')
                .append("Root previously verified: ").append(rootPreviouslyVerified).append('\n')
                .append("Last root preflight UID 0: ").append(RootAttributionScanner.lastRootCheckUid0()).append('\n')
                .append("Last root preflight response: ").append(rootCheckElapsed()).append('\n')
                .append("Telemetry: LOCAL ONLY • NOT UPLOADED\n");
        return result.toString();
    }

    static String append(String report, String section, String body) {
        StringBuilder result = new StringBuilder(report == null ? "" : report);
        result.append("\n=== ").append(safe(section)).append(" ===\n")
                .append(body == null ? "" : body);
        if (result.length() == 0 || result.charAt(result.length() - 1) != '\n') result.append('\n');
        return result.toString();
    }

    private void line(String value) {
        report.append(value == null ? "" : value).append('\n');
    }

    private static String markerSummary(String output) {
        if (output == null || output.isEmpty()) return "empty";
        int files = count(output, "RENZO_FILE_BEGIN")
                + count(output, "RENZO_FILE_BASE64_BEGIN")
                + count(output, "RENZO_FILE_HEX_BEGIN")
                + count(output, "RENZO_FILE_TEXT_BEGIN");
        return "ROOT_UID0=" + (output.contains("RENZO_ROOT_OK")
                || output.contains("RENZO_DIAG_ROOT_UID0"))
                + ", scriptStarted=" + output.contains("RENZO_SCRIPT_FILE_STARTED")
                + ", filePayloadMarkers=" + files
                + ", appDirectories=" + count(output, "RENZO_APP_DIR")
                + ", inventoriedFiles=" + count(output, "RENZO_DIAG_FILE");
    }

    private static int count(String value, String token) {
        int count = 0, from = 0;
        while ((from = value.indexOf(token, from)) >= 0) {
            count++;
            from += token.length();
        }
        return count;
    }

    private static String rootCheckElapsed() {
        long elapsed = RootAttributionScanner.lastRootCheckElapsedMs();
        return elapsed < 0L ? "not measured in this process" : elapsed + " ms";
    }

    private static String timestamp(long millis) {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS Z", Locale.US)
                .format(new Date(millis));
    }

    private static String join(String[] values) {
        if (values == null || values.length == 0) return "unknown";
        StringBuilder result = new StringBuilder();
        for (String value : values) {
            if (result.length() > 0) result.append(", ");
            result.append(value);
        }
        return result.toString();
    }

    static String joinValues(Iterable<String> values) {
        if (values == null) return "none";
        StringBuilder result = new StringBuilder();
        for (String value : values) {
            if (result.length() > 0) result.append(", ");
            result.append(value);
        }
        return result.length() == 0 ? "none" : result.toString();
    }

    private static String join(Iterable<String> values) {
        return joinValues(values);
    }

    private static String truncate(String value, int limit) {
        if (value == null || value.trim().isEmpty()) return "(empty)";
        String normalized = value.replace('\r', ' ').trim();
        return normalized.length() <= limit ? normalized
                : normalized.substring(0, limit) + "… [truncated]";
    }

    private static String safe(String value) {
        if (value == null || value.isEmpty()) return "(empty)";
        return value.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ');
    }
}
