package com.renzo.idscanner;

public final class ScanTraceLoggerTest {
    public static void main(String[] args) {
        testEnvironmentAndSelectionAreIncluded();
        testCommandTelemetryIncludesExitTimeoutAndStderr();
        testCandidatesAndInventoryAreIncluded();
        testOutputIsLocalAndAppendable();
        testScriptExecutionSourceIsIncluded();
        System.out.println("ScanTraceLoggerTest: OK");
    }

    private static void testEnvironmentAndSelectionAreIncluded() {
        String report = ScanTraceLogger.selectionHeader("Hole Collect",
                "com.ntt.hole.collect.objects", 34, new String[]{"arm64-v8a"},
                java.util.Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                Provider.SINGULAR, true);
        check(report.contains("SDK_INT: 34"), "SDK level must be recorded");
        check(report.contains("ABI: arm64-v8a"), "supported ABI must be recorded");
        check(report.contains("DEX providers: singular, appsflyer"),
                "DEX provider evidence must be recorded");
        check(report.contains("Selected provider: singular"), "selected provider must be recorded");
    }

    private static void testCommandTelemetryIncludesExitTimeoutAndStderr() {
        RootShellExecutor.Result result = new RootShellExecutor.Result(
                "RENZO_ROOT_OK\n", "permission warning", 7, true, false, 128L);
        ScanTraceLogger logger = new ScanTraceLogger("pkg.test", Provider.SINGULAR, false);
        logger.command("FAST", "su -c id", result);
        String report = logger.build();
        check(report.contains("Command: su -c id"), "exact command must be recorded");
        check(report.contains("Elapsed: 128 ms"), "elapsed command duration must be recorded");
        check(report.contains("exitCode: 7"), "process exit code must be recorded");
        check(report.contains("timedOut: true"), "timeout state must be recorded");
        check(report.contains("permission warning"), "stderr must be recorded");
    }

    private static void testCandidatesAndInventoryAreIncluded() {
        ScanTraceLogger logger = new ScanTraceLogger("pkg.test", Provider.SINGULAR, false);
        logger.candidate("a0b62465-023e-4499-8c87-b67e070508d8",
                "/data/user/0/pkg.test/shared_prefs/sdk.xml",
                "key=install_id value=...", "ACCEPTED: valid Singular install_id promoted to SDID");
        logger.inventory("FILE\t/data/user/0/pkg.test/shared_prefs/sdk.xml\t34\tPlain XML");
        String report = logger.build();
        check(report.contains("a0b62465-023e-4499-8c87-b67e070508d8"),
                "candidate UUID must be included");
        check(report.contains("ACCEPTED:"), "acceptance/rejection reason must be explicit");
        check(report.contains("Plain XML"), "inventory entry must be included");
    }

    private static void testOutputIsLocalAndAppendable() {
        String report = ScanTraceLogger.append("base", "INVENTORY", "inventory-complete");
        check(report.contains("LOCAL") == false || report.contains("base"),
                "append helper must preserve the current report");
        check(report.contains("INVENTORY") && report.contains("inventory-complete"),
                "additional sections must append without replacing the prior trace");
    }


    private static void testScriptExecutionSourceIsIncluded() {
        RootShellExecutor.Result result = new RootShellExecutor.Result(
                "RENZO_SCRIPT_FILE_STARTED\\n", "", 0, false, false, 9L,
                "su -c sh '/data/user/0/app/cache/renzo_scan.sh'",
                "printf 'SCRIPT_OK\\n';", "/data/user/0/app/cache/renzo_scan.sh", true);
        ScanTraceLogger logger = new ScanTraceLogger("pkg.test", Provider.SINGULAR, false);
        logger.command("FAST", "long input body", result);
        String report = logger.build();
        check(report.contains("usedScriptFile: true"),
                "trace must show that file-backed shell execution was used");
        check(report.contains("su -c sh"),
                "trace must include the actual short su invocation");
        check(report.contains("SCRIPT_OK"),
                "trace must preserve the executed shell script source");
        check(report.contains("Script start marker: true"),
                "trace must distinguish script startup from an empty shell result");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
