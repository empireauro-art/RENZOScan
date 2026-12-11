package com.renzo.idscanner;

public final class RootShellExecutorTest {
    public static void main(String[] args) throws Exception {
        testLargeScriptIsWrittenToStdin();
        testFallbackShellIsUsedWhenPrimaryExitsWithoutMarker();
        testStderrIsCapturedSeparately();
        testTimeoutIsReported();
        System.out.println("RootShellExecutorTest: OK");
    }

    private static void testLargeScriptIsWrittenToStdin() throws Exception {
        StringBuilder script = new StringBuilder();
        script.append("#");
        for (int i = 0; i < 15000; i++) script.append('x');
        script.append("\nprintf 'RENZO_ROOT_OK\\n'\nprintf 'stdin-script-reached\\n'\n");
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommands(
                new String[]{"sh", "-s"}, new String[]{"sh", "-s"}, script.toString(), 2000L);
        check(result.stdout.contains("RENZO_ROOT_OK"), "large stdin script must execute");
        check(result.stdout.contains("stdin-script-reached"), "stdin content must reach the child shell");
        check(!result.timedOut, "large stdin script must not time out");
    }

    private static void testFallbackShellIsUsedWhenPrimaryExitsWithoutMarker() throws Exception {
        String script = "printf 'RENZO_ROOT_OK\\n'\nprintf 'fallback-reached\\n'\n";
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommands(
                new String[]{"sh", "-c", "exit 0"},
                new String[]{"sh", "-s"}, script, 2000L);
        check(result.fallbackUsed, "fallback shell must be attempted after no root marker");
        check(result.stdout.contains("RENZO_ROOT_OK"), "fallback must execute the script");
        check(result.stdout.contains("fallback-reached"), "fallback output must be preserved");
    }

    private static void testStderrIsCapturedSeparately() throws Exception {
        String script = "printf 'root-diagnostic-fixture\\n' >&2\nprintf 'RENZO_ROOT_OK\\n'\n";
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommands(
                new String[]{"sh", "-s"}, null, script, 2000L);
        check(result.stdout.contains("RENZO_ROOT_OK"), "root marker must remain in stdout");
        check(result.stderr.contains("root-diagnostic-fixture"),
                "stderr must be captured without merging into protocol output");
    }

    private static void testTimeoutIsReported() throws Exception {
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommands(
                new String[]{"sh", "-s"}, null, "sleep 2\n", 150L);
        check(result.timedOut, "slow shell must report timeout");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
