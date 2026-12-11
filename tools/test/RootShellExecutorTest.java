package com.renzo.idscanner;

import java.io.File;
import java.nio.file.Files;

public final class RootShellExecutorTest {
    public static void main(String[] args) throws Exception {
        testLargeScriptIsWrittenToStdin();
        testFallbackShellIsUsedWhenPrimaryExitsWithoutMarker();
        testStderrIsCapturedSeparately();
        testTimeoutIsReported();
        testCancellationKillsTheShellProcess();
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


    private static void testCancellationKillsTheShellProcess() throws Exception {
        File pidFile = File.createTempFile("renzo-su-process", ".pid");
        pidFile.delete();
        try {
            String script = "printf '%s\\n' \\"$\\" > '" + pidFile.getAbsolutePath()
                    + "'\\nexec sleep 30\\n";
            Thread runner = new Thread(() -> {
                try {
                    RootShellExecutor.executeWithCommands(
                            new String[]{"sh", "-s"}, null, script, 30000L);
                } catch (InterruptedException expected) {
                    Thread.currentThread().interrupt();
                } catch (Exception error) {
                    throw new AssertionError(error);
                }
            }, "root-shell-cancellation-test");
            runner.start();

            long deadline = System.currentTimeMillis() + 2500L;
            while (!pidFile.isFile() && System.currentTimeMillis() < deadline) {
                Thread.sleep(10L);
            }
            check(pidFile.isFile(), "shell process must start before cancellation");
            long pid = Long.parseLong(Files.readString(pidFile.toPath()).trim());

            runner.interrupt();
            runner.join(2500L);
            check(!runner.isAlive(), "cancelled root worker must return promptly");

            for (int i = 0; i < 30 && ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false); i++) {
                Thread.sleep(20L);
            }
            check(!ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false),
                    "interrupting a selected-app scan must forcibly stop its shell process");
        } finally {
            Files.deleteIfExists(pidFile.toPath());
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
