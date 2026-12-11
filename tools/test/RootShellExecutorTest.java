package com.renzo.idscanner;

import java.io.File;
import java.nio.file.Files;

public final class RootShellExecutorTest {
    public static void main(String[] args) throws Exception {
        testSuCommandUsesShortDirectCommand();
        testChildStdinIsClosedWithoutWriting();
        testStderrIsCapturedSeparately();
        testTimeoutIsReported();
        testCancellationKillsTheShellProcess();
        System.out.println("RootShellExecutorTest: OK");
    }

    private static void testSuCommandUsesShortDirectCommand() throws Exception {
        String script = "printf 'RENZO_ROOT_OK\\n'\\nprintf 'direct-script-reached\\n'\\nexit 0\\n";
        File scriptFile = RootShellExecutor.createScriptFile(script);
        try {
            String[] suCommand = RootShellExecutor.buildSuCommand(scriptFile);
            check(suCommand.length == 3 && "su".equals(suCommand[0]) && "-c".equals(suCommand[1]),
                    "production must invoke su -c with one command argument");
            check(suCommand[2].length() < 2000,
                    "the command passed to su -c must stay below 2000 characters");
            check(!suCommand[2].contains("sh -s"),
                    "production must not launch an stdin-driven shell");

            // Execute the same su -c command body under the JVM shell in CI.
            RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                    new String[]{"sh", "-c", suCommand[2]}, 2000L);
            check(result.stdout.contains("RENZO_ROOT_OK"), "direct script must execute");
            check(result.stdout.contains("direct-script-reached"), "script output must be captured");
            check(result.exitCode == 0 && !result.timedOut && !result.fallbackUsed,
                    "direct command must finish without timeout or interactive fallback");
        } finally {
            Files.deleteIfExists(scriptFile.toPath());
        }
    }

    private static void testChildStdinIsClosedWithoutWriting() throws Exception {
        String command = "if IFS= read -r line; then printf 'STDIN_OPEN\\n'; "
                + "else printf 'STDIN_CLOSED\\n'; fi; printf 'RENZO_ROOT_OK\\n'";
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", command}, 2000L);
        check(result.stdout.contains("STDIN_CLOSED"),
                "executor must close stdin immediately without sending script content");
        check(!result.stdout.contains("STDIN_OPEN"), "no interactive stdin session may remain open");
        check(!result.fallbackUsed, "direct execution must never attempt an interactive fallback");
    }

    private static void testStderrIsCapturedSeparately() throws Exception {
        String command = "printf 'root-diagnostic-fixture\\n' >&2; printf 'RENZO_ROOT_OK\\n'";
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", command}, 2000L);
        check(result.stdout.contains("RENZO_ROOT_OK"), "root marker must remain in stdout");
        check(result.stderr.contains("root-diagnostic-fixture"),
                "stderr must be captured without merging into protocol output");
    }

    private static void testTimeoutIsReported() throws Exception {
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", "exec sleep 2"}, 150L);
        check(result.timedOut, "slow shell must report timeout");
    }

    private static void testCancellationKillsTheShellProcess() throws Exception {
        File pidFile = File.createTempFile("renzo-su-process", ".pid");
        Files.deleteIfExists(pidFile.toPath());
        try {
            String command = "printf '%s\\n' \"$$\" > '" + pidFile.getAbsolutePath()
                    + "'; exec sleep 30";
            Thread runner = new Thread(() -> {
                try {
                    RootShellExecutor.executeWithCommand(
                            new String[]{"sh", "-c", command}, 30000L);
                } catch (InterruptedException expected) {
                    Thread.currentThread().interrupt();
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
