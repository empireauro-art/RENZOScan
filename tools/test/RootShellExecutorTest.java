package com.renzo.idscanner;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public final class RootShellExecutorTest {
    public static void main(String[] args) throws Exception {
        testDirectSuCommandUsesOneShortArgument();
        testChildStdinIsClosedWithoutWriting();
        testStderrIsCapturedSeparately();
        testTimeoutIsReported();
        testCancellationKillsTheShellProcess();
        testScriptFileSuCommandIsShortAndQuoted();
        testScriptFileRunnerExecutesAndCleansUp();
        testClosedStdinScriptFinishesWithoutHanging();
        System.out.println("RootShellExecutorTest: OK");
    }

    private static void testDirectSuCommandUsesOneShortArgument() throws Exception {
        String command = "printf 'RENZO_ROOT_OK\\n'; printf 'direct-cat-path\\n'; exit 0";
        String[] suCommand = RootShellExecutor.buildDirectSuCommand(command);
        check(suCommand.length == 3 && "su".equals(suCommand[0]) && "-c".equals(suCommand[1]),
                "production must invoke ProcessBuilder with su -c");
        check(command.equals(suCommand[2]),
                "the simple file-read command must be passed directly without a script file");
        check(suCommand[2].length() < 2000,
                "single-app command must be short enough for su -c");
        check(!suCommand[2].contains("sh -s"),
                "production must not launch an stdin-driven shell");

        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", suCommand[2]}, 2000L);
        check(result.stdout.contains("RENZO_ROOT_OK"), "direct command output must be captured");
        check(result.stdout.contains("direct-cat-path"), "direct command must execute");
        check(result.exitCode == 0 && !result.timedOut && !result.fallbackUsed,
                "direct command must finish without timeout or interactive fallback");
        check(result.elapsedMs > 0L, "executor must expose measured wall-clock duration");
    }

    private static void testChildStdinIsClosedWithoutWriting() throws Exception {
        String command = "if IFS= read -r line; then printf 'STDIN_OPEN\\n'; "
                + "else printf 'STDIN_CLOSED\\n'; fi; printf 'RENZO_ROOT_OK\\n'";
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", command}, 2000L);
        check(result.stdout.contains("STDIN_CLOSED"),
                "executor must close stdin immediately without sending a script");
        check(!result.stdout.contains("STDIN_OPEN"), "no interactive stdin session may remain open");
    }

    private static void testStderrIsCapturedSeparately() throws Exception {
        String command = "printf 'root-diagnostic-fixture\\n' >&2; printf 'RENZO_ROOT_OK\\n'";
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", command}, 2000L);
        check(result.stdout.contains("RENZO_ROOT_OK"), "root marker must remain in stdout");
        check(result.stderr.contains("root-diagnostic-fixture"),
                "stderr must be captured without mixing it with protocol output");
    }

    private static void testTimeoutIsReported() throws Exception {
        RootShellExecutor.Result result = RootShellExecutor.executeWithCommand(
                new String[]{"sh", "-c", "exec sleep 2"}, 150L);
        check(result.timedOut, "slow shell must report timeout");
        check(result.elapsedMs >= 100L, "timeout result must include real elapsed duration");
    }

    private static void testCancellationKillsTheShellProcess() throws Exception {
        File pidFile = File.createTempFile("renzo-su-process", ".pid");
        Files.deleteIfExists(pidFile.toPath());
        try {
            String command = "printf '%s\\n' \"$$\" > '" + pidFile.getAbsolutePath() + "'; exec sleep 30";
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
            while (!pidFile.isFile() && System.currentTimeMillis() < deadline) Thread.sleep(10L);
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


    private static void testScriptFileSuCommandIsShortAndQuoted() throws Exception {
        File folder = Files.createTempDirectory("renzo cache with spaces").toFile();
        File script = new File(folder, "scan script.sh");
        String[] command = RootShellExecutor.buildScriptFileSuCommand(script);
        check(command.length == 3 && "su".equals(command[0]) && "-c".equals(command[1]),
                "production script mode must invoke only su -c plus one short shell argument");
        check(command[2].startsWith("sh '") && command[2].endsWith("'"),
                "script path must be shell-quoted inside sh <path>");
        check(command[2].length() < 180,
                "script mode su command must remain short regardless of script source length");
        deleteTree(folder);
    }

    private static void testScriptFileRunnerExecutesAndCleansUp() throws Exception {
        File folder = Files.createTempDirectory("renzo-script-runner").toFile();
        try {
            String script = "printf 'SCRIPT_BODY_OK\\n'; printf 'script stderr fixture\\n' >&2; exit 0";
            RootShellExecutor.Result result = RootShellExecutor.executeScriptFileForTest(
                    script, folder, 3000L);
            check(!result.usedScriptFile, "stdin script runner must not create a temporary script file");
            check(result.scriptPath.isEmpty(), "stdin script runner must not report a temporary path");
            check(result.scriptBody.contains("SCRIPT_BODY_OK"),
                    "the executed script source must remain available in diagnostics");
            check(result.executionCommand.equals("sh (stdin; closed)"),
                    "the test runner must report stdin execution with a closed input stream");
            check(result.stdout.contains("RENZO_SCRIPT_FILE_STARTED")
                            && result.stdout.contains("SCRIPT_BODY_OK"),
                    "the file script must emit its start marker and execute its body");
            check(result.stderr.contains("script stderr fixture"),
                    "stderr from the script file must be captured");
            check(result.exitCode == 0 && !result.timedOut,
                    "script-file execution must preserve the shell exit code");
            check(result.scriptPath.isEmpty(),
                    "stdin execution must not leave a temporary script path");
        } finally {
            deleteTree(folder);
        }
    }

    private static void testClosedStdinScriptFinishesWithoutHanging() throws Exception {
        File folder = Files.createTempDirectory("renzo-stdin-runner").toFile();
        try {
            StringBuilder largeScript = new StringBuilder(256 * 1024);
            largeScript.append("printf 'STDIN_SCRIPT_BEGIN\\n';\\n");
            for (int i = 0; i < 12000; i++) {
                largeScript.append(": # stdin-line-").append(i).append('\\n');
            }
            largeScript.append("printf 'STDIN_SCRIPT_END\\n';\\n");
            long started = System.nanoTime();
            RootShellExecutor.Result result = RootShellExecutor.executeScriptFileForTest(
                    largeScript.toString(), folder, 2500L);
            long elapsed = (System.nanoTime() - started) / 1_000_000L;
            check(!result.timedOut && result.exitCode == 0,
                    "closed-stdin shell must finish the complete script before timeout");
            check(result.stdout.contains("RENZO_SCRIPT_FILE_STARTED")
                            && result.stdout.contains("STDIN_SCRIPT_BEGIN")
                            && result.stdout.contains("STDIN_SCRIPT_END"),
                    "stdin script must execute from its first command through its final command");
            check(!result.usedScriptFile && result.scriptPath.isEmpty(),
                    "stdin mode must not create or report a script file");
            check(result.executionCommand.contains("stdin; closed"),
                    "diagnostics must identify closed-stdin execution mode");
            check(elapsed < 2500L,
                    "closing stdin must let the shell terminate instead of hanging");
        } finally {
            deleteTree(folder);
        }
    }

    private static void deleteTree(File file) throws Exception {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        Files.deleteIfExists(file.toPath());
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
