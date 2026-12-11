package com.renzo.idscanner;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

/**
 * Sends long root scripts through stdin instead of placing the whole script in su -c argv.
 * Output streams are drained independently so a full stderr pipe cannot deadlock the process.
 */
final class RootShellExecutor {
    static final class Result {
        final String stdout;
        final String stderr;
        final int exitCode;
        final boolean timedOut;
        final boolean fallbackUsed;

        Result(String stdout, String stderr, int exitCode, boolean timedOut, boolean fallbackUsed) {
            this.stdout = stdout;
            this.stderr = stderr;
            this.exitCode = exitCode;
            this.timedOut = timedOut;
            this.fallbackUsed = fallbackUsed;
        }
    }

    private static final int MAX_CAPTURE_CHARS = 16000;

    private RootShellExecutor() {}

    static Result execute(String script, long timeoutMs) throws IOException, InterruptedException {
        return executeWithCommands(
                new String[]{"su", "-c", "sh -s"},
                new String[]{"su"},
                script,
                timeoutMs);
    }

    /** Package-private injection point for deterministic JVM tests. */
    static Result executeWithCommands(String[] primaryCommand, String[] fallbackCommand,
                                      String script, long timeoutMs)
            throws IOException, InterruptedException {
        long started = System.currentTimeMillis();
        Attempt primary;
        try {
            primary = runAttempt(primaryCommand, script, timeoutMs);
        } catch (IOException primaryError) {
            primary = new Attempt("", primaryError.getClass().getSimpleName() + ": "
                    + safeMessage(primaryError), -1, false);
        }

        if (containsRootMarker(primary.stdout) || primary.stdout.contains("RENZO_ROOT_DENIED")
                || primary.timedOut || fallbackCommand == null) {
            return primary.toResult(false);
        }

        long remaining = timeoutMs - (System.currentTimeMillis() - started);
        if (remaining <= 150L) return primary.toResult(false);

        Attempt fallback;
        try {
            fallback = runAttempt(fallbackCommand, script, remaining);
        } catch (IOException fallbackError) {
            String stderr = join(primary.stderr, fallbackError.getClass().getSimpleName()
                    + ": " + safeMessage(fallbackError));
            return new Result(primary.stdout, stderr, -1, false, true);
        }

        String stdout = join(primary.stdout, fallback.stdout);
        String stderr = join(primary.stderr, fallback.stderr);
        return new Result(stdout, stderr, fallback.exitCode,
                fallback.timedOut, true);
    }

    private static Attempt runAttempt(String[] command, String script, long timeoutMs)
            throws IOException, InterruptedException {
        Process process = new ProcessBuilder(command).redirectErrorStream(false).start();
        Capture stdout = new Capture(process.getInputStream());
        Capture stderr = new Capture(process.getErrorStream());
        Thread outThread = new Thread(stdout, "renzo-su-stdout");
        Thread errThread = new Thread(stderr, "renzo-su-stderr");
        outThread.setDaemon(true);
        errThread.setDaemon(true);
        outThread.start();
        errThread.start();

        try (OutputStreamWriter writer = new OutputStreamWriter(
                process.getOutputStream(), StandardCharsets.UTF_8)) {
            writer.write(script == null ? "" : script);
            if (script == null || !script.endsWith("\n")) writer.write('\n');
            writer.write("exit\n");
            writer.flush();
        } catch (IOException writeError) {
            // A root manager may close stdin immediately when access is denied.
            // Still collect its exit code and stderr for a useful diagnostic.
        }

        boolean timedOut;
        int exitCode;
        try {
            timedOut = !waitFor(process, timeoutMs);
            if (timedOut) {
                process.destroyForcibly();
                process.waitFor();
                exitCode = -1;
            } else {
                exitCode = process.exitValue();
            }
        } catch (InterruptedException interrupted) {
            // A new app selection cancels its old root process immediately.
            process.destroyForcibly();
            outThread.interrupt();
            errThread.interrupt();
            throw interrupted;
        }
        outThread.join(350L);
        errThread.join(350L);
        return new Attempt(stdout.value(), stderr.value(), exitCode, timedOut);
    }

    private static boolean waitFor(Process process, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + Math.max(1L, timeoutMs);
        while (true) {
            try {
                process.exitValue();
                return true;
            } catch (IllegalThreadStateException stillRunning) {
                if (System.currentTimeMillis() >= deadline) return false;
                Thread.sleep(25L);
            }
        }
    }

    private static boolean containsRootMarker(String stdout) {
        if (stdout == null) return false;
        for (String line : stdout.split("\\r?\\n")) {
            if ("RENZO_ROOT_OK".equals(line.trim())) return true;
        }
        return false;
    }

    private static String join(String first, String second) {
        if (first == null || first.isEmpty()) return second == null ? "" : second;
        if (second == null || second.isEmpty()) return first;
        return first + (first.endsWith("\n") ? "" : "\n") + second;
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null ? "no detail" : message.replace('\n', ' ').replace('\r', ' ');
    }

    private static final class Attempt {
        final String stdout;
        final String stderr;
        final int exitCode;
        final boolean timedOut;

        Attempt(String stdout, String stderr, int exitCode, boolean timedOut) {
            this.stdout = stdout;
            this.stderr = stderr;
            this.exitCode = exitCode;
            this.timedOut = timedOut;
        }

        Result toResult(boolean fallbackUsed) {
            return new Result(stdout, stderr, exitCode, timedOut, fallbackUsed);
        }
    }

    private static final class Capture implements Runnable {
        private final InputStream input;
        private final StringBuilder value = new StringBuilder();

        Capture(InputStream input) {
            this.input = input;
        }

        @Override public void run() {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    input, StandardCharsets.UTF_8))) {
                char[] buffer = new char[1024];
                int count;
                while ((count = reader.read(buffer)) != -1) {
                    synchronized (value) {
                        int accepted = Math.min(count, MAX_CAPTURE_CHARS - value.length());
                        if (accepted > 0) value.append(buffer, 0, accepted);
                    }
                }
            } catch (IOException ignored) {
                // A destroyed su process closes its streams.
            }
        }

        String value() {
            synchronized (value) {
                return value.toString();
            }
        }
    }
}
