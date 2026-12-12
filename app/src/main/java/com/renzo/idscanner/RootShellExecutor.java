package com.renzo.idscanner;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/** Executes one short, non-interactive su -c command and captures both output streams. */
final class RootShellExecutor {
    static final class Result {
        final String stdout;
        final String stderr;
        final int exitCode;
        final boolean timedOut;
        final boolean fallbackUsed;
        final long elapsedMs;

        Result(String stdout, String stderr, int exitCode, boolean timedOut, boolean fallbackUsed) {
            this(stdout, stderr, exitCode, timedOut, fallbackUsed, 0L);
        }

        Result(String stdout, String stderr, int exitCode, boolean timedOut,
               boolean fallbackUsed, long elapsedMs) {
            this.stdout = stdout;
            this.stderr = stderr;
            this.exitCode = exitCode;
            this.timedOut = timedOut;
            this.fallbackUsed = fallbackUsed;
            this.elapsedMs = Math.max(0L, elapsedMs);
        }
    }

    private static final int MAX_CAPTURE_CHARS = 64 * 1024 * 1024;

    private RootShellExecutor() {}

    /** Production command: su -c followed by a compact command string. */
    static String[] buildDirectSuCommand(String command) {
        if (command == null || command.trim().isEmpty()) {
            throw new IllegalArgumentException("command is required");
        }
        return new String[]{"su", "-c", command};
    }

    static Result executeDirect(String command, long timeoutMs) throws InterruptedException {
        return executeWithCommand(buildDirectSuCommand(command), timeoutMs);
    }

    /** Injectable process entry point for JVM tests. No script file or stdin payload is used. */
    static Result executeWithCommand(String[] command, long timeoutMs)
            throws InterruptedException {
        long startedNanos = System.nanoTime();
        try {
            return runAttempt(command, timeoutMs);
        } catch (IOException error) {
            String message = error.getMessage();
            if (message == null) message = "no detail";
            message = message.replace((char) 10, ' ').replace((char) 13, ' ');
            return new Result("", error.getClass().getSimpleName() + ": " + message,
                    -1, false, false, (System.nanoTime() - startedNanos) / 1_000_000L);
        }
    }

    private static Result runAttempt(String[] command, long timeoutMs)
            throws IOException, InterruptedException {
        long startedNanos = System.nanoTime();
        Process process = new ProcessBuilder(command).redirectErrorStream(false).start();
        Capture stdout = new Capture(process.getInputStream());
        Capture stderr = new Capture(process.getErrorStream());
        Thread outThread = new Thread(stdout, "renzo-su-stdout");
        Thread errThread = new Thread(stderr, "renzo-su-stderr");
        outThread.setDaemon(true);
        errThread.setDaemon(true);
        outThread.start();
        errThread.start();

        try {
            process.getOutputStream().close();
        } catch (IOException ignored) {
            // su -c does not consume stdin.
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
            process.destroyForcibly();
            outThread.interrupt();
            errThread.interrupt();
            throw interrupted;
        }

        outThread.join(1200L);
        errThread.join(1200L);
        return new Result(stdout.value(), stderr.value(), exitCode, timedOut, false,
                (System.nanoTime() - startedNanos) / 1_000_000L);
    }

    private static boolean waitFor(Process process, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + Math.max(1L, timeoutMs);
        while (true) {
            try {
                process.exitValue();
                return true;
            } catch (IllegalThreadStateException stillRunning) {
                if (System.currentTimeMillis() >= deadline) return false;
                Thread.sleep(15L);
            }
        }
    }

    private static final class Capture implements Runnable {
        private final InputStream input;
        private final StringBuilder value = new StringBuilder();

        Capture(InputStream input) {
            this.input = input;
        }

        @Override public void run() {
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(input, StandardCharsets.UTF_8))) {
                char[] buffer = new char[4096];
                int count;
                while ((count = reader.read(buffer)) != -1) {
                    synchronized (value) {
                        int accepted = Math.min(count, MAX_CAPTURE_CHARS - value.length());
                        if (accepted > 0) value.append(buffer, 0, accepted);
                    }
                }
            } catch (IOException ignored) {
                // A destroyed process closes its streams.
            }
        }

        String value() {
            synchronized (value) {
                return value.toString();
            }
        }
    }
}
