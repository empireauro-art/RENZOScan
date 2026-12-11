package com.renzo.idscanner;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Runs root scripts through a short, non-interactive su -c command. */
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
        File scriptFile = createScriptFile(script);
        try {
            return executeWithCommand(buildSuCommand(scriptFile), timeoutMs);
        } finally {
            try {
                Files.deleteIfExists(scriptFile.toPath());
            } catch (IOException ignored) {
                scriptFile.delete();
            }
        }
    }

    /** Stores script content in a private temporary file; no process stdin is used. */
    static File createScriptFile(String script) throws IOException {
        File scriptFile = File.createTempFile("renzo-root-", ".sh");
        try {
            Files.write(scriptFile.toPath(),
                    (script == null ? "" : script).getBytes(StandardCharsets.UTF_8));
            scriptFile.setReadable(true, false);
            return scriptFile;
        } catch (IOException | RuntimeException error) {
            scriptFile.delete();
            throw error;
        }
    }

    /** Production argv is exactly ProcessBuilder("su", "-c", shortCommand). */
    static String[] buildSuCommand(File scriptFile) {
        if (scriptFile == null) throw new IllegalArgumentException("scriptFile is required");
        return new String[]{"su", "-c", "exec sh " + shellQuote(scriptFile.getAbsolutePath())};
    }

    /** Injectable direct-command entry point for JVM tests; it never writes to stdin. */
    static Result executeWithCommand(String[] command, long timeoutMs)
            throws InterruptedException {
        try {
            return runAttempt(command, timeoutMs);
        } catch (IOException error) {
            String message = error.getMessage();
            if (message == null) message = "no detail";
            message = message.replace('\n', ' ').replace('\r', ' ');
            return new Result("", error.getClass().getSimpleName() + ": " + message,
                    -1, false, false);
        }
    }

    private static Result runAttempt(String[] command, long timeoutMs)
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

        // Script content is already in the temp file. Close stdin immediately.
        try {
            process.getOutputStream().close();
        } catch (IOException ignored) {
            // The child may have already closed its unused input stream.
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
            // Selecting another app interrupts this worker and immediately kills its su process.
            process.destroyForcibly();
            outThread.interrupt();
            errThread.interrupt();
            throw interrupted;
        }

        outThread.join(350L);
        errThread.join(350L);
        return new Result(stdout.value(), stderr.value(), exitCode, timedOut, false);
    }

    private static boolean waitFor(Process process, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + Math.max(1L, timeoutMs);
        while (true) {
            try {
                process.exitValue();
                return true;
            } catch (IllegalThreadStateException stillRunning) {
                if (System.currentTimeMillis() >= deadline) return false;
                Thread.sleep(20L);
            }
        }
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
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
                // A destroyed process closes its output streams.
            }
        }

        String value() {
            synchronized (value) {
                return value.toString();
            }
        }
    }
}
