package com.renzo.idscanner;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Semaphore;

/** Executes direct preflight commands and file-backed root scripts with separate stream capture. */
final class RootShellExecutor {
    static final class Result {
        final String stdout;
        final String stderr;
        final int exitCode;
        final boolean timedOut;
        final boolean fallbackUsed;
        final long elapsedMs;
        final String executionCommand;
        final String scriptBody;
        final String scriptPath;
        final boolean usedScriptFile;

        Result(String stdout, String stderr, int exitCode, boolean timedOut, boolean fallbackUsed) {
            this(stdout, stderr, exitCode, timedOut, fallbackUsed, 0L);
        }

        Result(String stdout, String stderr, int exitCode, boolean timedOut,
               boolean fallbackUsed, long elapsedMs) {
            this(stdout, stderr, exitCode, timedOut, fallbackUsed, elapsedMs,
                    "", "", "", false);
        }

        Result(String stdout, String stderr, int exitCode, boolean timedOut,
               boolean fallbackUsed, long elapsedMs, String executionCommand,
               String scriptBody, String scriptPath, boolean usedScriptFile) {
            this.stdout = stdout;
            this.stderr = stderr;
            this.exitCode = exitCode;
            this.timedOut = timedOut;
            this.fallbackUsed = fallbackUsed;
            this.elapsedMs = Math.max(0L, elapsedMs);
            this.executionCommand = executionCommand == null ? "" : executionCommand;
            this.scriptBody = scriptBody == null ? "" : scriptBody;
            this.scriptPath = scriptPath == null ? "" : scriptPath;
            this.usedScriptFile = usedScriptFile;
        }
    }

    private static final int MAX_CAPTURE_CHARS = 64 * 1024 * 1024;
    private static final Semaphore SCRIPT_EXECUTION_LOCK = new Semaphore(1, true);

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

    /** Production root-script path: send the complete script through a closed su stdin. */
    static Result executeScriptFile(String script, File cacheDirectory, long timeoutMs)
            throws InterruptedException {
        return executeScriptStdin(script, new String[]{"su"}, timeoutMs);
    }

    /** Local-shell variant used by deterministic JVM tests. */
    static Result executeScriptFileForTest(String script, File cacheDirectory, long timeoutMs)
            throws InterruptedException {
        return executeScriptStdin(script, new String[]{"sh"}, timeoutMs);
    }

    private static Result executeScriptStdin(String script, String[] command, long timeoutMs)
            throws InterruptedException {
        long startedNanos = System.nanoTime();
        SCRIPT_EXECUTION_LOCK.acquire();
        String fullScript = "printf 'RENZO_SCRIPT_FILE_STARTED\\n';\\n"
                + (script == null ? "" : script) + "\\nexit\\n";
        Process process = null;
        Thread writer = null;
        Thread outThread = null;
        Thread errThread = null;
        Capture stdout = null;
        Capture stderr = null;
        final java.util.concurrent.atomic.AtomicReference<String> writeFailure =
                new java.util.concurrent.atomic.AtomicReference<>("");
        try {
            process = new ProcessBuilder(command).redirectErrorStream(false).start();
            stdout = new Capture(process.getInputStream());
            stderr = new Capture(process.getErrorStream());
            outThread = new Thread(stdout, "renzo-su-stdout");
            errThread = new Thread(stderr, "renzo-su-stderr");
            outThread.setDaemon(true);
            errThread.setDaemon(true);
            // Drain both pipes before sending the script, preventing pipe-buffer deadlocks.
            outThread.start();
            errThread.start();

            final Process activeProcess = process;
            writer = new Thread(() -> {
                try (java.io.OutputStream os = activeProcess.getOutputStream()) {
                    os.write(fullScript.getBytes(StandardCharsets.UTF_8));
                    os.flush();
                } catch (IOException error) {
                    String message = error.getClass().getSimpleName() + ": "
                            + (error.getMessage() == null ? "no detail" : error.getMessage());
                    writeFailure.set(message.replace((char) 10, ' ').replace((char) 13, ' '));
                }
            }, "renzo-su-stdin-writer");
            writer.setDaemon(true);
            writer.start();

            boolean timedOut = !waitFor(process, timeoutMs);
            if (timedOut) {
                process.destroyForcibly();
                process.waitFor();
            }
            writer.join(1200L);
            if (writer.isAlive()) {
                process.destroyForcibly();
                writer.interrupt();
                writer.join(300L);
                writeFailure.compareAndSet("", "stdin writer did not finish after process exit");
            }
            outThread.join(1200L);
            errThread.join(1200L);
            String stderrText = stderr.value();
            if (!writeFailure.get().isEmpty()) {
                stderrText += (stderrText.isEmpty() ? "" : "\\n")
                        + "stdin write: " + writeFailure.get();
            }
            int exitCode = timedOut ? -1 : process.exitValue();
            return new Result(stdout.value(), stderrText, exitCode, timedOut, false,
                    (System.nanoTime() - startedNanos) / 1_000_000L,
                    describeCommand(command) + " (stdin; closed)", fullScript, "", false);
        } catch (IOException error) {
            String message = error.getClass().getSimpleName() + ": "
                    + (error.getMessage() == null ? "no detail" : error.getMessage());
            return new Result("", message, -1, false, false,
                    (System.nanoTime() - startedNanos) / 1_000_000L,
                    describeCommand(command) + " (stdin startup failed)", fullScript, "", false);
        } catch (InterruptedException interrupted) {
            if (process != null) process.destroyForcibly();
            if (writer != null) writer.interrupt();
            if (outThread != null) outThread.interrupt();
            if (errThread != null) errThread.interrupt();
            throw interrupted;
        } finally {
            SCRIPT_EXECUTION_LOCK.release();
        }
    }

    static File writeScriptFile(File cacheDirectory, String script) throws IOException {
        if (cacheDirectory == null) throw new IOException("cache directory is unavailable");
        if (!cacheDirectory.isDirectory() && !cacheDirectory.mkdirs()) {
            throw new IOException("cannot create cache directory: " + cacheDirectory);
        }
        File file = File.createTempFile("renzo_scan_", ".sh", cacheDirectory);
        boolean ready = false;
        try {
            try (FileOutputStream output = new FileOutputStream(file, false)) {
                output.write((script == null ? "" : script).getBytes(StandardCharsets.UTF_8));
                output.flush();
                output.getFD().sync();
            }
            if (!file.setReadable(true, false)) {
                throw new IOException("cannot make temporary script readable by root shell");
            }
            if (!file.setExecutable(true, false)) {
                throw new IOException("cannot make temporary script executable");
            }
            ready = true;
            return file;
        } finally {
            if (!ready && file.exists()) file.delete();
        }
    }

    static String[] buildScriptFileSuCommand(File scriptFile) {
        if (scriptFile == null) throw new IllegalArgumentException("script file is required");
        return new String[]{"su", "-c", "sh " + shellQuote(scriptFile.getAbsolutePath())};
    }

    static String[] buildLocalScriptCommand(File scriptFile) {
        if (scriptFile == null) throw new IllegalArgumentException("script file is required");
        return new String[]{"sh", scriptFile.getAbsolutePath()};
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String describeCommand(String[] command) {
        if (command == null) return "";
        StringBuilder value = new StringBuilder();
        for (String part : command) {
            if (value.length() > 0) value.append(' ');
            value.append(part == null ? "" : part);
        }
        return value.toString();
    }

    /** Injectable process entry point for JVM tests. No stdin payload is used. */
    static Result executeWithCommand(String[] command, long timeoutMs)
            throws InterruptedException {
        long startedNanos = System.nanoTime();
        try {
            Result result = runAttempt(command, timeoutMs);
            return new Result(result.stdout, result.stderr, result.exitCode, result.timedOut,
                    result.fallbackUsed, result.elapsedMs, describeCommand(command), "", "", false);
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
