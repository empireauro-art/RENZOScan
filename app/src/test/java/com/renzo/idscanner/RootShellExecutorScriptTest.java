package com.renzo.idscanner;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class RootShellExecutorScriptTest {
    @Test
    public void executesScriptFromClosedStdinWithoutTemporaryFiles() throws Exception {
        File cache = Files.createTempDirectory("renzo-stdin-gradle-test").toFile();
        try {
            RootShellExecutor.Result result = RootShellExecutor.executeScriptFileForTest(
                    "printf 'GRADLE_SCRIPT_OK\\n'; printf 'stderr-ok\\n' >&2; exit 0",
                    cache, 3000L);

            assertFalse("stdin execution must not use a temporary script file", result.usedScriptFile);
            assertEquals("", result.scriptPath);
            assertEquals("sh (stdin; closed)", result.executionCommand);
            assertTrue(result.stdout.contains("RENZO_SCRIPT_FILE_STARTED"));
            assertTrue(result.stdout.contains("GRADLE_SCRIPT_OK"));
            assertTrue(result.stderr.contains("stderr-ok"));
            assertEquals(0, result.exitCode);
            assertFalse(result.timedOut);
            String[] leftovers = cache.list();
            assertTrue("stdin mode must leave the cache directory untouched",
                    leftovers == null || leftovers.length == 0);
        } finally {
            deleteTree(cache);
        }
    }

    @Test
    public void closesStdinAfterWritingLargeScriptWithoutHanging() throws Exception {
        File cache = Files.createTempDirectory("renzo-stdin-large-gradle-test").toFile();
        try {
            StringBuilder script = new StringBuilder(256 * 1024);
            script.append("printf 'LARGE_BEGIN\\n';").append('\n');
            for (int i = 0; i < 12000; i++) {
                script.append(": # large-stdin-line-").append(i).append('\n');
            }
            script.append("printf 'LARGE_END\\n';").append('\n');

            RootShellExecutor.Result result = RootShellExecutor.executeScriptFileForTest(
                    script.toString(), cache, 5000L);
            assertFalse(result.timedOut);
            assertEquals(0, result.exitCode);
            assertTrue(result.stdout.contains("LARGE_BEGIN"));
            assertTrue(result.stdout.contains("LARGE_END"));
            assertFalse(result.usedScriptFile);
            assertEquals("", result.scriptPath);
        } finally {
            deleteTree(cache);
        }
    }

    private static void deleteTree(File file) throws Exception {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        Files.deleteIfExists(file.toPath());
    }
}
