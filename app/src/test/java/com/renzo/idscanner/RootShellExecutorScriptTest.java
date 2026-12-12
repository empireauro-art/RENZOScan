package com.renzo.idscanner;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class RootShellExecutorScriptTest {
    @Test
    public void productionSuInvocationStaysShort() throws Exception {
        File cache = Files.createTempDirectory("renzo script path with spaces").toFile();
        try {
            File script = new File(cache, "renzo_scan_123.sh");
            String[] command = RootShellExecutor.buildScriptFileSuCommand(script);
            assertEquals(3, command.length);
            assertEquals("su", command[0]);
            assertEquals("-c", command[1]);
            assertTrue(command[2].startsWith("sh '"));
            assertTrue(command[2].endsWith("'"));
            assertTrue(command[2].length() < 180);
        } finally {
            deleteTree(cache);
        }
    }

    @Test
    public void writesExecutesAndDeletesTemporaryScript() throws Exception {
        File cache = Files.createTempDirectory("renzo-script-gradle-test").toFile();
        try {
            RootShellExecutor.Result result = RootShellExecutor.executeScriptFileForTest(
                    "printf 'GRADLE_SCRIPT_OK\\n'; printf 'stderr-ok\\n' >&2; exit 0",
                    cache, 3000L);
            assertTrue(result.usedScriptFile);
            assertTrue(result.stdout.contains("RENZO_SCRIPT_FILE_STARTED"));
            assertTrue(result.stdout.contains("GRADLE_SCRIPT_OK"));
            assertTrue(result.stderr.contains("stderr-ok"));
            assertEquals(0, result.exitCode);
            assertFalse(result.timedOut);
            assertFalse(new File(result.scriptPath).exists());
        } finally {
            deleteTree(cache);
        }
    }

    private static void deleteTree(File file) throws Exception {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        Files.deleteIfExists(file.toPath());
    }
}
