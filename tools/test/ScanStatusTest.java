package com.renzo.idscanner;

public final class ScanStatusTest {
    public static void main(String[] args) {
        check("READY • SELECT AN APP".equals(ScanStatus.READY),
                "idle state must not claim an app scan has completed");
        check("SCANNING...".equals(ScanStatus.SCANNING), "scan state text must be exact");
        check("✓ VERIFIED | RENZORETO".equals(ScanStatus.COMPLETED),
                "verified success state text must be exact");
        check("FAILED • TRY AGAIN".equals(ScanStatus.FAILED),
                "failure state text must be exact");
        check(ScanStatus.COMPLETED.equals(ScanStatus.result(true)),
                "successful scan must use the verified RENZORETO state");
        check(ScanStatus.FAILED.equals(ScanStatus.result(false)),
                "failed scan must use the retry state");
        System.out.println("ScanStatusTest: OK");
    }

    private static void check(boolean result, String message) {
        if (!result) throw new AssertionError(message);
    }
}
