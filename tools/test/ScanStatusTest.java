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
        check("OPEN GAME FIRST • NOT INITIALIZED".equals(ScanStatus.APP_NOT_OPENED),
                "unopened app status text must be exact");
        check(ScanStatus.APP_NOT_OPENED.equals(
                        ScanStatus.normalize(ScanStatus.APP_NOT_OPENED, false, false)),
                "APP_NOT_OPENED must not be normalized to FAILED");
        check(ScanStatus.COMPLETED.equals(ScanStatus.result(true)),
                "successful scan must use the verified RENZORETO state");
        check(ScanStatus.FAILED.equals(ScanStatus.result(false)),
                "failed scan must use the retry state");
        check("Refreshing.".equals(ScanStatus.refreshing(1))
                        && "Refreshing..".equals(ScanStatus.refreshing(2))
                        && "Refreshing...".equals(ScanStatus.refreshing(3)),
                "refresh indicator must cycle through one, two, and three dots");
        check(ScanStatus.nextRefreshFrame(1) == 2
                        && ScanStatus.nextRefreshFrame(2) == 3
                        && ScanStatus.nextRefreshFrame(3) == 1,
                "refresh indicator must return to one dot after three");
        check(ScanStatus.SCANNING.equals(
                        ScanStatus.normalize(ScanStatus.FAILED, true, false)),
                "an active scan must never display the failed banner");
        check(ScanStatus.FAILED.equals(
                        ScanStatus.normalize(ScanStatus.FAILED, false, false)),
                "failure may display after the scan has ended");
        check(ScanStatus.COMPLETED.equals(ScanStatus.adjustResult(
                        "55062214-6f9f-47ca-8740-222d6a6e12bb")),
                "a valid GAID must immediately verify Adjust");
        check(ScanStatus.READY.equals(ScanStatus.adjustResult(null)),
                "Adjust must remain ready rather than failed when GAID is unavailable");
        System.out.println("ScanStatusTest: OK");
    }

    private static void check(boolean result, String message) {
        if (!result) throw new AssertionError(message);
    }
}
