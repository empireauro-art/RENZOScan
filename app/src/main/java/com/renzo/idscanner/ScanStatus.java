package com.renzo.idscanner;

/** Stable, deliberately concise status vocabulary for root-backed app scans. */
final class ScanStatus {
    static final String READY = "READY • SELECT AN APP";
    static final String SCANNING = "SCANNING...";
    static final String COMPLETED = "✓ VERIFIED | RENZORETO";
    static final String FAILED = "FAILED • TRY AGAIN";
    static final String APP_NOT_OPENED = "OPEN GAME FIRST • NOT INITIALIZED";

    private ScanStatus() {}

    static String result(boolean succeeded) {
        return succeeded ? COMPLETED : FAILED;
    }

    static String refreshing(int dots) {
        int count = Math.max(1, Math.min(3, dots));
        return "Refreshing" + ".".repeat(count);
    }

    static int nextRefreshFrame(int current) {
        return current >= 3 ? 1 : Math.max(1, current + 1);
    }

    static String normalize(String requested, boolean scanning, boolean hasValidId) {
        String status = requested == null ? READY : requested;
        if (scanning && FAILED.equals(status)) return SCANNING;
        if (FAILED.equals(status) && hasValidId) return COMPLETED;
        return status;
    }

    static String adjustResult(String gaid) {
        return SingularValueValidator.isValidGaid(gaid) ? COMPLETED : READY;
    }
}
