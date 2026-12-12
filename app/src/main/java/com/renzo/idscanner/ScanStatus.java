package com.renzo.idscanner;

/** Stable, deliberately concise status vocabulary for root-backed app scans. */
final class ScanStatus {
    static final String READY = "READY • SELECT AN APP";
    static final String SCANNING = "SCANNING...";
    static final String COMPLETED = "SCAN COMPLETED BY RENZORETO";
    static final String FAILED = "FAILED • TRY AGAIN";

    private ScanStatus() {}

    static String result(boolean succeeded) {
        return succeeded ? COMPLETED : FAILED;
    }
}
