package com.renzo.idscanner;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

public final class ScanStatusUnitTest {
    @Test
    public void refreshTextCyclesAcrossThreeFrames() {
        assertEquals("Refreshing.", ScanStatus.refreshing(1));
        assertEquals("Refreshing..", ScanStatus.refreshing(2));
        assertEquals("Refreshing...", ScanStatus.refreshing(3));
        assertEquals(2, ScanStatus.nextRefreshFrame(1));
        assertEquals(3, ScanStatus.nextRefreshFrame(2));
        assertEquals(1, ScanStatus.nextRefreshFrame(3));
    }

    @Test
    public void failureIsSuppressedUntilTheScanEnds() {
        assertEquals(ScanStatus.SCANNING,
                ScanStatus.normalize(ScanStatus.FAILED, true, false));
        assertEquals(ScanStatus.FAILED,
                ScanStatus.normalize(ScanStatus.FAILED, false, false));
    }

    @Test
    public void validGaidImmediatelyProducesAdjustVerifiedState() {
        assertEquals(ScanStatus.COMPLETED,
                ScanStatus.adjustResult("55062214-6f9f-47ca-8740-222d6a6e12bb"));
        assertEquals(ScanStatus.READY, ScanStatus.adjustResult(null));
    }
}
