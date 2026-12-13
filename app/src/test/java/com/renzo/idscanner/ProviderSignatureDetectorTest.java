package com.renzo.idscanner;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

import static org.junit.Assert.assertEquals;

public final class ProviderSignatureDetectorTest {
    @Test
    public void appsFlyerNamespaceAloneIsNotEnoughToClassifySdk() throws Exception {
        String dex = "Lcom/appsflyer/UnrelatedHelper; Lcom/appsflyer/internal/NotTheSdk;";
        assertEquals(Collections.emptyList(), detect(dex));
    }

    @Test
    public void actualAppsFlyerEntryClassIsRecognized() throws Exception {
        assertEquals(Collections.singletonList(Provider.APPSFLYER),
                detect("Lcom/appsflyer/AppsFlyerLib;"));
    }

    @Test
    public void adjustWinsOverUnrelatedAppsFlyerNamespace() throws Exception {
        String dex = "Lcom/appsflyer/internal/NotTheSdk; "
                + "Lcom/adjust/sdk/Adjust; Lcom/adjust/sdk/AdjustConfig;";
        assertEquals(Collections.singletonList(Provider.ADJUST), detect(dex));
    }

    @Test
    public void singularCoreClassRemainsRecognized() throws Exception {
        assertEquals(Collections.singletonList(Provider.SINGULAR),
                detect("Lcom/singular/sdk/Singular;"));
    }

    private static java.util.List<String> detect(String value) throws Exception {
        return ProviderSignatureDetector.detect(new ByteArrayInputStream(
                value.getBytes(StandardCharsets.UTF_8)));
    }
}
