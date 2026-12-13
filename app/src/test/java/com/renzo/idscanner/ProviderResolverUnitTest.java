package com.renzo.idscanner;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class ProviderResolverUnitTest {
    private static final String GAID = "55062214-6f9f-47ca-8740-222d6a6e12bb";

    @Test
    public void adjustDexWinsOverAppsFlyerSignatureWhenNoRealIdentifierExists() {
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.APPSFLYER, "|cached-aid|app-aid|Mozilla/5.0");

        List<String> detected = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);
        assertEquals(Collections.singletonList(Provider.ADJUST),
                ProviderResolver.displayProviders(detected, Collections.emptyList(), records, GAID));
        assertEquals(Collections.singletonList(Provider.ADJUST),
                ProviderResolver.activeProviders(detected, Collections.emptyList(), records, GAID));
    }

    @Test
    public void adjustDiskEvidenceOverridesStaleAppsFlyerRootMarker() {
        List<String> detected = Collections.singletonList(Provider.APPSFLYER);
        List<String> roots = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);
        assertEquals(Provider.ADJUST, ProviderResolver.preferred(
                detected, roots, Collections.emptyMap(), GAID));
    }

    @Test
    public void adjustRecordCannotReplaceDeviceGaid() {
        Map<String, String> records = Collections.singletonMap(
                Provider.ADJUST, "cached-adjust-adid");
        assertFalse(ProviderResolver.hasUsableIdentifier(Provider.ADJUST,
                records.get(Provider.ADJUST), null));
        assertTrue(ProviderResolver.hasUsableIdentifier(Provider.ADJUST,
                records.get(Provider.ADJUST), GAID));
    }

    @Test
    public void realAppsFlyerIdentifierIsNotOverriddenByAdjustDex() {
        Map<String, String> records = Collections.singletonMap(
                Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                Collections.singletonList(Provider.ADJUST), records, GAID));
    }

    @Test
    public void activeSingularIdentifierKeepsOriginalPriorityOverAdjust() {
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        assertEquals(Provider.SINGULAR, ProviderResolver.preferred(
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR, Provider.ADJUST),
                Arrays.asList(Provider.SINGULAR, Provider.ADJUST), records, GAID));
    }

    @Test
    public void staleAppsFlyerMarkerAloneCannotClassifyAnApp() {
        assertTrue(ProviderResolver.displayProviders(
                Collections.singletonList(Provider.APPSFLYER),
                Collections.singletonList(Provider.APPSFLYER),
                Collections.emptyMap(), null).isEmpty());
    }

    @Test
    public void detectedProvidersRemainAvailableForManualSwitching() {
        List<String> detected = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);
        assertEquals(detected, ProviderResolver.candidates(detected, Collections.emptyList()));
        assertFalse(ProviderResolver.secondaryCandidates(
                detected, Collections.emptyList(), Provider.APPSFLYER).isEmpty());
    }
}
