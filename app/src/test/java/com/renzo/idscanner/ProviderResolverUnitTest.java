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
    private static final String SDID = "a0b62465-023e-4499-8c87-b67e070508d8";
    private static final String AF_RECORD =
            "1796949126029-1637629618168457246|cached-aid-12345678|app-aid-12345678|Mozilla/5.0";

    @Test
    public void mixedDexPrimaryDoesNotChangeWhenBackgroundFindsTheSecondaryId() {
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.APPSFLYER, AF_RECORD);
        records.put(Provider.SINGULAR, "|" + SDID + "|");

        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                "com.moonactive.coinmaster",
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR),
                Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER), records, GAID));

        assertEquals(Provider.SINGULAR, ProviderResolver.preferred(
                "com.ecffri.arrows",
                Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                Collections.singletonList(Provider.APPSFLYER),
                Collections.singletonMap(Provider.APPSFLYER, AF_RECORD), GAID));
    }

    @Test
    public void adjustOnlyAndPlaySimpleRemainAdjust() {
        assertEquals(Provider.ADJUST, ProviderResolver.preferred(
                "com.example.adjustdex", Collections.singletonList(Provider.ADJUST),
                Collections.emptyList(), Collections.emptyMap(), GAID));
        String playSimple = "in.playsimple.triple.tile.matchgame.pair.three.puzzle.object.royale";
        assertEquals(Provider.ADJUST, ProviderResolver.preferred(
                playSimple, Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                Collections.emptyList(), Collections.emptyMap(), GAID));
        assertTrue(ProviderResolver.candidates(playSimple,
                Collections.singletonList(Provider.APPSFLYER), Collections.emptyList())
                .contains(Provider.ADJUST));
    }

    @Test
    public void onlySingularPrimaryCanTriggerItsFallback() {
        assertTrue(ProviderResolver.shouldRunSingularFallback(Provider.SINGULAR, Provider.SINGULAR));
        assertTrue(ProviderResolver.shouldRunSingularFallback(null, Provider.SINGULAR));
        assertFalse(ProviderResolver.shouldRunSingularFallback(Provider.APPSFLYER, Provider.SINGULAR));
        assertFalse(ProviderResolver.shouldRunSingularFallback(null, Provider.APPSFLYER));
    }

    @Test
    public void validSecondaryIdsDoNotOverrideDexButRemainAvailableForSwitching() {
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.APPSFLYER, AF_RECORD);
        records.put(Provider.SINGULAR, "|" + SDID + "|");
        List<String> detected = Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR);
        assertTrue(ProviderResolver.hasUsableIdentifier(
                Provider.SINGULAR, records.get(Provider.SINGULAR), GAID));
        assertTrue(ProviderResolver.hasUsableIdentifier(
                Provider.APPSFLYER, records.get(Provider.APPSFLYER), GAID));
        assertEquals(Collections.singletonList(Provider.APPSFLYER),
                ProviderResolver.activeProviders("com.moonactive.coinmaster",
                        detected, Collections.emptyList(), records, GAID));
        assertFalse(ProviderResolver.secondaryCandidates(
                detected, Collections.emptyList(), Provider.APPSFLYER).isEmpty());
    }
}
