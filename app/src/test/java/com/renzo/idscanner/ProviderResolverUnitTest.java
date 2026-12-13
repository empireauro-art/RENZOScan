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
    public void adjustOnlyDexIsRestoredWhileMixedFirstPartyDexProbesAppsFlyerFirst() {
        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                "com.example.mixedfirstparty",
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR, Provider.ADJUST),
                Collections.emptyList(), Collections.emptyMap(), null));
        assertEquals(Provider.SINGULAR, ProviderResolver.preferred(
                "com.example.singular.namespaceonly",
                Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                Collections.emptyList(), Collections.emptyMap(), null));
        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                "com.example.appsflyer",
                Arrays.asList(Provider.APPSFLYER, Provider.ADJUST, Provider.SINGULAR),
                Collections.emptyList(), Collections.emptyMap(), null));
        assertEquals(Provider.ADJUST, ProviderResolver.preferred(
                "com.example.adjustdex", Collections.singletonList(Provider.ADJUST),
                Collections.emptyList(), Collections.emptyMap(), null));
        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                "com.example.mixedadjustaf",
                Arrays.asList(Provider.ADJUST, Provider.APPSFLYER),
                Collections.emptyList(), Collections.emptyMap(), null));
        assertEquals(Provider.SINGULAR, ProviderResolver.preferred(
                "com.example.mixedadjustsingular",
                Arrays.asList(Provider.ADJUST, Provider.SINGULAR),
                Collections.emptyList(), Collections.emptyMap(), null));
    }

    @Test
    public void coinMasterUsesRealAppsFlyerIdUnlessSingularHasExportableSdid() {
        List<String> mixedDex = Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR);
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.APPSFLYER,
                "1796949126029-1637629618168457246|cached-aid-12345678|app-aid-12345678|Mozilla/5.0");
        records.put(Provider.SINGULAR,
                "|not-a-promotable-install-id|55062214-6f9f-47ca-8740-222d6a6e12bb");

        assertEquals("AppsFlyer record must expose its AF_INSTALLATION field",
                "1796949126029-1637629618168457246",
                SelectionExport.appsFlyerId(records.get(Provider.APPSFLYER)));
        assertTrue("non-promotable Singular Install ID must not be treated as SDID",
                SelectionExport.singularSdid(records.get(Provider.SINGULAR)) == null);
        assertTrue("real AppsFlyer ID must be active",
                ProviderResolver.hasUsableIdentifier(Provider.APPSFLYER,
                        records.get(Provider.APPSFLYER), null));
        assertFalse("non-SDID Singular record must not be active",
                ProviderResolver.hasUsableIdentifier(Provider.SINGULAR,
                        records.get(Provider.SINGULAR), null));

        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                "com.moonactive.coinmaster", mixedDex, Collections.emptyList(), records, null));
        assertEquals("real AF ID must override stale DEX order; chosen provider:",
                Provider.APPSFLYER, ProviderResolver.preferred(
                        "com.moonactive.coinmaster",
                        Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                        Collections.emptyList(), records, null));

        records.put(Provider.SINGULAR, "|a0b62465-023e-4499-8c87-b67e070508d8|");
        assertEquals(Provider.SINGULAR, ProviderResolver.preferred(
                "com.moonactive.coinmaster", mixedDex, Collections.emptyList(), records, null));
    }

    @Test
    public void playSimplePrefixAlwaysResolvesToAdjustAndInjectsCandidate() {
        String pkg = "in.playsimple.triple.tile.matchgame.pair.three.puzzle.object.royale";
        Map<String, String> staleAppsFlyer = Collections.singletonMap(
                Provider.APPSFLYER, "old-af-id|cached-aid|app-aid|Mozilla/5.0");
        assertEquals(Provider.ADJUST, ProviderResolver.preferred(
                pkg, Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                Collections.emptyList(), staleAppsFlyer, GAID));
        assertTrue(ProviderResolver.candidates(pkg,
                Collections.singletonList(Provider.APPSFLYER), Collections.emptyList())
                .contains(Provider.ADJUST));
    }

    @Test
    public void actualAdjustFilesWinOnlyWhenFirstPartyIdsAreAbsent() {
        List<String> detected = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);
        List<String> roots = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.APPSFLYER, "|cached-aid|app-aid|Mozilla/5.0");

        assertEquals(Provider.ADJUST, ProviderResolver.preferred(
                "com.example.adjustfiles", detected, roots, records, null));

        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                "com.example.realaf", detected, roots, records, GAID));

        records.clear();
        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        assertEquals(Provider.SINGULAR, ProviderResolver.preferred(
                "com.example.realsingular", detected, roots, records, GAID));
    }

    @Test
    public void adjustDexOnlyIsDisplayedAndMixedDexDoesNotOverrideFirstParty() {
        assertEquals(Provider.ADJUST, ProviderResolver.preferred(
                "com.example.onlydexadjust", Collections.singletonList(Provider.ADJUST),
                Collections.emptyList(), Collections.emptyMap(), GAID));
        assertEquals(Collections.singletonList(Provider.ADJUST),
                ProviderResolver.activeProviders("com.example.onlydexadjust",
                        Collections.singletonList(Provider.ADJUST), Collections.emptyList(),
                        Collections.emptyMap(), GAID));
        assertEquals(Provider.APPSFLYER, ProviderResolver.preferred(
                "com.example.adjustmarker",
                Arrays.asList(Provider.ADJUST, Provider.APPSFLYER),
                Collections.emptyList(), Collections.emptyMap(), GAID));
    }

    @Test
    public void adjustNeedsDeviceGaidToBeAnActiveVerifiedProvider() {
        assertFalse(ProviderResolver.hasUsableIdentifier(Provider.ADJUST, "cached-adjust-adid", null));
        assertTrue(ProviderResolver.hasUsableIdentifier(Provider.ADJUST, "cached-adjust-adid", GAID));
        assertEquals(Collections.singletonList(Provider.ADJUST),
                ProviderResolver.activeProviders("com.example.adjustfiles",
                        Collections.singletonList(Provider.APPSFLYER),
                        Collections.singletonList(Provider.ADJUST), Collections.emptyMap(), GAID));
        assertTrue(ProviderResolver.activeProviders("com.example.adjustfiles",
                Collections.singletonList(Provider.APPSFLYER),
                Collections.singletonList(Provider.ADJUST), Collections.emptyMap(), null).isEmpty());
    }

    @Test
    public void candidatesRemainAvailableForManualSdkSwitching() {
        List<String> detected = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);
        assertEquals(detected, ProviderResolver.candidates(detected, Collections.emptyList()));
        assertFalse(ProviderResolver.secondaryCandidates(
                detected, Collections.emptyList(), Provider.APPSFLYER).isEmpty());
    }
}
