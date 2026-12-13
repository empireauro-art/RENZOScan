package com.renzo.idscanner;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class ProviderResolverTest {
    private static final String GAID = "55062214-6f9f-47ca-8740-222d6a6e12bb";
    private static final String SDID = "a0b62465-023e-4499-8c87-b67e070508d8";
    private static final String AF_RECORD =
            "1796949126029-1637629618168457246|cached-aid-12345678|app-aid-12345678|Mozilla/5.0";

    public static void main(String[] args) throws Exception {
        mixedFirstPartyDexKeepsItsHighestRankedSdkDuringPrewarm();
        adjustDexCannotOverrideFirstPartySdk();
        singularOnlyAndAdjustOnlyAppsKeepTheirOriginalClassification();
        singularFallbackRunsOnlyForTheSingularPrimary();
        appsFlyerFallbackRunsOnlyForTheResolvedOrManuallySelectedProvider();
        adjustDiskEvidenceWinsOnlyWhenFirstPartyIdsAreAbsent();
        realIdentifiersRemainAvailableWithoutChangingTheDexPrimary();
        System.out.println("ProviderResolverTest: OK");
    }

    private static void mixedFirstPartyDexKeepsItsHighestRankedSdkDuringPrewarm() {
        List<String> coinMasterDex = Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR);
        Map<String, String> backgroundRecords = new LinkedHashMap<>();
        backgroundRecords.put(Provider.APPSFLYER, AF_RECORD);
        backgroundRecords.put(Provider.SINGULAR, "|" + SDID + "|");

        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                        "com.moonactive.coinmaster", coinMasterDex,
                        Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                        backgroundRecords, GAID)),
                "Coin Master remains AppsFlyer even when background reads also find a Singular ID");

        List<String> singularFirstDex = Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER);
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                        "com.example.singular-first", singularFirstDex,
                        Collections.singletonList(Provider.APPSFLYER),
                        Collections.singletonMap(Provider.APPSFLYER, AF_RECORD), GAID)),
                "Singular remains primary when its DEX evidence ranks first");
    }

    private static void adjustDexCannotOverrideFirstPartySdk() throws Exception {
        String coinMasterDexText = "Lcom/appsflyer/AppsFlyerLib; "
                + "Lcom/singular/sdk/internal/DeviceInfo; "
                + "Lcom/adjust/sdk/Adjust; Lcom/adjust/sdk/AdjustConfig;";
        List<String> coinMasterDex = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(coinMasterDexText.getBytes(StandardCharsets.UTF_8)));
        check(Provider.ADJUST.equals(coinMasterDex.get(0)),
                "test fixture must rank the incidental Adjust SDK first in raw DEX");
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                        "com.moonactive.coinmaster", coinMasterDex,
                        Collections.emptyList(), Collections.emptyMap(), null)),
                "Coin Master must remain AppsFlyer when Adjust has the strongest incidental DEX score");

        String singularDexText = "Lcom/singular/sdk/Singular; Lcom/appsflyer/ "
                + "Lcom/adjust/sdk/Adjust; Lcom/adjust/sdk/AdjustConfig;";
        List<String> singularDex = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(singularDexText.getBytes(StandardCharsets.UTF_8)));
        check(Provider.ADJUST.equals(singularDex.get(0)),
                "test fixture must rank the incidental Adjust SDK first in raw DEX");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                        "com.ecffri.arrows", singularDex,
                        Collections.emptyList(), Collections.emptyMap(), null)),
                "Arrows must remain Singular when Adjust is only a secondary DEX SDK");

        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        "com.example.adjust-disk-only", Collections.emptyList(),
                        Collections.singletonList(Provider.ADJUST),
                        Collections.emptyMap(), null)),
                "root-confirmed Adjust files remain a valid Adjust-only classification");
    }

    private static void singularOnlyAndAdjustOnlyAppsKeepTheirOriginalClassification() {
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                        "com.ecffri.arrows", Collections.singletonList(Provider.SINGULAR),
                        Collections.emptyList(), Collections.emptyMap(), null)),
                "Arrows remains Singular from DEX");

        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        "com.example.adjust-only", Collections.singletonList(Provider.ADJUST),
                        Collections.emptyList(), Collections.emptyMap(), null)),
                "Adjust-only DEX remains Adjust");

        String playSimple = "in.playsimple.triple.tile.matchgame.pair.three.puzzle.object.royale";
        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        playSimple, Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                        Collections.emptyList(), Collections.emptyMap(), GAID)),
                "PlaySimple 3 Tile Match remains Adjust");
        check(ProviderResolver.candidates(playSimple,
                        Collections.singletonList(Provider.APPSFLYER), Collections.emptyList())
                        .contains(Provider.ADJUST),
                "the PlaySimple Adjust candidate stays available");
    }

    private static void singularFallbackRunsOnlyForTheSingularPrimary() {
        check(ProviderResolver.shouldRunSingularFallback(Provider.SINGULAR, Provider.SINGULAR),
                "explicit Singular selection gets the deep fallback");
        check(ProviderResolver.shouldRunSingularFallback(null, Provider.SINGULAR),
                "automatic Singular primary gets the deep fallback");
        check(!ProviderResolver.shouldRunSingularFallback(Provider.APPSFLYER, Provider.SINGULAR),
                "AppsFlyer selection must not start a secondary Singular fallback");
        check(!ProviderResolver.shouldRunSingularFallback(null, Provider.APPSFLYER),
                "an AppsFlyer primary must never enter Singular fallback");
    }

    private static void appsFlyerFallbackRunsOnlyForTheResolvedOrManuallySelectedProvider() {
        check(ProviderFallbackPolicy.shouldRunAppsFlyerFallback(
                        null, false, Provider.APPSFLYER, null, GAID),
                "automatic AppsFlyer primary gets deep rescue only when its ID is absent");
        check(ProviderFallbackPolicy.shouldRunAppsFlyerFallback(
                        Provider.APPSFLYER, true, Provider.ADJUST, null, GAID),
                "manual AppsFlyer selection can explicitly request its deep rescue");
        check(!ProviderFallbackPolicy.shouldRunAppsFlyerFallback(
                        null, false, Provider.ADJUST, null, GAID),
                "automatic Adjust primary must not trigger AppsFlyer deep scanning");
        check(!ProviderFallbackPolicy.shouldRunAppsFlyerFallback(
                        null, false, Provider.SINGULAR, null, GAID),
                "automatic Singular primary must not trigger AppsFlyer deep scanning");
        check(!ProviderFallbackPolicy.shouldRunAppsFlyerFallback(
                        Provider.APPSFLYER, true, Provider.APPSFLYER, AF_RECORD, GAID),
                "a usable AppsFlyer ID skips deep scanning even when manually selected");
        check(!ProviderFallbackPolicy.shouldRunAppsFlyerFallback(
                        Provider.ADJUST, true, Provider.APPSFLYER, null, GAID),
                "manual Adjust selection must not trigger AppsFlyer rescue");
    }

    private static void adjustDiskEvidenceWinsOnlyWhenFirstPartyIdsAreAbsent() {
        check(Provider.ADJUST.equals(ProviderFallbackPolicy.preferredAfterRootEvidence(
                        "com.example.mixed", Collections.singletonList(Provider.APPSFLYER),
                        Collections.singletonList(Provider.ADJUST), Collections.emptyMap(), GAID)),
                "real Adjust storage beats AppsFlyer class residue only when AF_ID/SDID are absent");

        check(Provider.APPSFLYER.equals(ProviderFallbackPolicy.preferredAfterRootEvidence(
                        "com.example.af", Collections.singletonList(Provider.APPSFLYER),
                        Collections.emptyList(), Collections.emptyMap(), GAID)),
                "AppsFlyer bootstrap remains the fallback when no alternative evidence exists");

        Map<String, String> afRecord = new LinkedHashMap<>();
        afRecord.put(Provider.APPSFLYER, AF_RECORD);
        check(Provider.APPSFLYER.equals(ProviderFallbackPolicy.preferredAfterRootEvidence(
                        "com.example.adjust.afid", Collections.singletonList(Provider.ADJUST),
                        Collections.singletonList(Provider.ADJUST), afRecord, GAID)),
                "a true AF_INSTALLATION ID outranks root-confirmed Adjust storage");

        Map<String, String> singularRecord = new LinkedHashMap<>();
        singularRecord.put(Provider.SINGULAR, "|" + SDID + "|");
        check(Provider.SINGULAR.equals(ProviderFallbackPolicy.preferredAfterRootEvidence(
                        "com.example.adjust.sdid",
                        Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                        Collections.singletonList(Provider.ADJUST), singularRecord, GAID)),
                "a valid Singular SDID outranks root-confirmed Adjust storage");
    }

    private static void realIdentifiersRemainAvailableWithoutChangingTheDexPrimary() {
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.APPSFLYER, AF_RECORD);
        records.put(Provider.SINGULAR, "|" + SDID + "|");
        List<String> detected = Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR);
        check(ProviderResolver.hasUsableIdentifier(
                        Provider.APPSFLYER, records.get(Provider.APPSFLYER), GAID),
                "real AF_INSTALLATION remains readable");
        check(ProviderResolver.hasUsableIdentifier(
                        Provider.SINGULAR, records.get(Provider.SINGULAR), GAID),
                "the secondary Singular SDID remains readable");
        check(ProviderResolver.activeProviders("com.moonactive.coinmaster",
                        detected, Collections.emptyList(), records, GAID)
                        .equals(Collections.singletonList(Provider.APPSFLYER)),
                "active provider output follows stable DEX priority");
        check(ProviderResolver.secondaryCandidates(detected, Collections.emptyList(),
                        Provider.APPSFLYER).contains(Provider.SINGULAR),
                "the secondary SDK remains manually selectable");
    }

    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }
}
