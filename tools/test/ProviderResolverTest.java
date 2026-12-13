package com.renzo.idscanner;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class ProviderResolverTest {
    public static void main(String[] args) {
        Map<String, String> records = new LinkedHashMap<>();
        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR),
                Collections.singletonList(Provider.SINGULAR), records)),
                "Singular disk evidence must win over AppsFlyer DEX order");

        records.clear();
        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                Collections.singletonList(Provider.APPSFLYER), records)),
                "AppsFlyer disk evidence must select AppsFlyer");

        records.clear();
        // Ranked order emitted by SdkScanner for this fixture (strong Singular first).
        List<String> detected = Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER, Provider.ADJUST);
        check(ProviderResolver.displayProviders(detected, Collections.singletonList(Provider.SINGULAR),
                        records, "55062214-6f9f-47ca-8740-222d6a6e12bb")
                        .equals(Collections.singletonList(Provider.SINGULAR)),
                "actual Singular files must show Singular only, not DEX adapters");
        check(ProviderResolver.displayProviders(detected, Collections.singletonList(Provider.ADJUST),
                        records, "55062214-6f9f-47ca-8740-222d6a6e12bb")
                        .equals(Collections.singletonList(Provider.ADJUST)),
                "actual Adjust files must override incidental AppsFlyer/Singular DEX adapters");
        List<String> fallback = ProviderResolver.displayProviders(detected,
                Collections.emptyList(), records, null);
        check(fallback.size() == 1 && Provider.SINGULAR.equals(fallback.get(0)),
                "without disk evidence, show one primary DEX candidate only");
        check(ProviderResolver.secondaryCandidates(detected, Collections.emptyList(), Provider.SINGULAR)
                        .equals(Arrays.asList(Provider.APPSFLYER, Provider.ADJUST)),
                "secondary SDK signatures remain available for optional discovery");

        String playSimple = "in.playsimple.triple.tile.matchgame.pair.three.puzzle.object.royale";
        List<String> playSimpleDex = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);
        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        playSimple, playSimpleDex, Collections.emptyList(), records, null)),
                "PlaySimple package with Adjust DEX and no first-party IDs must prefer Adjust");

        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                        "com.example.othergame",
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                        Collections.emptyList(), records, null)),
                "unrelated AppsFlyer/Adjust DEX order must remain unchanged");

        records.put(Provider.SINGULAR, "arrows-sdid-123|arrows-install-456|");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                        "com.example.arrows",
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST, Provider.SINGULAR),
                        Arrays.asList(Provider.SINGULAR, Provider.ADJUST), records, null)),
                "Arrows-style Singular disk evidence must remain ahead of Adjust");

        records.clear();
        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        "com.example.adjustgame",
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST), records, null)),
                "Adjust files must win over AppsFlyer markers without a usable AppsFlyer ID");

        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                        playSimple, playSimpleDex,
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST), records, null)),
                "a valid AppsFlyer ID must never be overridden by the PlaySimple exception");

        System.out.println("ProviderResolverTest: OK");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
