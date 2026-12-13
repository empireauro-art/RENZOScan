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

        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        check(ProviderResolver.displayProviders(detected,
                        Arrays.asList(Provider.SINGULAR, Provider.ADJUST),
                        records, "55062214-6f9f-47ca-8740-222d6a6e12bb")
                        .equals(Collections.singletonList(Provider.ADJUST)),
                "Adjust disk evidence must win when no usable AppsFlyer installation ID exists");
        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        check(ProviderResolver.displayProviders(detected,
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                        records, "55062214-6f9f-47ca-8740-222d6a6e12bb")
                        .equals(Collections.singletonList(Provider.APPSFLYER)),
                "a real AppsFlyer installation ID must prevent Adjust storage from overriding it");
        records.clear();
        List<String> fallback = ProviderResolver.displayProviders(detected,
                Collections.emptyList(), records, null);
        check(fallback.size() == 1 && Provider.SINGULAR.equals(fallback.get(0)),
                "without disk evidence, show one primary DEX candidate only");
        check(ProviderResolver.secondaryCandidates(detected, Collections.emptyList(), Provider.SINGULAR)
                        .equals(Arrays.asList(Provider.APPSFLYER, Provider.ADJUST)),
                "secondary SDK signatures remain available for optional discovery");

        System.out.println("ProviderResolverTest: OK");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
