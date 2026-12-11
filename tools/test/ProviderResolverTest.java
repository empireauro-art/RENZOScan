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
                Arrays.asList(Provider.SINGULAR), records)),
                "a readable Singular record must win over AppsFlyer-first DEX ordering");

        records.clear();
        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                Collections.singletonList(Provider.SINGULAR), records)),
                "a readable AppsFlyer record remains available when Singular has no ID");

        records.clear();
        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                Arrays.asList(Provider.APPSFLYER, Provider.ADJUST, Provider.SINGULAR),
                Collections.singletonList(Provider.ADJUST), records)),
                "readable Singular must outrank secondary Adjust and AppsFlyer");

        records.clear();
        List<String> singularAndAdjust = Arrays.asList(Provider.SINGULAR, Provider.ADJUST);
        List<String> visible = ProviderResolver.displayProviders(singularAndAdjust,
                Collections.emptyList(), records, "55062214-6f9f-47ca-8740-222d6a6e12bb");
        check(visible.equals(Collections.singletonList(Provider.SINGULAR)),
                "a Singular game must never be relabelled Adjust because device GAID exists");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(singularAndAdjust,
                        Collections.emptyList(), records,
                        "55062214-6f9f-47ca-8740-222d6a6e12bb")),
                "Singular remains the primary identity until its own ID is found");

        List<String> appsFlyerAndAdjust = ProviderResolver.displayProviders(
                Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                Collections.emptyList(), Collections.emptyMap(),
                "55062214-6f9f-47ca-8740-222d6a6e12bb");
        check(appsFlyerAndAdjust.equals(Collections.singletonList(Provider.APPSFLYER)),
                "AppsFlyer must not be replaced by secondary Adjust");

        List<String> adjustOnly = ProviderResolver.displayProviders(
                Collections.singletonList(Provider.ADJUST),
                Collections.emptyList(), records,
                "55062214-6f9f-47ca-8740-222d6a6e12bb");
        check(adjustOnly.equals(Collections.singletonList(Provider.ADJUST)),
                "Adjust may be primary when no Singular or AppsFlyer SDK is bundled");

        records.put(Provider.SINGULAR, "sdid-123||");
        List<String> activeSingular = ProviderResolver.activeProviders(
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR),
                Collections.emptyList(), records, null);
        check(activeSingular.equals(Collections.singletonList(Provider.SINGULAR)),
                "SDID alone makes Singular active even while Install ID is missing");

        System.out.println("ProviderResolverTest: OK");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
