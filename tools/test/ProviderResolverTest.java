package com.renzo.idscanner;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class ProviderResolverTest {
    public static void main(String[] args) {
        Map<String, String> records = new LinkedHashMap<>();
        List<String> detected = Arrays.asList(Provider.APPSFLYER, Provider.ADJUST);

        records.put(Provider.APPSFLYER, "|cached-aid|app-aid|Mozilla/5.0");
        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        detected, Collections.emptyList(), records, null)),
                "Adjust DEX evidence must override an AppsFlyer marker without AF_INSTALLATION");

        check(ProviderResolver.activeProviders(detected, Collections.emptyList(), records,
                        "55062214-6f9f-47ca-8740-222d6a6e12bb")
                        .equals(Collections.singletonList(Provider.ADJUST)),
                "a valid device GAID must immediately make Adjust active");
        records.put(Provider.ADJUST, "cached-adjust-adid");
        check(ProviderResolver.activeProviders(detected, Collections.emptyList(), records, null).isEmpty(),
                "a cached Adjust value must not substitute for the device GAID");
        records.remove(Provider.ADJUST);

        records.clear();
        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST), records, null)),
                "Adjust disk evidence must override stale AppsFlyer root markers without a real ID");

        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                        Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR, Provider.ADJUST),
                        Arrays.asList(Provider.SINGULAR, Provider.ADJUST), records, null)),
                "a real Singular SDID/install ID must retain the original Singular priority");

        records.clear();
        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                        detected, Collections.singletonList(Provider.ADJUST), records, null)),
                "a real AppsFlyer installation ID must keep AppsFlyer active");

        records.clear();
        check(ProviderResolver.displayProviders(Collections.singletonList(Provider.APPSFLYER),
                        Collections.singletonList(Provider.APPSFLYER), records, null).isEmpty(),
                "a stale AppsFlyer cache marker without AF_INSTALLATION must not classify the app as AppsFlyer");

        check(ProviderResolver.candidates(detected, Collections.emptyList()).equals(detected),
                "manual provider switching must retain every DEX-discovered candidate");

        System.out.println("ProviderResolverTest: OK");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
