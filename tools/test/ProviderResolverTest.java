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
                "a readable AppsFlyer record must win over stale root provider presence");

        records.clear();
        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER),
                Collections.emptyList(), records)),
                "when multiple active records exist, APK provider order breaks ties");

        records.clear();
        List<String> candidates = ProviderResolver.candidates(
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR), Collections.emptyList());
        check(candidates.size() == 2, "all bundled SDKs remain available as scan candidates");
        check(ProviderResolver.preferred(candidates, Collections.emptyList(), records) == null,
                "multiple SDK signatures without extracted IDs must not be shown as active");
        check(ProviderResolver.activeProviders(candidates, Collections.emptyList(), records, null).isEmpty(),
                "empty DEX signatures must not become active providers");

        List<String> adjustOnly = ProviderResolver.activeProviders(
                Arrays.asList(Provider.APPSFLYER, Provider.ADJUST),
                Collections.emptyList(), records,
                "55062214-6f9f-47ca-8740-222d6a6e12bb");
        check(adjustOnly.equals(Collections.singletonList(Provider.ADJUST)),
                "when AppsFlyer has no ID but Adjust is detected, show Adjust only");

        records.put(Provider.SINGULAR, "sdid-123||");
        List<String> singularOnly = ProviderResolver.activeProviders(
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR),
                Collections.emptyList(), records, null);
        check(singularOnly.equals(Collections.singletonList(Provider.SINGULAR)),
                "a provider with an extracted SDID is active even when Install ID is still missing");

        check(ProviderResolver.preferred(
                Collections.singletonList(Provider.APPSFLYER),
                Collections.emptyList(), Collections.emptyMap()) == null,
                "a single SDK signature alone must not be presented as an active provider");

        System.out.println("ProviderResolverTest: OK");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
