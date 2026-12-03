package com.renzo.idscanner;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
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
                "when multiple records exist, APK provider order breaks ties");

        records.clear();
        check(ProviderResolver.preferred(
                Arrays.asList(Provider.APPSFLYER, Provider.SINGULAR),
                Collections.emptyList(), records) == null,
                "multiple SDK signatures without extracted IDs are ambiguous");

        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                Collections.singletonList(Provider.APPSFLYER),
                Collections.emptyList(), records)),
                "a single SDK signature is enough to choose its initial layout");

        System.out.println("ProviderResolverTest: OK");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
