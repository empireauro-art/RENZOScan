package com.renzo.idscanner;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class ProviderResolverTest {
    private static final String GAID = "55062214-6f9f-47ca-8740-222d6a6e12bb";

    public static void main(String[] args) {
        Map<String, String> records = new LinkedHashMap<>();

        List<String> singularFirst = Arrays.asList(
                Provider.SINGULAR, Provider.APPSFLYER, Provider.ADJUST);
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                        "com.example.singular", singularFirst, Collections.emptyList(), records, null)),
                "clean APK ranking must keep Singular first when its DEX evidence ranks first");

        List<String> appsFlyerFirst = Arrays.asList(
                Provider.APPSFLYER, Provider.ADJUST, Provider.SINGULAR);
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                        "com.example.appsflyer", appsFlyerFirst, Collections.emptyList(), records, null)),
                "clean APK ranking must keep AppsFlyer first when its DEX evidence ranks first");

        check(Provider.ADJUST.equals(ProviderResolver.preferred("com.example.adjustdex",
                        Collections.singletonList(Provider.ADJUST), Collections.emptyList(),
                        records, null)),
                "Adjust-only DEX signature must classify an ordinary Adjust app before root scan");
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred("com.example.mixedadjustaf",
                        Arrays.asList(Provider.ADJUST, Provider.APPSFLYER), Collections.emptyList(),
                        records, null)),
                "mixed Adjust + AppsFlyer DEX must retain the first-party AppsFlyer ranking");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred("com.example.mixedadjustsingular",
                        Arrays.asList(Provider.ADJUST, Provider.SINGULAR), Collections.emptyList(),
                        records, null)),
                "mixed Adjust + Singular DEX must retain the first-party Singular ranking");

        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        "in.playsimple.triple.tile.matchgame", appsFlyerFirst,
                        Collections.emptyList(), records, null)),
                "the supported package prefix must always resolve to Adjust");
        check(ProviderResolver.candidates("in.playsimple.triple.tile.matchgame",
                        Collections.singletonList(Provider.APPSFLYER), Collections.emptyList())
                        .contains(Provider.ADJUST),
                "the forced Adjust choice must remain available to the selected-app UI");

        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        "com.example.adjustfiles", appsFlyerFirst,
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST), records, null)),
                "actual Adjust disk evidence must win after AppsFlyer/Singular IDs are absent");

        records.put(Provider.APPSFLYER, "|cached-aid|app-aid|Mozilla/5.0");
        check(Provider.ADJUST.equals(ProviderResolver.preferred(
                        "com.example.staleaf", appsFlyerFirst,
                        Arrays.asList(Provider.APPSFLYER, Provider.ADJUST), records, null)),
                "a stale AppsFlyer record without AF_INSTALLATION must not block disk Adjust");

        records.put(Provider.APPSFLYER, "af-123|cached-aid|app-aid|Mozilla/5.0");
        check(Provider.APPSFLYER.equals(ProviderResolver.preferred(
                        "com.example.realaf", appsFlyerFirst,
                        Collections.singletonList(Provider.ADJUST), records, null)),
                "a real AppsFlyer ID must retain AppsFlyer even when Adjust files also exist");

        records.clear();
        records.put(Provider.SINGULAR, "sdid-123|install-456|gaid-789");
        check(Provider.SINGULAR.equals(ProviderResolver.preferred(
                        "com.example.realsingular", appsFlyerFirst,
                        Collections.singletonList(Provider.ADJUST), records, null)),
                "a real Singular ID must retain Singular even when Adjust files also exist");

        check(ProviderResolver.activeProviders("com.example.adjustfiles",
                        appsFlyerFirst, Collections.singletonList(Provider.ADJUST),
                        Collections.emptyMap(), GAID)
                        .equals(Collections.singletonList(Provider.ADJUST)),
                "Adjust is active immediately when the device GAID is valid");
        check(ProviderResolver.activeProviders("com.example.adjustfiles",
                        appsFlyerFirst, Collections.singletonList(Provider.ADJUST),
                        Collections.emptyMap(), null).isEmpty(),
                "Adjust must not become verified without the device GAID");

        check(ProviderResolver.candidates(appsFlyerFirst, Collections.emptyList())
                        .equals(appsFlyerFirst),
                "manual switching must preserve all APK-discovered provider candidates");

        System.out.println("ProviderResolverTest: OK");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
