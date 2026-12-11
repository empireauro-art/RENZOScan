package com.renzo.idscanner;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Keeps first-party attribution SDKs primary when secondary SDKs are also bundled. */
final class ProviderResolver {
    private ProviderResolver() {}

    static List<String> candidates(List<String> detected, List<String> rootProviders) {
        LinkedHashSet<String> result = new LinkedHashSet<>();
        if (detected != null) {
            for (String provider : Provider.ORDERED) {
                if (detected.contains(provider)) result.add(provider);
            }
        }
        if (rootProviders != null) {
            for (String provider : Provider.ORDERED) {
                if (rootProviders.contains(provider)) result.add(provider);
            }
        }
        return new ArrayList<>(result);
    }

    /** UI identity providers. Adjust is secondary whenever Singular or AppsFlyer is bundled. */
    static List<String> displayProviders(List<String> detected, List<String> rootProviders,
                                         Map<String, String> records, String deviceGaid) {
        List<String> possible = candidates(detected, rootProviders);
        List<String> firstParty = new ArrayList<>();
        if (possible.contains(Provider.SINGULAR)) firstParty.add(Provider.SINGULAR);
        if (possible.contains(Provider.APPSFLYER)) firstParty.add(Provider.APPSFLYER);
        if (!firstParty.isEmpty()) return firstParty;
        if (possible.contains(Provider.ADJUST)) {
            return java.util.Collections.singletonList(Provider.ADJUST);
        }
        return java.util.Collections.emptyList();
    }

    static List<String> activeProviders(List<String> detected, List<String> rootProviders,
                                        Map<String, String> records, String deviceGaid) {
        List<String> possible = candidates(detected, rootProviders);
        boolean hasFirstParty = possible.contains(Provider.SINGULAR)
                || possible.contains(Provider.APPSFLYER);
        List<String> active = new ArrayList<>();
        for (String provider : Provider.ORDERED) {
            if (!possible.contains(provider)) continue;
            if (Provider.ADJUST.equals(provider) && hasFirstParty) continue;
            String record = records == null ? null : records.get(provider);
            if (hasUsableIdentifier(provider, record)
                    || (Provider.ADJUST.equals(provider)
                    && SingularValueValidator.isValidGaid(deviceGaid))) {
                active.add(provider);
            }
        }
        return active;
    }

    static String preferred(List<String> detected, List<String> rootProviders,
                            Map<String, String> records) {
        return preferred(detected, rootProviders, records, null);
    }

    static String preferred(List<String> detected, List<String> rootProviders,
                            Map<String, String> records, String deviceGaid) {
        List<String> visible = displayProviders(detected, rootProviders, records, deviceGaid);
        List<String> active = activeProviders(detected, rootProviders, records, deviceGaid);
        for (String provider : visible) {
            if (active.contains(provider)) return provider;
        }
        // Keep the detected primary SDK identity visible while deeper extraction is pending.
        return visible.isEmpty() ? null : visible.get(0);
    }

    static boolean hasUsableIdentifier(String provider, String record) {
        if (Provider.APPSFLYER.equals(provider)) {
            return SelectionExport.appsFlyerId(record) != null;
        }
        if (Provider.SINGULAR.equals(provider)) {
            return SelectionExport.singularSdid(record) != null
                    || SelectionExport.singularInstallId(record) != null;
        }
        if (Provider.ADJUST.equals(provider)) {
            return SelectionExport.adjustId(record) != null;
        }
        return false;
    }
}
