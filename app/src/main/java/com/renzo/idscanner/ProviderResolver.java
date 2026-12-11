package com.renzo.idscanner;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Separates SDK signatures (candidates) from providers with usable extracted IDs (active). */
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

    static List<String> activeProviders(List<String> detected, List<String> rootProviders,
                                        Map<String, String> records, String deviceGaid) {
        List<String> possible = candidates(detected, rootProviders);
        List<String> active = new ArrayList<>();
        for (String provider : Provider.ORDERED) {
            if (!possible.contains(provider)) continue;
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
        List<String> readableRecords = activeProviders(detected, rootProviders, records, deviceGaid);
        if (readableRecords.isEmpty()) return null;
        if (readableRecords.size() == 1) return readableRecords.get(0);

        // A single root-reported provider breaks ties only when it is itself active.
        if (rootProviders != null && rootProviders.size() == 1
                && readableRecords.contains(rootProviders.get(0))) {
            return rootProviders.get(0);
        }
        // Preserve APK detection order when multiple providers have usable values.
        if (detected != null) {
            for (String provider : detected) {
                if (readableRecords.contains(provider)) return provider;
            }
        }
        return readableRecords.get(0);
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
