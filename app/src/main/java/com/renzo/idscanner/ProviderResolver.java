package com.renzo.idscanner;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Selects one primary attribution SDK from app-private artifacts before falling back to DEX. */
final class ProviderResolver {
    private static final List<String> PRIMARY_ORDER = Collections.unmodifiableList(
            Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER, Provider.ADJUST));

    private ProviderResolver() {}

    static List<String> candidates(List<String> detected, List<String> rootProviders) {
        LinkedHashSet<String> result = new LinkedHashSet<>();
        if (detected != null) result.addAll(detected); // SdkScanner provides strongest-first DEX order.
        if (rootProviders != null) {
            for (String provider : PRIMARY_ORDER) if (rootProviders.contains(provider)) result.add(provider);
        }
        return new ArrayList<>(result);
    }

    /** Root-discovered files outrank DEX signatures. Exactly one primary provider is returned. */
    static List<String> displayProviders(List<String> detected, List<String> rootProviders,
                                         Map<String, String> records, String deviceGaid) {
        if (rootProviders != null && !rootProviders.isEmpty()) {
            boolean hasAppsFlyerId = hasUsableIdentifier(Provider.APPSFLYER,
                    records == null ? null : records.get(Provider.APPSFLYER), deviceGaid);
            // Adjust's app-private preferences outrank incidental SDK namespaces in DEX.
            if (rootProviders.contains(Provider.ADJUST) && !hasAppsFlyerId) {
                return Collections.singletonList(Provider.ADJUST);
            }
            for (String provider : PRIMARY_ORDER) {
                if (rootProviders.contains(provider)
                        && hasUsableIdentifier(provider, records == null ? null : records.get(provider),
                        deviceGaid)) return Collections.singletonList(provider);
            }
            for (String provider : PRIMARY_ORDER) {
                if (rootProviders.contains(provider)) return Collections.singletonList(provider);
            }
        }
        if (detected != null && !detected.isEmpty()) {
            return Collections.singletonList(detected.get(0));
        }
        return Collections.emptyList();
    }

    static List<String> activeProviders(List<String> detected, List<String> rootProviders,
                                        Map<String, String> records, String deviceGaid) {
        List<String> selected = displayProviders(detected, rootProviders, records, deviceGaid);
        if (selected.isEmpty()) return selected;
        String provider = selected.get(0);
        return hasUsableIdentifier(provider, records == null ? null : records.get(provider), deviceGaid)
                ? selected : Collections.emptyList();
    }

    static String preferred(List<String> detected, List<String> rootProviders, Map<String, String> records) {
        return preferred(detected, rootProviders, records, null);
    }

    static String preferred(List<String> detected, List<String> rootProviders,
                            Map<String, String> records, String deviceGaid) {
        List<String> selected = displayProviders(detected, rootProviders, records, deviceGaid);
        return selected.isEmpty() ? null : selected.get(0);
    }

    static boolean hasUsableIdentifier(String provider, String record) {
        return hasUsableIdentifier(provider, record, null);
    }

    static boolean hasUsableIdentifier(String provider, String record, String deviceGaid) {
        if (Provider.APPSFLYER.equals(provider)) return SelectionExport.appsFlyerId(record) != null;
        if (Provider.SINGULAR.equals(provider)) {
            return SelectionExport.singularSdid(record) != null || SelectionExport.singularInstallId(record) != null;
        }
        if (Provider.ADJUST.equals(provider)) {
            return SingularValueValidator.isValidGaid(deviceGaid) || SelectionExport.adjustId(record) != null;
        }
        return false;
    }

    static List<String> secondaryCandidates(List<String> detected, List<String> rootProviders, String primary) {
        List<String> result = new ArrayList<>();
        for (String provider : candidates(detected, rootProviders)) if (!provider.equals(primary)) result.add(provider);
        return result;
    }
}
