package com.renzo.idscanner;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Selects the active attribution SDK from real app-private identifiers and DEX evidence. */
final class ProviderResolver {
    private static final List<String> PRIMARY_ORDER = Collections.unmodifiableList(
            Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER, Provider.ADJUST));

    private ProviderResolver() {}

    static List<String> candidates(List<String> detected, List<String> rootProviders) {
        LinkedHashSet<String> result = new LinkedHashSet<>();
        if (detected != null) result.addAll(detected);
        if (rootProviders != null) {
            for (String provider : PRIMARY_ORDER) {
                if (rootProviders.contains(provider)) result.add(provider);
            }
        }
        return new ArrayList<>(result);
    }

    /**
     * A real Singular ID keeps the existing Singular priority; a real AppsFlyer ID
     * keeps AppsFlyer. Otherwise any Adjust DEX signature or verified Adjust storage
     * wins over non-active AppsFlyer/Singular markers, regardless of package name.
     */
    static List<String> displayProviders(List<String> detected, List<String> rootProviders,
                                         Map<String, String> records, String deviceGaid) {
        String singularRecord = records == null ? null : records.get(Provider.SINGULAR);
        String appsFlyerRecord = records == null ? null : records.get(Provider.APPSFLYER);

        boolean hasSingularId = hasUsableIdentifier(Provider.SINGULAR, singularRecord, deviceGaid);
        boolean hasAppsFlyerId = hasUsableIdentifier(Provider.APPSFLYER, appsFlyerRecord, deviceGaid);

        if (hasSingularId) return Collections.singletonList(Provider.SINGULAR);
        if (hasAppsFlyerId) return Collections.singletonList(Provider.APPSFLYER);

        boolean hasAdjustEvidence = (detected != null && detected.contains(Provider.ADJUST))
                || (rootProviders != null && rootProviders.contains(Provider.ADJUST));
        if (hasAdjustEvidence) return Collections.singletonList(Provider.ADJUST);

        // A cached AppsFlyer provider marker alone is not proof that AppsFlyer is active.
        if (rootProviders != null && !rootProviders.isEmpty()) {
            for (String provider : PRIMARY_ORDER) {
                if (Provider.APPSFLYER.equals(provider)) continue;
                if (rootProviders.contains(provider)) return Collections.singletonList(provider);
            }
        }
        if (detected != null && !detected.isEmpty()) {
            for (String provider : detected) {
                if (!Provider.APPSFLYER.equals(provider)) {
                    return Collections.singletonList(provider);
                }
            }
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
            return SelectionExport.singularSdid(record) != null
                    || SelectionExport.singularInstallId(record) != null;
        }
        if (Provider.ADJUST.equals(provider)) {
            return SingularValueValidator.isValidGaid(deviceGaid)
                    || SelectionExport.adjustId(record) != null;
        }
        return false;
    }

    static List<String> secondaryCandidates(List<String> detected, List<String> rootProviders,
                                            String primary) {
        List<String> result = new ArrayList<>();
        for (String provider : candidates(detected, rootProviders)) {
            if (!provider.equals(primary)) result.add(provider);
        }
        return result;
    }
}
