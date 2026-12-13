package com.renzo.idscanner;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Resolves the active attribution SDK using real IDs, disk evidence, and clean APK ranking. */
final class ProviderResolver {
    private static final List<String> PRIMARY_ORDER = Collections.unmodifiableList(
            Arrays.asList(Provider.SINGULAR, Provider.APPSFLYER, Provider.ADJUST));

    private ProviderResolver() {}

    static boolean isPlaySimplePackage(String packageName) {
        return packageName != null && packageName.startsWith("in.playsimple.");
    }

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

    /** Add the forced Adjust option for the explicitly supported package family. */
    static List<String> candidates(String packageName, List<String> detected,
                                   List<String> rootProviders) {
        LinkedHashSet<String> result = new LinkedHashSet<>(candidates(detected, rootProviders));
        if (isPlaySimplePackage(packageName)) result.add(Provider.ADJUST);
        return new ArrayList<>(result);
    }

    /**
     * Mixed AppsFlyer + Singular DEX is AppsFlyer-first until real disk IDs resolve it.
     * Otherwise, clean DEX order remains the generic first-party fallback.
     * Adjust is never promoted from DEX alone: for ordinary packages it needs real
     * root-discovered Adjust files and no extracted first-party Singular/AppsFlyer ID.
     * The explicit PlaySimple package family remains Adjust-first regardless of stale cache.
     */
    static List<String> displayProviders(String packageName, List<String> detected,
                                         List<String> rootProviders, Map<String, String> records,
                                         String deviceGaid) {
        if (isPlaySimplePackage(packageName)) {
            return Collections.singletonList(Provider.ADJUST);
        }

        String singularRecord = records == null ? null : records.get(Provider.SINGULAR);
        String appsFlyerRecord = records == null ? null : records.get(Provider.APPSFLYER);
        boolean hasSingularId = hasUsableIdentifier(Provider.SINGULAR, singularRecord, deviceGaid);
        boolean hasAppsFlyerId = hasUsableIdentifier(Provider.APPSFLYER, appsFlyerRecord, deviceGaid);
        // Only a valid ID in the current RecordStore snapshot is AppsFlyer disk evidence.
        // A stale root-provider marker without AF_INSTALLATION must not beat Adjust.
        boolean hasAppsFlyerDiskEvidence = hasAppsFlyerId;

        // A real AppsFlyer ID on disk/cache wins unless Singular has an exportable SDID.
        if (hasAppsFlyerDiskEvidence && !hasSingularId) {
            return Collections.singletonList(Provider.APPSFLYER);
        }
        if (hasSingularId) return Collections.singletonList(Provider.SINGULAR);
        if (hasAppsFlyerDiskEvidence) return Collections.singletonList(Provider.APPSFLYER);

        // Restore the initial Adjust-only DEX classification. Mixed SDK APKs retain the
        // original Singular/AppsFlyer order and can resolve to Adjust only from real disk files.
        boolean hasAdjustDex = detected != null && detected.contains(Provider.ADJUST);
        boolean hasFirstPartyDex = detected != null
                && (detected.contains(Provider.SINGULAR) || detected.contains(Provider.APPSFLYER));
        boolean hasFirstPartyDiskEvidence = rootProviders != null
                && (rootProviders.contains(Provider.SINGULAR)
                || rootProviders.contains(Provider.APPSFLYER));
        if (hasAdjustDex && !hasFirstPartyDex && !hasFirstPartyDiskEvidence) {
            return Collections.singletonList(Provider.ADJUST);
        }

        // RootAttributionScanner reports Adjust here only when Adjust storage was found on disk.
        boolean hasAdjustFiles = rootProviders != null && rootProviders.contains(Provider.ADJUST);
        if (hasAdjustFiles) return Collections.singletonList(Provider.ADJUST);

        // In mixed DEX packages, respect the detector's order. AppsFlyerLib itself moves
        // AppsFlyer ahead of Singular; namespace-only evidence leaves a stronger Singular class first.
        if (detected != null && detected.contains(Provider.APPSFLYER)
                && detected.contains(Provider.SINGULAR)) {
            for (String provider : detected) {
                if (Provider.APPSFLYER.equals(provider) || Provider.SINGULAR.equals(provider)) {
                    return Collections.singletonList(provider);
                }
            }
        }

        // Preserve the original root-evidence order, excluding Adjust unless its files exist.
        if (rootProviders != null && !rootProviders.isEmpty()) {
            for (String provider : PRIMARY_ORDER) {
                if (!Provider.ADJUST.equals(provider) && rootProviders.contains(provider)) {
                    return Collections.singletonList(provider);
                }
            }
        }

        // SdkScanner already returns strongest-first order. Ignore incidental Adjust DEX
        // markers and keep the original first-party ordering for the initial app grid.
        if (detected != null && !detected.isEmpty()) {
            for (String provider : detected) {
                if (Provider.SINGULAR.equals(provider) || Provider.APPSFLYER.equals(provider)) {
                    return Collections.singletonList(provider);
                }
            }
        }
        return Collections.emptyList();
    }

    /** Compatibility overload for callers/tests without package-specific rules. */
    static List<String> displayProviders(List<String> detected, List<String> rootProviders,
                                         Map<String, String> records, String deviceGaid) {
        return displayProviders(null, detected, rootProviders, records, deviceGaid);
    }

    static List<String> activeProviders(String packageName, List<String> detected,
                                        List<String> rootProviders, Map<String, String> records,
                                        String deviceGaid) {
        List<String> selected = displayProviders(
                packageName, detected, rootProviders, records, deviceGaid);
        if (selected.isEmpty()) return selected;
        String provider = selected.get(0);
        return hasUsableIdentifier(provider,
                records == null ? null : records.get(provider), deviceGaid)
                ? selected : Collections.emptyList();
    }

    static List<String> activeProviders(List<String> detected, List<String> rootProviders,
                                        Map<String, String> records, String deviceGaid) {
        return activeProviders(null, detected, rootProviders, records, deviceGaid);
    }

    static String preferred(String packageName, List<String> detected, List<String> rootProviders,
                            Map<String, String> records, String deviceGaid) {
        List<String> selected = displayProviders(
                packageName, detected, rootProviders, records, deviceGaid);
        return selected.isEmpty() ? null : selected.get(0);
    }

    static String preferred(List<String> detected, List<String> rootProviders, Map<String, String> records) {
        return preferred(null, detected, rootProviders, records, null);
    }

    static String preferred(List<String> detected, List<String> rootProviders,
                            Map<String, String> records, String deviceGaid) {
        return preferred(null, detected, rootProviders, records, deviceGaid);
    }

    static boolean hasUsableIdentifier(String provider, String record) {
        return hasUsableIdentifier(provider, record, null);
    }

    static boolean hasUsableIdentifier(String provider, String record, String deviceGaid) {
        if (Provider.APPSFLYER.equals(provider)) return SelectionExport.appsFlyerId(record) != null;
        if (Provider.SINGULAR.equals(provider)) {
            return SelectionExport.singularSdid(record) != null;
        }
        if (Provider.ADJUST.equals(provider)) {
            // Adjust mode and copy/export are intentionally GAID-only.
            return SingularValueValidator.isValidGaid(deviceGaid);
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
