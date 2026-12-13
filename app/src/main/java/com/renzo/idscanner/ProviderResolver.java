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
     * The original clean DEX order remains the generic fallback (Singular/AppsFlyer).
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

        String dexPrimary = null;
        if (detected != null) {
            for (String provider : detected) {
                if (PRIMARY_ORDER.contains(provider)) {
                    dexPrimary = provider;
                    break;
                }
            }
        }

        String singularRecord = records == null ? null : records.get(Provider.SINGULAR);
        String appsFlyerRecord = records == null ? null : records.get(Provider.APPSFLYER);
        boolean hasSingularId = hasUsableIdentifier(
                Provider.SINGULAR, singularRecord, deviceGaid);
        boolean hasAppsFlyerId = hasUsableIdentifier(
                Provider.APPSFLYER, appsFlyerRecord, deviceGaid);
        boolean hasAdjustFiles = rootProviders != null
                && rootProviders.contains(Provider.ADJUST);

        // A core Singular bootstrap signature is authoritative, even when the package
        // also bundles the AppsFlyer adapter for an ad/analytics dependency.
        if (Provider.SINGULAR.equals(dexPrimary)) {
            return Collections.singletonList(Provider.SINGULAR);
        }

        // A real AF_INSTALLATION wins over incidental SDID/Adjust file remnants.
        if (Provider.APPSFLYER.equals(dexPrimary) && hasAppsFlyerId) {
            return Collections.singletonList(Provider.APPSFLYER);
        }

        // AppsFlyer class alone is not enough when the app has genuine Adjust state,
        // or a real Singular ID, but does not have AF_INSTALLATION.
        if (Provider.APPSFLYER.equals(dexPrimary)) {
            if (hasSingularId) return Collections.singletonList(Provider.SINGULAR);
            if (hasAdjustFiles) return Collections.singletonList(Provider.ADJUST);
            return Collections.singletonList(Provider.APPSFLYER);
        }

        if (hasSingularId) return Collections.singletonList(Provider.SINGULAR);
        if (hasAppsFlyerId) return Collections.singletonList(Provider.APPSFLYER);
        if (hasAdjustFiles) return Collections.singletonList(Provider.ADJUST);
        if (Provider.ADJUST.equals(dexPrimary)) {
            return Collections.singletonList(Provider.ADJUST);
        }

        if (rootProviders != null) {
            for (String provider : PRIMARY_ORDER) {
                if (rootProviders.contains(provider)) {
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
            return SelectionExport.singularSdid(record) != null
                    || SelectionExport.singularInstallId(record) != null;
        }
        if (Provider.ADJUST.equals(provider)) {
            // Adjust mode and copy/export are intentionally GAID-only.
            return SingularValueValidator.isValidGaid(deviceGaid);
        }
        return false;
    }

    static boolean shouldRunAppsFlyerFallback(String requestedProvider, boolean manuallyChosen,
                                                String resolvedPrimary, String appsFlyerRecord,
                                                String deviceGaid) {
        if (hasUsableIdentifier(Provider.APPSFLYER, appsFlyerRecord, deviceGaid)) return false;
        if (manuallyChosen) return Provider.APPSFLYER.equals(requestedProvider);
        return Provider.APPSFLYER.equals(resolvedPrimary);
    }

    /** Only the selected Singular primary is allowed to enter deep Singular fallback. */
    static boolean shouldRunSingularFallback(String requestedProvider, String resolvedPrimary) {
        if (Provider.SINGULAR.equals(requestedProvider)) return true;
        return (requestedProvider == null || requestedProvider.isEmpty())
                && Provider.SINGULAR.equals(resolvedPrimary);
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
