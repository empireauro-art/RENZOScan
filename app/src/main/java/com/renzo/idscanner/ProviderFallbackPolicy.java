package com.renzo.idscanner;

/**
 * Keeps deep AppsFlyer recovery policy separate from the DEX-based primary
 * provider resolver, so restoring the historical resolver does not remove
 * the current extraction fallback behavior.
 */
final class ProviderFallbackPolicy {
    private ProviderFallbackPolicy() {}

    static boolean shouldRunAppsFlyerFallback(String requestedProvider, boolean manuallyChosen,
                                               String resolvedPrimary, String appsFlyerRecord,
                                               String deviceGaid) {
        if (ProviderResolver.hasUsableIdentifier(
                Provider.APPSFLYER, appsFlyerRecord, deviceGaid)) return false;
        if (manuallyChosen) return Provider.APPSFLYER.equals(requestedProvider);
        return Provider.APPSFLYER.equals(resolvedPrimary);
    } 
    /**
     * Apply Adjust only after the privileged disk scan confirms real Adjust storage.
     * Incidental Adjust DEX signatures never override AppsFlyer or Singular by themselves.
     * A usable AF_INSTALLATION or Singular identifier always preserves first-party state.
     */
    static String preferredAfterRootEvidence(String packageName, java.util.List<String> detected,
                                             java.util.List<String> rootProviders,
                                             java.util.Map<String, String> records,
                                             String deviceGaid) {
        if (ProviderResolver.isPlaySimplePackage(packageName)) return Provider.ADJUST;

        boolean hasAdjustFiles = rootProviders != null
                && rootProviders.contains(Provider.ADJUST);
        boolean hasAppsFlyerId = ProviderResolver.hasUsableIdentifier(
                Provider.APPSFLYER,
                records == null ? null : records.get(Provider.APPSFLYER), deviceGaid);
        boolean hasSingularId = ProviderResolver.hasUsableIdentifier(
                Provider.SINGULAR,
                records == null ? null : records.get(Provider.SINGULAR), deviceGaid);
        if (hasAdjustFiles && !hasAppsFlyerId && !hasSingularId) {
            return Provider.ADJUST;
        }
        return ProviderResolver.preferred(packageName, detected, rootProviders, records, deviceGaid);
    }

}
