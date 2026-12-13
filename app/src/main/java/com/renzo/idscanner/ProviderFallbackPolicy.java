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
}
