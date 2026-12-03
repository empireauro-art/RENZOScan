package com.renzo.idscanner;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Chooses the provider whose extracted identifiers actually belong in the selection UI. */
final class ProviderResolver {
    private ProviderResolver() {}

    static String preferred(List<String> detected, List<String> rootProviders,
                            Map<String, String> records) {
        List<String> readableRecords = new ArrayList<>();
        if (records != null) {
            for (String provider : Provider.ORDERED) {
                String record = records.get(provider);
                if (hasUsableIdentifier(provider, record)) readableRecords.add(provider);
            }
        }

        // A real extracted identifier outranks a DEX signature. A signature only proves
        // that SDK code is bundled; it does not prove the SDK initialized or stored an ID.
        if (readableRecords.size() == 1) return readableRecords.get(0);

        // If more than one provider has a readable record, follow the SDK actually found
        // in the APK, then the provider reported by the most recent root scan.
        if (!readableRecords.isEmpty()) {
            // When only one root provider was reported, it is stronger evidence than
            // a DEX scan that happens to include multiple bundled SDKs.
            if (rootProviders != null && rootProviders.size() == 1
                    && readableRecords.contains(rootProviders.get(0))) {
                return rootProviders.get(0);
            }
            // Preserve the detected order when the APK includes multiple SDKs.
            if (detected != null) {
                for (String provider : detected) {
                    if (readableRecords.contains(provider)) return provider;
                }
            }
            if (rootProviders != null) {
                for (String provider : rootProviders) {
                    if (readableRecords.contains(provider)) return provider;
                }
            }
            return readableRecords.get(0);
        }

        // With no extracted ID yet, use unambiguous root evidence before a DEX signature.
        if (rootProviders != null && rootProviders.size() == 1) return rootProviders.get(0);
        if (detected != null && detected.size() == 1) return detected.get(0);

        // Multiple SDKs with no readable identifier are ambiguous. Do not silently label
        // an AppsFlyer-only screen as Singular (or vice versa).
        if (rootProviders != null && rootProviders.size() > 1) return null;
        if (detected != null && detected.size() > 1) return null;
        if (rootProviders != null && !rootProviders.isEmpty()) return rootProviders.get(0);
        if (detected != null && !detected.isEmpty()) return detected.get(0);
        return null;
    }

    private static boolean hasUsableIdentifier(String provider, String record) {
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
