package com.renzo.idscanner;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Finds known attribution SDK class descriptors in DEX bytecode.
 * This detects SDK code bundled in an APK; it does not read app-private data
 * or obtain device/user identifiers.
 */
final class ProviderSignatureDetector {
    private static final Map<String, String[]> SIGNATURES;
    private static final int MAX_MARKER_LENGTH;

    static {
        Map<String, String[]> markers = new LinkedHashMap<>();
        markers.put(Provider.APPSFLYER, new String[]{
                "Lcom/appsflyer/",
                "Lcom/appsflyer/AppsFlyerLib;",
                "Lcom/appsflyer/internal/"
        });
        markers.put(Provider.ADJUST, new String[]{
                "Lcom/adjust/sdk/",
                "Lcom/adjust/sdk/Adjust;",
                "Lcom/adjust/sdk/AdjustConfig;"
        });
        markers.put(Provider.SINGULAR, new String[]{
                "Lcom/singular/sdk/",
                "Lcom/singular/sdk/Singular;",
                "Lcom/singular/sdk/SingularConfig;"
        });
        SIGNATURES = Collections.unmodifiableMap(markers);

        int max = 0;
        for (String[] values : SIGNATURES.values()) {
            for (String value : values) {
                max = Math.max(max, value.getBytes(StandardCharsets.UTF_8).length);
            }
        }
        MAX_MARKER_LENGTH = max;
    }

    private ProviderSignatureDetector() {}

    static final class DetectionResult {
        final Map<String, Integer> scores;
        final boolean hasExplicitAppsFlyerLib;

        DetectionResult(Map<String, Integer> scores, boolean hasExplicitAppsFlyerLib) {
            this.scores = scores;
            this.hasExplicitAppsFlyerLib = hasExplicitAppsFlyerLib;
        }
    }

    static List<String> detect(InputStream dexStream) throws IOException {
        DetectionResult detection = detectDetailed(dexStream);
        Map<String, Integer> scores = detection.scores;
        List<String> providers = new ArrayList<>(scores.keySet());
        providers.sort((left, right) -> {
            int scoreOrder = Integer.compare(scores.get(right), scores.get(left));
            if (scoreOrder != 0) return scoreOrder;
            return Integer.compare(primaryTieBreak(left), primaryTieBreak(right));
        });
        providers.removeIf(provider -> scores.get(provider) <= 0);
        prioritizeExplicitAppsFlyer(providers, detection.hasExplicitAppsFlyerLib);
        return providers;
    }

    static Map<String, Integer> detectScores(InputStream dexStream) throws IOException {
        return detectDetailed(dexStream).scores;
    }

    static DetectionResult detectDetailed(InputStream dexStream) throws IOException {
        Map<String, Integer> scores = new LinkedHashMap<>();
        Map<String, Set<String>> seen = new LinkedHashMap<>();
        int markerCount = 0;
        for (Map.Entry<String, String[]> entry : SIGNATURES.entrySet()) {
            scores.put(entry.getKey(), 0);
            seen.put(entry.getKey(), new LinkedHashSet<>());
            markerCount += entry.getValue().length;
        }

        byte[] readBuffer = new byte[8192];
        byte[] tail = new byte[Math.max(0, MAX_MARKER_LENGTH - 1)];
        int tailLength = 0;
        int count;
        int matched = 0;
        boolean explicitAppsFlyerLib = false;
        while ((count = dexStream.read(readBuffer)) != -1) {
            if (count == 0) continue;
            byte[] window = new byte[tailLength + count];
            System.arraycopy(tail, 0, window, 0, tailLength);
            System.arraycopy(readBuffer, 0, window, tailLength, count);

            for (Map.Entry<String, String[]> provider : SIGNATURES.entrySet()) {
                Set<String> providerSeen = seen.get(provider.getKey());
                for (String signature : provider.getValue()) {
                    if (providerSeen.contains(signature)) continue;
                    if (contains(window, signature.getBytes(StandardCharsets.UTF_8))) {
                        providerSeen.add(signature);
                        scores.put(provider.getKey(),
                                scores.get(provider.getKey()) + signatureWeight(signature));
                        if (Provider.APPSFLYER.equals(provider.getKey())
                                && "Lcom/appsflyer/AppsFlyerLib;".equals(signature)) {
                            explicitAppsFlyerLib = true;
                        }
                        matched++;
                    }
                }
            }
            if (matched >= markerCount) break;

            tailLength = Math.min(tail.length, window.length);
            if (tailLength > 0) {
                System.arraycopy(window, window.length - tailLength, tail, 0, tailLength);
            }
        }
        return new DetectionResult(scores, explicitAppsFlyerLib);
    }

    private static void prioritizeExplicitAppsFlyer(List<String> providers,
                                                     boolean explicitAppsFlyerLib) {
        if (!explicitAppsFlyerLib) return;
        int appsFlyerIndex = providers.indexOf(Provider.APPSFLYER);
        int singularIndex = providers.indexOf(Provider.SINGULAR);
        if (appsFlyerIndex >= 0 && singularIndex >= 0 && appsFlyerIndex > singularIndex) {
            // Swap only the two first-party providers; Adjust keeps its score-based position.
            String singular = providers.get(singularIndex);
            providers.set(singularIndex, Provider.APPSFLYER);
            providers.set(appsFlyerIndex, singular);
        }
    }

    private static int signatureWeight(String signature) {
        if (signature.endsWith("AppsFlyerLib;")
                || signature.endsWith("Adjust;")
                || signature.endsWith("Singular;")) return 6;
        if (signature.endsWith("AdjustConfig;")
                || signature.endsWith("SingularConfig;")) return 4;
        if (signature.contains("/internal/")) return 2;
        return 1;
    }

    private static int primaryTieBreak(String provider) {
        if (Provider.SINGULAR.equals(provider)) return 0;
        if (Provider.APPSFLYER.equals(provider)) return 1;
        if (Provider.ADJUST.equals(provider)) return 2;
        return 3;
    }

    private static boolean contains(byte[] source, byte[] target) {
        if (target.length == 0 || source.length < target.length) return false;
        int last = source.length - target.length;
        for (int i = 0; i <= last; i++) {
            int j = 0;
            while (j < target.length && source[i + j] == target[j]) j++;
            if (j == target.length) return true;
        }
        return false;
    }
}
