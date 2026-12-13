package com.renzo.idscanner;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Scans installed APK DEX classes and ranks the strongest SDK entry-class evidence. */
final class SdkScanner {
    private SdkScanner() {}

    static List<String> scan(String baseApkPath, String[] splitApkPaths) {
        Map<String, Integer> scores = new LinkedHashMap<>();
        for (String provider : Provider.ORDERED) scores.put(provider, 0);
        scanApk(baseApkPath, scores);
        if (splitApkPaths != null) {
            for (String splitPath : splitApkPaths) scanApk(splitPath, scores);
        }
        List<String> ordered = new ArrayList<>();
        for (Map.Entry<String, Integer> entry : scores.entrySet()) {
            if (entry.getValue() > 0) ordered.add(entry.getKey());
        }
        ordered.sort(Comparator.<String>comparingInt(scores::get).reversed()
                .thenComparingInt(SdkScanner::primaryTieBreak));
        prioritizeSingular(ordered);
        return ordered;
    }

    private static void scanApk(String apkPath, Map<String, Integer> scores) {
        if (apkPath == null || apkPath.isEmpty() || Thread.currentThread().isInterrupted()) return;
        try (ZipFile apk = new ZipFile(apkPath)) {
            Enumeration<? extends ZipEntry> entries = apk.entries();
            while (entries.hasMoreElements() && !Thread.currentThread().isInterrupted()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || !isDexFile(entry.getName())) continue;
                try (InputStream input = apk.getInputStream(entry)) {
                    ProviderSignatureDetector.DetectionResult detection =
                            ProviderSignatureDetector.detectDetailed(input);
                    for (Map.Entry<String, Integer> score : detection.scores.entrySet()) {
                        scores.put(score.getKey(), scores.get(score.getKey()) + score.getValue());
                    }
                }
            }
        } catch (IOException | SecurityException ignored) {
            // Some vendor packages may restrict access to their installed APK path.
        }
    }

    private static void prioritizeSingular(List<String> providers) {
        int singularIndex = providers.indexOf(Provider.SINGULAR);
        int appsFlyerIndex = providers.indexOf(Provider.APPSFLYER);
        if (singularIndex >= 0 && appsFlyerIndex >= 0 && appsFlyerIndex < singularIndex) {
            // Keep Adjust's score-based slot; only first-party display priority is normalized.
            Collections.swap(providers, singularIndex, appsFlyerIndex);
        }
    }

    private static int primaryTieBreak(String provider) {
        if (Provider.SINGULAR.equals(provider)) return 0;
        if (Provider.APPSFLYER.equals(provider)) return 1;
        if (Provider.ADJUST.equals(provider)) return 2;
        return 3;
    }

    private static boolean isDexFile(String name) {
        if (name == null || !name.startsWith("classes") || !name.endsWith(".dex")) return false;
        String middle = name.substring("classes".length(), name.length() - ".dex".length());
        if (middle.isEmpty()) return true;
        for (int i = 0; i < middle.length(); i++) {
            if (!Character.isDigit(middle.charAt(i))) return false;
        }
        return true;
    }
}
