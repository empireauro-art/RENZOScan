package com.renzo.idscanner;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Local-only diagnostic records, separated by app package and declared provider. */
final class RecordStore {
    static final String LEGACY_PROVIDER = "legacy";
    private static final String SEP = "::provider::";
    private static final String ROOT_FOUND = "root-found::";
    private static final String APPSFLYER_UA_VERIFIED = "::ua_verified";
    private final SharedPreferences prefs;

    RecordStore(Context c) {
        prefs = c.getApplicationContext().getSharedPreferences("records", Context.MODE_PRIVATE);
    }

    boolean save(String pkg, String provider, String record) {
        if (pkg == null || pkg.isEmpty() || !Provider.isSupported(provider)
                || !RecordFormat.isValidExportRecord(record)) return false;
        String key = pkg + SEP + provider;
        String old = prefs.getString(key, null);
        String merged = ProviderRecordMerger.merge(provider, old, record);
        if (merged == null) return false;

        SharedPreferences.Editor editor = prefs.edit();
        boolean changed = false;
        if (!merged.equals(old)) {
            editor.putString(key, merged);
            changed = true;
        }
        // Accept either a real UA read from the selected app or Android's live WebView default
        // supplied by MainActivity when the app has no stored UA. Legacy synthetic records remain
        // hidden until a current extraction supplies an exportable Mozilla User-Agent.
        if (Provider.APPSFLYER.equals(provider)
                && ProviderRecordMerger.hasExportableAppsFlyerUserAgent(record)
                && !prefs.getBoolean(key + APPSFLYER_UA_VERIFIED, false)) {
            editor.putBoolean(key + APPSFLYER_UA_VERIFIED, true);
            changed = true;
        }
        return !changed || editor.commit();
    }

    String get(String pkg, String provider) {
        if (pkg == null || provider == null) return null;
        String key = pkg + SEP + provider;
        String record = prefs.getString(key, null);
        if (record == null && LEGACY_PROVIDER.equals(provider)) {
            record = prefs.getString(pkg, null);
        }
        if (record != null && Provider.APPSFLYER.equals(provider)
                && !prefs.getBoolean(key + APPSFLYER_UA_VERIFIED, false)) {
            return ProviderRecordMerger.withoutUnverifiedAppsFlyerUserAgent(record);
        }
        return record;
    }

    Map<String, String> getForPackage(String pkg) {
        Map<String, String> out = new LinkedHashMap<>();
        if (pkg == null) return out;
        for (String provider : Provider.ORDERED) {
            String record = get(pkg, provider);
            if (record != null) out.put(provider, record);
        }
        // Preserve records created by versions before provider-specific storage.
        String legacy = prefs.getString(pkg, null);
        if (legacy != null) out.put(LEGACY_PROVIDER, legacy);
        return out;
    }

    void clearRecord(String pkg, String provider) {
        if (pkg == null || pkg.isEmpty() || !Provider.isSupported(provider)) return;
        String key = pkg + SEP + provider;
        prefs.edit().remove(key).remove(key + APPSFLYER_UA_VERIFIED).commit();
    }

    boolean markRootProvider(String pkg, String provider) {
        if (pkg == null || pkg.isEmpty() || !Provider.isSupported(provider)) return false;
        return prefs.edit().putBoolean(pkg + SEP + ROOT_FOUND + provider, true).commit();
    }

    void clearRootProviders(String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        String prefix = pkg + SEP + ROOT_FOUND;
        SharedPreferences.Editor editor = prefs.edit();
        for (String key : prefs.getAll().keySet()) {
            if (key.startsWith(prefix)) editor.remove(key);
        }
        editor.commit();
    }

    List<String> getRootProviders(String pkg) {
        List<String> out = new ArrayList<>();
        if (pkg == null || pkg.isEmpty()) return out;
        String prefix = pkg + SEP + ROOT_FOUND;
        Map<String, ?> all = prefs.getAll();
        for (Map.Entry<String, ?> entry : all.entrySet()) {
            if (entry.getKey().startsWith(prefix) && Boolean.TRUE.equals(entry.getValue())) {
                String provider = entry.getKey().substring(prefix.length());
                if (Provider.isSupported(provider) && !out.contains(provider)) out.add(provider);
            }
        }
        List<String> ordered = new ArrayList<>();
        for (String provider : Provider.ORDERED) {
            if (out.contains(provider)) ordered.add(provider);
        }
        return ordered;
    }

    boolean hasAny(String pkg) {
        return !getForPackage(pkg).isEmpty();
    }
}
