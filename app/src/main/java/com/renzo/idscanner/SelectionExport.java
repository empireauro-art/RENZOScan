package com.renzo.idscanner;

/** Parses provider-specific records and builds the matching clipboard export. */
final class SelectionExport {
    private SelectionExport() {}

    static String appsFlyerId(String record) {
        String[] fields = fields(record);
        return fields == null ? null : nonEmpty(fields[0]);
    }

    static String androidId(String record) {
        String[] fields = fields(record);
        if (fields == null) return null;
        // Prefer the app's own AppsFlyer androidIdCached, then exact per-app SSAID.
        String value = nonEmpty(fields[1]);
        return value != null ? value : nonEmpty(fields[2]);
    }

    static String userAgent(String record) {
        String[] fields = fields(record);
        return fields == null ? null : nonEmpty(fields[3]);
    }

    /** Selects the Android WebView UA first, then the system HTTP agent as fallback. */
    static String defaultUserAgent(String webViewUserAgent, String systemHttpAgent) {
        if (isUsableUserAgent(webViewUserAgent)) return webViewUserAgent.trim();
        if (isUsableUserAgent(systemHttpAgent)) return systemHttpAgent.trim();
        return null;
    }

    private static boolean isUsableUserAgent(String candidate) {
        if (candidate == null || !candidate.trim().startsWith("Mozilla/5.0")
                || candidate.indexOf('|') >= 0) return false;
        for (int i = 0; i < candidate.length(); i++) {
            if (Character.isISOControl(candidate.charAt(i))) return false;
        }
        return true;
    }

    /**
     * Fills a missing app-stored UA with the Android runtime default.
     * It never overwrites an actual UA found inside the selected app's files.
     */
    static String withDefaultUserAgent(String record, String defaultUserAgent) {
        String[] values = fields(record);
        if (values == null || nonEmpty(values[3]) != null) return record;
        String candidate = defaultUserAgent(defaultUserAgent, null);
        if (candidate == null) return record;
        values[3] = candidate;
        return String.join("|", values);
    }

    /** Returns GAID|AppsFlyer ID|AID|UA only when all four fields are known. */
    static String build(String gaid, String appsFlyerRecord) {
        String id = appsFlyerId(appsFlyerRecord);
        String aid = androidId(appsFlyerRecord);
        String ua = userAgent(appsFlyerRecord);
        if (!SingularValueValidator.isValidGaid(gaid) || id == null || aid == null || ua == null) return null;
        return gaid + "|" + id + "|" + aid + "|" + ua;
    }

    /** Singular record format is SDID|Install ID|AIFA. Install ID is optional in Full Export. */
    static String singularSdid(String record) {
        String[] values = providerFields(record);
        if (values == null) return null;
        String primary = nonEmpty(values[0]);
        if (primary != null) return primary;
        String storedGaid = values.length > 2 ? nonEmpty(values[2]) : null;
        return promoteInstallIdToSdid(values.length > 1 ? values[1] : null, storedGaid);
    }

    static String singularInstallId(String record) {
        String[] values = providerFields(record);
        return values == null || values.length < 2 ? null : nonEmpty(values[1]);
    }

    static String singularGaid(String record) {
        String[] values = providerFields(record);
        if (values == null || values.length < 3) return null;
        String candidate = nonEmpty(values[2]);
        return SingularValueValidator.isValidGaid(candidate) ? candidate : null;
    }

    static String buildSingular(String gaid, String record) {
        String[] values = providerFields(record);
        String effectiveGaid = SingularValueValidator.isValidGaid(gaid) ? gaid : singularGaid(record);
        if (effectiveGaid == null || values == null) return null;
        String sdid = nonEmpty(values[0]);
        String installId = values.length > 1 ? nonEmpty(values[1]) : null;
        if (sdid == null) {
            sdid = promoteInstallIdToSdid(installId, effectiveGaid);
            if (sdid != null) installId = null;
        }
        if (sdid == null) return null;
        if (installId == null || installId.equalsIgnoreCase(sdid)) {
            return effectiveGaid + "|" + sdid;
        }
        return effectiveGaid + "|" + sdid + "|" + installId;
    }

    /** Promotes only a canonical/non-zero UUID-like Singular Install ID, never GAID. */
    private static String promoteInstallIdToSdid(String installId, String gaid) {
        if (installId == null) return null;
        String value = installId.trim();
        if (value.matches("(?i)[0-9a-f]{32}")) {
            String hex = value.toLowerCase(java.util.Locale.ROOT);
            value = hex.substring(0, 8) + "-" + hex.substring(8, 12) + "-"
                    + hex.substring(12, 16) + "-" + hex.substring(16, 20) + "-"
                    + hex.substring(20);
        }
        if (!value.matches("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                        + "[0-9a-f]{4}-[0-9a-f]{12}")
                || "00000000-0000-0000-0000-000000000000".equalsIgnoreCase(value)
                || value.equalsIgnoreCase(gaid)) return null;
        return value.toLowerCase(java.util.Locale.ROOT);
    }

    /** Adjust record currently stores the Adjust advertising ID when locally available. */
    static String adjustId(String record) {
        String[] values = providerFields(record);
        return values == null ? null : nonEmpty(values[0]);
    }

    static String buildAdjust(String gaid, String record) {
        String id = adjustId(record);
        return nonEmpty(gaid) == null || id == null ? null : gaid + "|" + id;
    }

    private static String[] fields(String record) {
        if (record == null) return null;
        String[] parts = record.split("\\|", -1);
        return parts.length == 4 ? parts : null;
    }

    private static String[] providerFields(String record) {
        if (record == null || record.isEmpty()) return null;
        return record.split("\\|", -1);
    }

    private static String nonEmpty(String value) {
        return value == null || value.trim().isEmpty() ? null : value;
    }
}
