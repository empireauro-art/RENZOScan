package com.renzo.idscanner;

/** Pure-Java field-level merge for provider-specific extraction records. */
final class ProviderRecordMerger {
    private ProviderRecordMerger() {}

    static boolean hasExportableAppsFlyerUserAgent(String record) {
        String[] values = record == null ? new String[0] : record.split("\\|", -1);
        return values.length == 4 && values[3].startsWith("Mozilla/5.0");
    }

    /** @deprecated Use hasExportableAppsFlyerUserAgent; retained for older tests/callers. */
    @Deprecated
    static boolean hasActualAppsFlyerUserAgent(String record) {
        return hasExportableAppsFlyerUserAgent(record);
    }

    /** Hides legacy UA data until a current scan has verified its source in app storage. */
    static String withoutUnverifiedAppsFlyerUserAgent(String record) {
        String[] values = record == null ? new String[0] : record.split("\\|", -1);
        if (values.length != 4) return record;
        values[3] = "";
        return String.join("|", values);
    }

    static String merge(String provider, String previous, String incoming) {
        if (incoming == null || incoming.isEmpty()) return previous;
        int count = Provider.APPSFLYER.equals(provider) ? 4
                : Provider.SINGULAR.equals(provider) ? 3 : 0;
        if (count == 0) return previous;
        String[] next = incoming.split("\\|", -1);
        if (next.length != count) return previous;
        String[] old = previous == null ? new String[count] : previous.split("\\|", -1);
        if (old.length != count) old = new String[count];
        String[] merged = new String[count];
        for (int i = 0; i < count; i++) {
            String candidate = next[i] == null ? "" : next[i].trim();
            boolean valid = !candidate.isEmpty() && !"null".equalsIgnoreCase(candidate)
                    && !"undefined".equalsIgnoreCase(candidate);
            if (valid && Provider.SINGULAR.equals(provider)) {
                valid = i == 2 ? SingularValueValidator.isValidGaid(candidate)
                        : SingularValueValidator.isValidIdentifier(candidate);
            }
            if (valid && Provider.APPSFLYER.equals(provider) && i == 3) {
                valid = candidate.startsWith("Mozilla/5.0");
            }
            String prior = old[i] == null ? "" : old[i].trim();
            merged[i] = valid ? candidate : prior;
        }
        if (Provider.APPSFLYER.equals(provider) && merged[0].isEmpty()) return previous;
        if (Provider.SINGULAR.equals(provider) && merged[0].isEmpty() && merged[1].isEmpty()) return previous;
        String result = String.join("|", merged);
        return RecordFormat.isValidExportRecord(result) ? result : previous;
    }
}
