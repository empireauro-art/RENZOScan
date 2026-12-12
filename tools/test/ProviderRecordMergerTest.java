package com.renzo.idscanner;

public final class ProviderRecordMergerTest {
    public static void main(String[] args) {
        String old = "sdid-old-12345678|install-old-12345678|3caf7b4b-e84b-4c2a-911a-26a1fdc192dc";
        String merged = ProviderRecordMerger.merge(Provider.SINGULAR, old, "|install-new-12345678|");
        check("sdid-old-12345678|install-new-12345678|3caf7b4b-e84b-4c2a-911a-26a1fdc192dc".equals(merged),
                "install-only refresh retains prior SDID and GAID");
        merged = ProviderRecordMerger.merge(Provider.SINGULAR, merged, "sdid-new-12345678||");
        check("sdid-new-12345678|install-new-12345678|3caf7b4b-e84b-4c2a-911a-26a1fdc192dc".equals(merged),
                "SDID-only refresh retains prior Install ID and GAID");
        check(old.equals(ProviderRecordMerger.merge(Provider.SINGULAR, old, "custom_user_id||")),
                "invalid user field cannot replace stored IDs");
        String afOld = "af-id-old|cached-aid|app-aid|Mozilla/5.0 old";
        check("af-id-new|cached-aid|app-aid|Mozilla/5.0 old".equals(
                ProviderRecordMerger.merge(Provider.APPSFLYER, afOld, "af-id-new|||")),
                "AppsFlyer partial refresh retains prior AID and UA");
        check(old.equals(ProviderRecordMerger.merge(Provider.SINGULAR, old, "||")),
                "empty scan preserves previous record");

        String legacyUa = "Mozilla/5.0 (Linux; Android 13; Pixel Build/ABC; wv) "
                + "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.0.0 Mobile Safari/537.36";
        String legacyAf = "af-id|cached-aid|app-aid|" + legacyUa;
        String hiddenUa = ProviderRecordMerger.withoutUnverifiedAppsFlyerUserAgent(legacyAf);
        check("af-id|cached-aid|app-aid|".equals(hiddenUa),
                "legacy UA is hidden until its source is verified without deleting the saved record");
        check(SelectionExport.build("3caf7b4b-e84b-4c2a-911a-26a1fdc192dc", hiddenUa) == null,
                "Full Export must not include an unverified historical UA");
        check(ProviderRecordMerger.hasActualAppsFlyerUserAgent(afOld),
                "newly extracted AppsFlyer UA is eligible for source verification");
        System.out.println("ProviderRecordMergerTest: OK");
    }
    private static void check(boolean result, String message) {
        if (!result) throw new AssertionError(message);
    }
}
