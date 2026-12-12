package com.renzo.idscanner;

public final class SelectionExportTest {
    public static void main(String[] args) {
        String record = "1795537734637-697428527267811949||48f0acf8d7d01217|"
                + "Mozilla/5.0 (Linux; Android 10; PBEM00 Build/QKQ1.190918.001; wv)"
                + " AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/136.0.7103.127"
                + " Mobile Safari/537.36";
        String gaid = "5de02817-44cf-4d4b-88cc-c672addd8d83";

        check("1795537734637-697428527267811949".equals(
                SelectionExport.appsFlyerId(record)), "AppsFlyer ID should be field one");
        check("48f0acf8d7d01217".equals(SelectionExport.androidId(record)),
                "AID should use androidIdCached when present before per-app SSAID");

        String cachedFirstRecord = "af-id|cached-aid-12345678|app-ssaid-12345678|";
        check("cached-aid-12345678".equals(SelectionExport.androidId(cachedFirstRecord)),
                "androidIdCached must be preferred over per-app SSAID");
        String fallbackUa = "Mozilla/5.0 (Linux; Android 17; Test Device) AppleWebKit/537.36 Chrome/140.0 Mobile Safari/537.36";
        String noXmlUaRecord = "af-id|cached-aid||";
        check(SelectionExport.build(gaid, noXmlUaRecord) == null,
                "AppsFlyer export must remain incomplete until the device runtime UA is applied");
        check(fallbackUa.equals(SelectionExport.defaultUserAgent("", fallbackUa)),
                "System http.agent must be used when WebSettings UA is unavailable");
        check(fallbackUa.equals(SelectionExport.defaultUserAgent(fallbackUa,
                        "Mozilla/5.0 (System Agent)")),
                "WebSettings UA must be preferred over System http.agent");
        String completedWithoutXmlUa = SelectionExport.withDefaultUserAgent(
                noXmlUaRecord, SelectionExport.defaultUserAgent("", fallbackUa));
        check(("5de02817-44cf-4d4b-88cc-c672addd8d83|af-id|cached-aid|" + fallbackUa)
                        .equals(SelectionExport.build(
                                "5de02817-44cf-4d4b-88cc-c672addd8d83", completedWithoutXmlUa)),
                "AppsFlyer Full Export must complete without any User-Agent stored in app XML");
        String completedRecord = SelectionExport.withDefaultUserAgent(cachedFirstRecord, fallbackUa);
        check(fallbackUa.equals(SelectionExport.userAgent(completedRecord)),
                "real WebSettings default UA must fill a missing app UA");
        check(("5de02817-44cf-4d4b-88cc-c672addd8d83|af-id|cached-aid-12345678|" + fallbackUa)
                        .equals(SelectionExport.build("5de02817-44cf-4d4b-88cc-c672addd8d83", completedRecord)),
                "Full Export must complete when a real default UA is available");
        check(record.equals(SelectionExport.withDefaultUserAgent(record, fallbackUa)),
                "an actual UA from app storage must never be overwritten");
        check(cachedFirstRecord.equals(
                        SelectionExport.withDefaultUserAgent(cachedFirstRecord, "not-a-user-agent")),
                "a fabricated or malformed fallback must not be accepted");
        check(SelectionExport.userAgent(record).startsWith("Mozilla/5.0"),
                "UA should be field four");
        check((gaid + "|1795537734637-697428527267811949|48f0acf8d7d01217|"
                        + SelectionExport.userAgent(record)).equals(
                SelectionExport.build(gaid, record)),
                "Full export must be GAID|ID|AID|UA");

        String cachedFallback = "af-id|cached-aid||Mozilla/5.0 test";
        check("cached-aid".equals(SelectionExport.androidId(cachedFallback)),
                "Cached AID should be used when per-app SSAID is empty");
        check(SelectionExport.build(null, record) == null,
                "Full export must not be built without GAID");
        check(SelectionExport.build(gaid, "malformed") == null,
                "Malformed AppsFlyer record must not produce an export");

        String decodedSsaidRecord = "1796949126029-1637629618168457246||bc08b04e44dbfb73|";
        check("bc08b04e44dbfb73".equals(SelectionExport.androidId(decodedSsaidRecord)),
                "per-app SSAID decoded from ABX must complete the AID field when cache is absent");
        String decodedSsaidWithRuntimeUa =
                SelectionExport.withDefaultUserAgent(decodedSsaidRecord, fallbackUa);
        check((gaid + "|1796949126029-1637629618168457246|bc08b04e44dbfb73|" + fallbackUa)
                        .equals(SelectionExport.build(gaid, decodedSsaidWithRuntimeUa)),
                "ABX-derived per-app SSAID plus real WebView default UA must complete Full Export");

        String singular = "singular-device-001|singular-install-002|3caf7b4b-e84b-4c2a-911a-26a1fdc192dc";
        check("singular-device-001".equals(SelectionExport.singularSdid(singular)),
                "Singular SDID should be parsed from the first field");
        check("singular-install-002".equals(SelectionExport.singularInstallId(singular)),
                "Singular Install ID should be parsed independently");
        check("3caf7b4b-e84b-4c2a-911a-26a1fdc192dc".equals(SelectionExport.singularGaid(singular)),
                "Singular AIFA/GAID fallback should be parsed when present");
        check(SelectionExport.singularGaid("sdid-12345678|install-12345678|not-a-gaid") == null,
                "invalid Singular AIFA must not be exposed as a Google GAID");
        check((gaid + "|singular-device-001|singular-install-002").equals(
                        SelectionExport.buildSingular(gaid, singular)),
                "Singular Full Export must append the extracted Install ID when available");
        check(("3caf7b4b-e84b-4c2a-911a-26a1fdc192dc|singular-device-001|singular-install-002").equals(
                        SelectionExport.buildSingular(null, singular)),
                "Singular AIFA fallback should retain the extracted Install ID");
        check(SelectionExport.buildSingular(gaid, "|singular-install-002|") == null,
                "non-UUID Install ID must not be substituted for missing SDID");
        String holeCollectId = "a0b62465-023e-4499-8c87-b67e070508d8";
        String holeCollectRecord = "|" + holeCollectId + "|";
        check(holeCollectId.equals(SelectionExport.singularSdid(holeCollectRecord)),
                "UUID stored only as Singular Install ID must be exposed as the primary SDID");
        check((gaid + "|" + holeCollectId).equals(
                        SelectionExport.buildSingular(gaid, holeCollectRecord)),
                "Hole Collect promotion must activate the exact GAID|ID Full Export");
        check(SelectionExport.buildSingular(gaid, "|" + gaid + "|") == null,
                "GAID must never be promoted from the Install ID field into SDID");
        check(("b8cfba28-96d8-f158-9c1f-7e2a4b6d8f10").equals(
                        SelectionExport.singularSdid("|b8cfba2896d8f1589c1f7e2a4b6d8f10|")),
                "32-character hex Install ID must normalize when promoted to SDID");
        String noLocalInstall = "native-sdid-202612||";
        check(SelectionExport.singularInstallId(noLocalInstall) == null,
                "missing local Install ID must remain unavailable, not be fabricated");
        check((gaid + "|native-sdid-202612").equals(
                        SelectionExport.buildSingular(gaid, noLocalInstall)),
                "GAID|SDID export must remain ready without a locally stored Install ID");
        check("adjust-adid-01".equals(SelectionExport.adjustId("adjust-adid-01")),
                "Adjust advertising ID should be parsed");

        System.out.println("SelectionExportTest: OK");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
