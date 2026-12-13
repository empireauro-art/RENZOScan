package com.renzo.idscanner;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

public final class ProviderSignatureDetectorTest {
    public static void main(String[] args) throws Exception {
        detectsAllSupportedProviders();
        detectsAdjustEntryClassAlone();
        detectsSignatureAcrossReadBoundary();
        ignoresIncidentalProviderNamespaces();
        coreSingularSignaturesOverrideAppsFlyerResidue();
        ranksStrongAdjustClassAboveIncidentalSDKNamespaces();
        ignoresUnrelatedText();
        System.out.println("ProviderSignatureDetectorTest: OK");
    }

    private static void detectsAllSupportedProviders() throws Exception {
        String dexText = "prefix Lcom/appsflyer/AppsFlyerLib; middle "
                + "Lcom/adjust/sdk/Adjust; another "
                + "Lcom/singular/sdk/SingularConfig; suffix";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.SINGULAR, Provider.APPSFLYER, Provider.ADJUST), found,
                "strong SDK entry classes rank ahead of weaker config signatures");
    }

    private static void detectsAdjustEntryClassAlone() throws Exception {
        String dexText = "prefix Lcom/adjust/sdk/Adjust; suffix";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.ADJUST), found,
                "Adjust bootstrap class must be detected when it is the only SDK signature");
    }

    private static void detectsSignatureAcrossReadBoundary() throws Exception {
        byte[] marker = "Lcom/appsflyer/AppsFlyerLib;".getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        for (int i = 0; i < 8192 - 5; i++) data.write('x');
        data.write(marker);
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(data.toByteArray()));
        assertEquals(List.of(Provider.APPSFLYER), found, "signature split across chunks");
    }

    private static void ignoresIncidentalProviderNamespaces() throws Exception {
        String dexText = "Lcom/appsflyer/ Lcom/adjust/sdk/AdjustConfig; "
                + "Lcom/singular/sdk/internal/DeviceInfo;";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(), found,
                "incidental SDK namespaces without bootstrap classes must not classify the app");
    }

    private static void coreSingularSignaturesOverrideAppsFlyerResidue() throws Exception {
        for (String singular : List.of(
                "Lcom/singular/sdk/Singular;",
                "Lcom/singular/sdk/SingularConfig;",
                "com/singular/sdk/SingularBridge")) {
            String dexText = "Lcom/appsflyer/AppsFlyerLib; " + singular;
            List<String> found = ProviderSignatureDetector.detect(
                    new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
            assertEquals(List.of(Provider.SINGULAR, Provider.APPSFLYER), found,
                    "core Singular bootstrap must outrank AppsFlyer residue: " + singular);
        }
    }

    private static void ranksStrongAdjustClassAboveIncidentalSDKNamespaces() throws Exception {
        String dexText = "Lcom/appsflyer/ Lcom/singular/sdk/internal/ "
                + "Lcom/adjust/sdk/Adjust;";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.ADJUST), found,
                "only Adjust's bootstrap class is a valid Adjust signature");
    }

    private static void ignoresUnrelatedText() throws Exception {
        byte[] text = "No attribution SDK included".getBytes(StandardCharsets.UTF_8);
        List<String> found = ProviderSignatureDetector.detect(new ByteArrayInputStream(text));
        assertEquals(List.of(), found, "unrelated text");
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected " + expected + " but got " + actual);
        }
    }
}
