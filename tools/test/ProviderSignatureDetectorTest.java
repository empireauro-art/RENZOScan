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
        detectsSingularInternalPackage();
        singularRemainsFirstWhenBothFirstPartyClassesArePresent();
        ranksStrongAdjustClassAboveIncidentalSDKNamespaces();
        ignoresUnrelatedText();
        System.out.println("ProviderSignatureDetectorTest: OK");
    }

    private static void detectsAllSupportedProviders() throws Exception {
        String dexText = "prefix Lcom/appsflyer/AppsFlyerLib; middle "
                + "Lcom/adjust/sdk/AdjustConfig; another "
                + "Lcom/singular/sdk/Singular; suffix";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.SINGULAR, Provider.APPSFLYER, Provider.ADJUST), found,
                "Singular wins a first-party DEX tie while Adjust keeps its score position");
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

    private static void detectsSingularInternalPackage() throws Exception {
        String dexText = "prefix Lcom/singular/sdk/internal/DeviceInfo; suffix";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.SINGULAR), found, "Singular internal package");
    }

    private static void singularRemainsFirstWhenBothFirstPartyClassesArePresent()
            throws Exception {
        // Give AppsFlyer more raw DEX markers to prove it cannot force the initial
        // app-grid classification away from Singular.
        String explicit = "Lcom/singular/sdk/Singular; Lcom/appsflyer/AppsFlyerLib; "
                + "Lcom/appsflyer/internal/Tracker;";
        List<String> explicitOrder = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(explicit.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.SINGULAR, Provider.APPSFLYER), explicitOrder,
                "Singular remains first even with explicit AppsFlyer DEX markers");

        String namespaceOnly = "Lcom/appsflyer/ Lcom/singular/sdk/Singular;";
        List<String> namespaceOrder = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(namespaceOnly.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.SINGULAR, Provider.APPSFLYER), namespaceOrder,
                "Singular remains ahead of AppsFlyer when both SDK namespaces are present");
    }

    private static void ranksStrongAdjustClassAboveIncidentalSDKNamespaces() throws Exception {
        String dexText = "Lcom/appsflyer/ Lcom/singular/sdk/ "
                + "Lcom/adjust/sdk/Adjust; Lcom/adjust/sdk/AdjustConfig;";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.ADJUST, Provider.SINGULAR, Provider.APPSFLYER), found,
                "strong Adjust bootstrap evidence outranks adapter namespaces");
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
