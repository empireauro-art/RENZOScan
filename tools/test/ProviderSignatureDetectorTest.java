package com.renzo.idscanner;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

public final class ProviderSignatureDetectorTest {
    public static void main(String[] args) throws Exception {
        detectsAllSupportedProviders();
        detectsSignatureAcrossReadBoundary();
        detectsSingularInternalPackage();
        ranksStrongAdjustClassAboveIncidentalSDKNamespaces();
        rejectsAppsFlyerNamespaceWithoutActualSdkClass();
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
                "strong SDK entry classes rank ahead of weaker config signatures");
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

    private static void ranksStrongAdjustClassAboveIncidentalSDKNamespaces() throws Exception {
        String dexText = "Lcom/appsflyer/ Lcom/singular/sdk/ "
                + "Lcom/adjust/sdk/Adjust; Lcom/adjust/sdk/AdjustConfig;";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(Provider.ADJUST, Provider.SINGULAR), found,
                "strong Adjust bootstrap evidence outranks Singular namespace; AppsFlyer namespace alone is ignored");
    }

    private static void rejectsAppsFlyerNamespaceWithoutActualSdkClass() throws Exception {
        String dexText = "Lcom/appsflyer/ Lcom/appsflyer/internal/FakeHelper; "
                + "Lcom/appsflyer/UnrelatedPluginBridge;";
        List<String> found = ProviderSignatureDetector.detect(
                new ByteArrayInputStream(dexText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of(), found, "AppsFlyer namespace alone is not SDK evidence");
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
