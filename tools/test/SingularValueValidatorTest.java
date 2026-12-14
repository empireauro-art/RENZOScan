package com.renzo.idscanner;

public final class SingularValueValidatorTest {
    public static void main(String[] args) {
        check(SingularValueValidator.isValidIdentifier("40009df0-d618-4d81-9da1-cbb3337b8dec"), "UUIDv4 SDID accepted");
        check(SingularValueValidator.isValidIdentifier("device-sdid-12345678"), "opaque SDK token accepted");
        check(!SingularValueValidator.isValidIdentifier("custom_user_id"), "custom user key rejected");
        check(!SingularValueValidator.isValidIdentifier("null"), "null rejected");
        check(!SingularValueValidator.isValidIdentifier("00000000-0000-0000-0000-000000000000"), "zero UUID rejected");
        check(!SingularValueValidator.isValidIdentifier("com.example.game"), "package name rejected");
        check(!SingularValueValidator.isValidIdentifier("random text"), "free text rejected");
        check(SingularValueValidator.isValidGaid("3caf7b4b-e84b-4c2a-911a-26a1fdc192dc"), "GAID accepted");
        check(!SingularValueValidator.isValidGaid("device-sdid-12345678"), "opaque token is not GAID");
        check(SingularValueValidator.isInstallIdKey("persisted_asid"), "persisted_asid recognised");
        check(SingularValueValidator.isInstallIdKey("custom_user_id"), "custom_user_id recognised");
        check(SingularValueValidator.isInstallIdKey("singularInstallId"), "camel-case Singular key recognised");
        check(SingularValueValidator.isInstallIdKey("attribution_install_id"), "attribution install key recognised");
        check(SingularValueValidator.isExplicitCustomUserInstallId(
                "41aa22bb-33cc-44dd-88ee-001122334455"), "UUID custom_user_id accepted as Install ID");
        check(SingularValueValidator.isExplicitCustomUserInstallId(
                "41aa22bb33cc44dd88ee001122334455"), "32-hex custom_user_id accepted as Install ID");
        check(!SingularValueValidator.isExplicitCustomUserInstallId("custom-user-123456"),
                "opaque custom_user_id must not be accepted as Install ID");
        System.out.println("SingularValueValidatorTest: OK");
    }
    private static void check(boolean result, String message) {
        if (!result) throw new AssertionError(message);
    }
}
