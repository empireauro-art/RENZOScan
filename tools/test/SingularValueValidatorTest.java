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
        System.out.println("SingularValueValidatorTest: OK");
    }
    private static void check(boolean result, String message) {
        if (!result) throw new AssertionError(message);
    }
}
