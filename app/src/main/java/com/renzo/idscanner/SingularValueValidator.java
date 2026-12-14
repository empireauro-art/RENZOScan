package com.renzo.idscanner;

import java.util.Locale;
import java.util.regex.Pattern;

/** Conservative validation for IDs read from Singular-owned app-private storage. */
final class SingularValueValidator {
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{2,255}");
    private static final Pattern UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern HEX32 = Pattern.compile("[0-9a-fA-F]{32}");

    private SingularValueValidator() {}

    static boolean isValidIdentifier(String raw) {
        if (raw == null) return false;
        String value = raw.trim();
        if (!value.equals(raw) || !TOKEN.matcher(value).matches()) return false;
        String lower = value.toLowerCase(Locale.ROOT);
        if ("null".equals(lower) || "undefined".equals(lower) || "none".equals(lower)
                || "unknown".equals(lower) || "not_found".equals(lower)
                || "not-found".equals(lower) || "sdid".equals(lower)
                || "install_id".equals(lower) || "custom_user_id".equals(lower)) return false;
        if (lower.matches("([a-z_][a-z0-9_]*\\.)+[a-z_][a-z0-9_]*")) return false;
        if (!lower.matches(".*[0-9].*")) return false;
        String compact = lower.replace("-", "").replace("_", "").replace(".", "").replace(":", "");
        if (compact.isEmpty() || compact.matches("0+")) return false;
        if (UUID.matcher(value).matches()
                && "00000000-0000-0000-0000-000000000000".equalsIgnoreCase(value)) return false;
        return true;
    }

    static boolean isInstallIdKey(String key) {
        if (key == null) return false;
        switch (key.trim().toLowerCase(Locale.ROOT)) {
            case "persisted_asid":
            case "custom_user_id":
            case "custom-user-id":
            case "singular_install_id":
            case "singular-install-id":
            case "singularinstallid":
            case "install_id":
            case "installid":
            case "siid":
            case "first_install_id":
            case "attribution_install_id":
            case "asid":
            case "singular":
            case "first_install":
            case "first_install_time":
            case "singular_first_install":
            case "singular_first_install_id":
            case "singular.install_id":
            case "install_receipt_id":
            case "installreceiptid":
            case "attributioninstallid":
            case "install_time":
            case "i":
                return true;
            default:
                return false;
        }
    }

    static boolean isValidInstallId(String raw) {
        if (raw == null || !raw.equals(raw.trim())) return false;
        String value = raw.trim();
        if (!UUID.matcher(value).matches() && !HEX32.matcher(value).matches()) return false;
        return !value.replace("-", "").matches("(?i)0{32}");
    }

    static boolean isExplicitCustomUserInstallId(String raw) {
        return isValidInstallId(raw);
    }

    static boolean isValidGaid(String raw) {
        if (raw == null) return false;
        String value = raw.trim();
        return value.equals(raw) && UUID.matcher(value).matches()
                && !"00000000-0000-0000-0000-000000000000".equalsIgnoreCase(value);
    }
}
