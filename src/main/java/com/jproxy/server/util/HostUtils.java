package com.jproxy.server.util;

public final class HostUtils {
    private HostUtils() {
    }

    public static String extractHostFromAuthority(String authority) {
        if (authority == null || authority.isBlank()) {
            return "";
        }
        String value = authority.trim();
        int userInfoSeparator = value.lastIndexOf('@');
        if (userInfoSeparator >= 0 && userInfoSeparator + 1 < value.length()) {
            value = value.substring(userInfoSeparator + 1);
        }

        if (value.startsWith("[")) {
            int bracketEnd = value.indexOf(']');
            if (bracketEnd > 1) {
                return value.substring(1, bracketEnd);
            }
            return value;
        }

        int firstColon = value.indexOf(':');
        if (firstColon < 0) {
            return value;
        }
        int lastColon = value.lastIndexOf(':');
        if (firstColon == lastColon) {
            String maybePort = value.substring(lastColon + 1);
            if (isNumericPort(maybePort)) {
                return value.substring(0, lastColon);
            }
        }
        return value;
    }

    private static boolean isNumericPort(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) {
                return false;
            }
        }
        return true;
    }
}
