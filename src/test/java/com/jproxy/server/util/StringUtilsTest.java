package com.jproxy.server.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class StringUtilsTest {
    @Test
    void singleLineReplacesCrLfWithSpacesAndTrims() {
        assertEquals("a  b c", StringUtils.singleLine("  a\r\nb\nc  "));
    }

    @Test
    void singleLineThrowsOnNullInput() {
        assertThrows(NullPointerException.class, () -> StringUtils.singleLine(null));
    }

    @Test
    void jsonEscapeReturnsEmptyForNull() {
        assertEquals("", StringUtils.jsonEscape(null));
    }

    @Test
    void jsonEscapeEscapesSpecialCharacters() {
        String value = "\"\\\b\f\n\r\t";
        assertEquals("\\\"\\\\\\b\\f\\n\\r\\t", StringUtils.jsonEscape(value));
    }

    @Test
    void jsonEscapeEscapesOtherControlCharactersAsUnicode() {
        String value = "a" + (char) 0x01 + "b";
        assertEquals("a\\u0001b", StringUtils.jsonEscape(value));
    }

    @Test
    void jsonEscapeLeavesNormalTextUnchanged() {
        assertEquals("abcXYZ123_-", StringUtils.jsonEscape("abcXYZ123_-"));
    }
}
