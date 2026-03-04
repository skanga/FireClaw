package com.jproxy.server.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class HostUtilsTest {
    @Test
    void extractHostFromAuthorityHandlesCommonAuthorityForms() {
        assertEquals("", HostUtils.extractHostFromAuthority(null));
        assertEquals("", HostUtils.extractHostFromAuthority(" "));
        assertEquals("example.com", HostUtils.extractHostFromAuthority("example.com"));
        assertEquals("example.com", HostUtils.extractHostFromAuthority("example.com:443"));
        assertEquals("userinfo.example.com", HostUtils.extractHostFromAuthority("user@userinfo.example.com:443"));
        assertEquals("2001:db8::1", HostUtils.extractHostFromAuthority("[2001:db8::1]:443"));
        assertEquals("2001:db8::1", HostUtils.extractHostFromAuthority("2001:db8::1"));
        assertEquals("example.com:https", HostUtils.extractHostFromAuthority("example.com:https"));
    }
}
