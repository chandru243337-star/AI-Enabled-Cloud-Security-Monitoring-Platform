package com.cloudsec.monitor.common;

import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;

class IpUtilsTest {

    @Test
    void privateIpv4_10_x_x_x_isPrivate() {
        assertThat(IpUtils.isPrivate("10.0.0.1")).isTrue();
    }

    @Test
    void privateIpv4_192_168_isPrivate() {
        assertThat(IpUtils.isPrivate("192.168.1.100")).isTrue();
    }

    @Test
    void privateIpv4_172_16_isPrivate() {
        assertThat(IpUtils.isPrivate("172.16.0.1")).isTrue();
    }

    @Test
    void loopback_127_0_0_1_isPrivate() {
        assertThat(IpUtils.isPrivate("127.0.0.1")).isTrue();
    }

    @Test
    void documentationRange_192_0_2_isPublic() {
        assertThat(IpUtils.isPrivate("192.0.2.1")).isFalse();
    }

    @Test
    void documentationRange_198_51_100_isPublic() {
        assertThat(IpUtils.isPrivate("198.51.100.1")).isFalse();
    }

    @Test
    void invalidIp_returnsNotPrivate() {
        assertThat(IpUtils.isPrivate("not-an-ip")).isFalse();
    }

    @Test
    void nullIp_returnsNotPrivate() {
        assertThat(IpUtils.isPrivate(null)).isFalse();
    }

    @Test
    void validIpv4_isValid() {
        assertThat(IpUtils.isValidIpv4("203.0.113.5")).isTrue();
    }

    @Test
    void malformedIp_isNotValid() {
        assertThat(IpUtils.isValidIpv4("999.999.999.999")).isFalse();
    }
}
