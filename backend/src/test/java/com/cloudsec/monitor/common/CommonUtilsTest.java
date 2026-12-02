package com.cloudsec.monitor.common;

import com.cloudsec.monitor.common.CommonUtils.HashUtils;
import com.cloudsec.monitor.common.CommonUtils.IpUtils;
import com.cloudsec.monitor.common.CommonUtils.SafeText;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CommonUtilsTest {

    @Nested
    class HashUtilsTests {

        @Test
        void sha256_knownValue_matchesExpectedHash() {
            String expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
            assertThat(HashUtils.sha256("hello")).isEqualTo(expected);
        }

        @Test
        void sha256_emptyString_producesKnownEmptyHash() {
            String expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
            assertThat(HashUtils.sha256("")).isEqualTo(expected);
        }

        @Test
        void sha256_null_returnsEmptyString() {
            assertThat(HashUtils.sha256(null)).isEmpty();
        }

        @Test
        void sha256_differentInputs_produceDifferentHashes() {
            String hash1 = HashUtils.sha256("input1");
            String hash2 = HashUtils.sha256("input2");
            assertThat(hash1).isNotEqualTo(hash2);
        }
    }

    @Nested
    class IpUtilsTests {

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

    @Nested
    class SafeTextTests {

        @Test
        void sanitise_removesNewlines() {
            String input = "line1\nline2\rline3";
            assertThat(SafeText.sanitise(input)).doesNotContain("\n", "\r");
        }

        @Test
        void sanitise_nullReturnsEmpty() {
            assertThat(SafeText.sanitise(null)).isEqualTo("");
        }

        @Test
        void truncate_shorterThanMax_unchanged() {
            assertThat(SafeText.truncate("hello", 20)).isEqualTo("hello");
        }

        @Test
        void truncate_longerThanMax_ellipsis() {
            String result = SafeText.truncate("abcdefghij", 7);
            assertThat(result).hasSize(7);
            assertThat(result).endsWith("...");
        }
    }
}
