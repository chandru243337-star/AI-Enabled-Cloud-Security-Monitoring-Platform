package com.cloudsec.monitor.common;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class HashUtilsTest {

    @Test
    void sha256_knownValue_matchesExpectedHash() {
        // SHA-256 of "hello"
        String expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assertThat(HashUtils.sha256("hello")).isEqualTo(expected);
    }

    @Test
    void sha256_emptyString_producesKnownEmptyHash() {
        // SHA-256 of ""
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
