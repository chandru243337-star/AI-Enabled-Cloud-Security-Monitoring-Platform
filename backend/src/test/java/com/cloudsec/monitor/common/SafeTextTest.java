package com.cloudsec.monitor.common;

import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;

class SafeTextTest {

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
