package com.abhijeet.loganalyzer.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Unit tests for the TOTP generator, the IP allowlist and the CSV helpers' trickier parts. */
class TotpAndAllowlistTest {

    @Test
    void totpMatchesTheRfc6238ReferenceVector() {
        // RFC 6238 appendix B uses the ASCII secret "12345678901234567890" (SHA-1). In Base32 that is:
        String secret = com.abhijeet.loganalyzer.security.Totp.base32("12345678901234567890".getBytes());
        // At Unix time 59, step = 1, the reference 8-digit code ends in 94287082; our 6 digits are the last 6.
        assertThat(com.abhijeet.loganalyzer.security.Totp.code(secret, 59 / 30)).isEqualTo("287082");
    }

    @Test
    void totpAcceptsDriftButRejectsReplay() {
        String secret = com.abhijeet.loganalyzer.security.Totp.newSecret();
        long now = 1_000_000_000L;
        long step = com.abhijeet.loganalyzer.security.Totp.step(now);
        String code = com.abhijeet.loganalyzer.security.Totp.code(secret, step);
        assertThat(com.abhijeet.loganalyzer.security.Totp.verify(secret, code, now, 0)).isEqualTo(step);
        // A code from one step ago is still accepted (clock drift)...
        String prev = com.abhijeet.loganalyzer.security.Totp.code(secret, step - 1);
        assertThat(com.abhijeet.loganalyzer.security.Totp.verify(secret, prev, now, 0)).isEqualTo(step - 1);
        // ...but not once that step has been used.
        assertThat(com.abhijeet.loganalyzer.security.Totp.verify(secret, prev, now, step - 1)).isEqualTo(-1);
        assertThat(com.abhijeet.loganalyzer.security.Totp.verify(secret, "000000", now, 0)).isEqualTo(-1);
    }

    @Test
    void allowlistAllowsEveryoneWhenEmptyAndMatchesRanges() {
        assertThat(IpAllowlist.allows("", "203.0.113.9")).isTrue();
        assertThat(IpAllowlist.allows(null, "203.0.113.9")).isTrue();
        assertThat(IpAllowlist.allows("203.0.113.0/24", "203.0.113.9")).isTrue();
        assertThat(IpAllowlist.allows("203.0.113.0/24", "203.0.114.9")).isFalse();
        assertThat(IpAllowlist.allows("198.51.100.7", "198.51.100.7")).isTrue();
        assertThat(IpAllowlist.allows("198.51.100.7", "198.51.100.8")).isFalse();
    }

    @Test
    void allowlistRejectsRubbishAndTooBroadRanges() {
        assertThat(IpAllowlist.normalise("203.0.113.0/24\n198.51.100.7")).containsExactly("203.0.113.0/24", "198.51.100.7");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> IpAllowlist.normalise("not-an-ip"));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> IpAllowlist.normalise("10.0.0.0/4"));
    }
}
