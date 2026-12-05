package com.abhijeet.loganalyzer.config;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DatabaseUrlPostProcessorTest {

    @Test
    void neonStyleUrlBecomesJdbcSettings() {
        Map<String, Object> p = DatabaseUrlPostProcessor.convert(
                "postgresql://app_user:p%40ss@ep-cool-1.eu-central-1.aws.neon.tech/logs?sslmode=require");
        assertThat(p).containsEntry("spring.datasource.url",
                        "jdbc:postgresql://ep-cool-1.eu-central-1.aws.neon.tech:5432/logs?sslmode=require")
                .containsEntry("spring.datasource.username", "app_user")
                .containsEntry("spring.datasource.password", "p@ss");
    }

    @Test
    void jdbcUrlsPassThroughAndOthersAreIgnored() {
        assertThat(DatabaseUrlPostProcessor.convert("jdbc:postgresql://h/db")).containsEntry("spring.datasource.url", "jdbc:postgresql://h/db");
        assertThat(DatabaseUrlPostProcessor.convert("mysql://h/db")).isEmpty();
        assertThat(DatabaseUrlPostProcessor.convert("postgres://h:6543/db"))
                .containsEntry("spring.datasource.url", "jdbc:postgresql://h:6543/db")
                .doesNotContainKey("spring.datasource.username");
    }
}
