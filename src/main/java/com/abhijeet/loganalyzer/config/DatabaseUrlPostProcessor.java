package com.abhijeet.loganalyzer.config;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Turns a {@code DATABASE_URL} such as {@code postgresql://user:pass@host:5432/db?sslmode=require}
 * (the form Neon, Render and Heroku hand out) into Spring's JDBC settings. Without it the
 * in-memory H2 database from application.properties is used.
 */
public class DatabaseUrlPostProcessor implements EnvironmentPostProcessor {

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment env, SpringApplication application) {
        // OpenTelemetry: only set the exporter endpoint when one is given. An empty
        // management.otlp.tracing.endpoint still creates the exporter, which then fails at startup.
        String otlp = env.getProperty("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT");
        if (otlp != null && !otlp.isBlank()) {
            env.getPropertySources().addFirst(new MapPropertySource("otlpEndpoint",
                    Map.of("management.otlp.tracing.endpoint", otlp.trim())));
        }
        String url = env.getProperty("DATABASE_URL");
        if (url == null || url.isBlank()) {
            return;
        }
        Map<String, Object> props = convert(url.trim());
        if (!props.isEmpty()) {
            env.getPropertySources().addFirst(new MapPropertySource("databaseUrl", props));
        }
    }

    static Map<String, Object> convert(String url) {
        Map<String, Object> props = new LinkedHashMap<>();
        if (url.startsWith("jdbc:")) {
            props.put("spring.datasource.url", url);
            return props;
        }
        if (!url.startsWith("postgres://") && !url.startsWith("postgresql://")) {
            return props;
        }
        URI uri = URI.create(url.replaceFirst("^postgres(ql)?://", "http://"));
        int port = uri.getPort() > 0 ? uri.getPort() : 5432;
        StringBuilder jdbc = new StringBuilder("jdbc:postgresql://")
                .append(uri.getHost()).append(':').append(port).append(uri.getRawPath());
        if (uri.getRawQuery() != null) {
            jdbc.append('?').append(uri.getRawQuery());
        }
        props.put("spring.datasource.url", jdbc.toString());
        String info = uri.getRawUserInfo();
        if (info != null) {
            int colon = info.indexOf(':');
            props.put("spring.datasource.username", decode(colon < 0 ? info : info.substring(0, colon)));
            props.put("spring.datasource.password", colon < 0 ? "" : decode(info.substring(colon + 1)));
        }
        return props;
    }

    private static String decode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
