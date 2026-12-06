package com.abhijeet.loganalyzer.config;

import com.abhijeet.loganalyzer.service.ThreatIntelService;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.context.annotation.Configuration;

/** Gauges that read state other beans keep. Counters and timers are recorded where things happen. */
@Configuration
public class MetricsConfig {

    public MetricsConfig(MeterRegistry metrics, ThreatIntelService threatIntel) {
        Gauge.builder("loganalyzer.threatintel.ranges", threatIntel,
                        t -> t.status().stream().mapToInt(ThreatIntelService.Status::ranges).sum())
                .description("Address ranges loaded from the threat-intelligence feeds")
                .register(metrics);
    }
}
