package com.abhijeet.loganalyzer.team;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;

/**
 * Applies each workspace's retention policy once a day: old analyses are archived, then deleted, and
 * the audit trail and sign-in history are trimmed. Login history is kept for a fixed 180 days.
 */
@Service
public class RetentionJob {

    private static final Logger log = LoggerFactory.getLogger(RetentionJob.class);
    static final int LOGIN_HISTORY_DAYS = 180;

    private final SettingsRepository settings;
    private final SecurityRepository security;

    public RetentionJob(SettingsRepository settings, SecurityRepository security) {
        this.settings = settings;
        this.security = security;
    }

    @Scheduled(initialDelayString = "${retention.initial-delay-minutes:10}", fixedDelay = 24 * 60,
            timeUnit = java.util.concurrent.TimeUnit.MINUTES)
    public void run() {
        Instant now = Instant.now();
        int archived = 0;
        int deleted = 0;
        for (SettingsRepository.WorkspacePolicy p : settings.policies()) {
            try {
                if (p.archiveDays() > 0) {
                    archived += settings.archiveRuns(p.id(), now.minus(Duration.ofDays(p.archiveDays())));
                }
                Instant cutoff = now.minus(Duration.ofDays(p.retentionDays()));
                deleted += settings.deleteRuns(p.id(), cutoff);
                settings.deleteAudit(p.id(), cutoff);
            } catch (Exception e) {
                log.warn("Retention for workspace {} failed: {}", p.id(), e.getMessage());
            }
        }
        int logins = security.deleteLoginsBefore(now.minus(Duration.ofDays(LOGIN_HISTORY_DAYS)));
        log.info("Retention: archived {} runs, deleted {} runs and {} old sign-in records", archived, deleted, logins);
    }
}
