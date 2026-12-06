package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.team.SecurityRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CompletableFuture;

/**
 * Forgotten passwords: a single-use link, valid 30 minutes, sent by email. The token is never returned
 * by the API; only its SHA-256 is stored.
 */
@Service
public class PasswordResetService {

    private static final Logger log = LoggerFactory.getLogger(PasswordResetService.class);
    static final Duration VALID = Duration.ofMinutes(30);

    private final SecurityRepository security;
    private final TeamRepository team;
    private final PasswordEncoder passwords;
    private final ObjectProvider<JavaMailSender> mail;
    private final String mailHost;
    private final String mailFrom;
    private final String publicUrl;
    private final boolean logLink;

    public PasswordResetService(SecurityRepository security, TeamRepository team, PasswordEncoder passwords,
                                ObjectProvider<JavaMailSender> mail,
                                @Value("${spring.mail.host:}") String mailHost,
                                @Value("${notifications.email-from:}") String mailFrom,
                                @Value("${app.public-url:}") String publicUrl,
                                @Value("${app.password-reset.log-link:false}") boolean logLink) {
        this.security = security;
        this.team = team;
        this.passwords = passwords;
        this.mail = mail;
        this.mailHost = mailHost.trim();
        this.mailFrom = mailFrom.trim();
        // The link is built from configuration only, never from the request's Host header.
        this.publicUrl = publicUrl.trim().replaceAll("/+$", "");
        this.logLink = logLink;
    }

    public boolean available() {
        return logLink || (!mailHost.isEmpty() && !publicUrl.isEmpty() && mail.getIfAvailable() != null);
    }

    public void request(String email) {
        if (!available()) {
            return;
        }
        team.findUserByEmail(email).ifPresent(user -> {
            String token = createToken(user.id());
            String link = (publicUrl.isEmpty() ? "" : publicUrl) + "/login.html#reset=" + token;
            if (mailHost.isEmpty() || mail.getIfAvailable() == null) {
                log.warn("Password reset link (development only): {}", link);
                return;
            }
            SimpleMailMessage message = new SimpleMailMessage();
            if (!mailFrom.isEmpty()) {
                message.setFrom(mailFrom);
            }
            message.setTo(user.email());
            message.setSubject("Reset your AI Log Analyzer password");
            message.setText("Open this link within 30 minutes to choose a new password:\n\n" + link
                    + "\n\nIf you did not ask for this, ignore this email.");
            // Sent in the background so the answer takes the same time whether or not the account exists.
            CompletableFuture.runAsync(() -> {
                try {
                    mail.getObject().send(message);
                } catch (Exception e) {
                    log.warn("Password reset email failed: {}", e.getMessage());
                }
            });
        });
    }

    public String createToken(long userId) {
        String token = Tokens.random("", 32);
        security.createReset(userId, Tokens.sha256(token), Instant.now().plus(VALID));
        return token;
    }

    public void reset(String token, String newPassword) {
        long userId = security.consumeReset(Tokens.sha256(token == null ? "" : token.trim()))
                .orElseThrow(() -> ApiException.badRequest("That reset link is invalid or has expired."));
        security.setPassword(userId, passwords.encode(newPassword));
        security.deleteSessionsExcept(userId, null);
    }
}
