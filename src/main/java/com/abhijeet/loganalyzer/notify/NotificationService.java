package com.abhijeet.loganalyzer.notify;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.Severity;
import com.abhijeet.loganalyzer.team.ChannelRepository;
import com.abhijeet.loganalyzer.team.ChannelRepository.Channel;
import com.abhijeet.loganalyzer.team.ChannelRepository.Kind;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Sends a workspace's alerts to its channels: Slack and Microsoft Teams incoming webhooks, a generic
 * webhook signed with HMAC-SHA256, or email. Sending happens off the request thread, and one broken
 * channel never stops the others.
 */
@Service
public class NotificationService {

    private static final Logger log = LoggerFactory.getLogger(NotificationService.class);

    /** The same rule from the live stream alerts at most once per this period. */
    static final Duration STREAM_REPEAT = Duration.ofMinutes(30);
    static final int MAX_FINDINGS = 5;

    /** What happened, in a form every channel can render. */
    public record AlertEvent(long workspaceId, String workspaceName, String source, String fileName,
                             String riskLevel, int riskScore, List<Finding> findings) {
    }

    public record SendResult(boolean ok, String message) {
    }

    private final ChannelRepository channels;
    private final ObjectProvider<JavaMailSender> mail;
    private final String mailHost;
    private final String mailFrom;
    private final String publicUrl;
    private final MeterRegistry metrics;
    private final ObjectMapper json = new ObjectMapper();
    private final ExecutorService executor = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "alerts");
        t.setDaemon(true);
        return t;
    });
    private final Map<String, Instant> lastStreamAlert = new ConcurrentHashMap<>();
    private WebhookTransport transport = new WebhookTransport.Http();

    @Autowired
    public NotificationService(ChannelRepository channels, ObjectProvider<JavaMailSender> mail,
                               @Value("${spring.mail.host:}") String mailHost,
                               @Value("${notifications.email-from:}") String mailFrom,
                               @Value("${app.public-url:}") String publicUrl,
                               MeterRegistry metrics) {
        this.channels = channels;
        this.mail = mail;
        this.mailHost = mailHost == null ? "" : mailHost.trim();
        this.mailFrom = mailFrom == null ? "" : mailFrom.trim();
        this.publicUrl = publicUrl == null ? "" : publicUrl.trim().replaceAll("/+$", "");
        this.metrics = metrics;
    }

    /** Tests replace the HTTP transport to capture requests instead of sending them. */
    public void setTransport(WebhookTransport transport) {
        this.transport = transport;
    }

    public boolean emailAvailable() {
        return !mailHost.isEmpty() && mail.getIfAvailable() != null;
    }

    @PreDestroy
    void stop() {
        executor.shutdown();
    }

    // ------------------------------------------------------------------ dispatch

    /** Sends to every enabled channel whose minimum severity the event reaches. Returns immediately. */
    public void dispatch(AlertEvent event) {
        if (event.findings().isEmpty()) {
            return;
        }
        List<Channel> targets;
        try {
            targets = channels.list(event.workspaceId()).stream().filter(Channel::enabled).toList();
        } catch (Exception e) {
            log.warn("Could not load alert channels for workspace {}: {}", event.workspaceId(), e.getMessage());
            return;
        }
        for (Channel channel : targets) {
            List<Finding> relevant = relevant(event.findings(), channel.minSeverity());
            if (!relevant.isEmpty()) {
                AlertEvent filtered = new AlertEvent(event.workspaceId(), event.workspaceName(), event.source(),
                        event.fileName(), event.riskLevel(), event.riskScore(), relevant);
                executor.execute(() -> send(channel, filtered));
            }
        }
    }

    /**
     * Live-stream findings: the same rule alerts a workspace at most once per {@link #STREAM_REPEAT},
     * so a long brute-force attack does not send a message every few seconds.
     */
    public void dispatchStream(AlertEvent event) {
        Instant now = Instant.now();
        List<Finding> fresh = new ArrayList<>();
        for (Finding f : event.findings()) {
            String key = event.workspaceId() + "|" + f.rule();
            Instant last = lastStreamAlert.get(key);
            if (last == null || Duration.between(last, now).compareTo(STREAM_REPEAT) >= 0) {
                lastStreamAlert.put(key, now);
                fresh.add(f);
            }
        }
        if (lastStreamAlert.size() > 50_000) {
            lastStreamAlert.clear();
        }
        if (!fresh.isEmpty()) {
            dispatch(new AlertEvent(event.workspaceId(), event.workspaceName(), event.source(), event.fileName(),
                    event.riskLevel(), event.riskScore(), fresh));
        }
    }

    static List<Finding> relevant(List<Finding> findings, Severity minimum) {
        return findings.stream().filter(f -> f.severity().ordinal() <= minimum.ordinal()).limit(MAX_FINDINGS).toList();
    }

    /** Sends one event to one channel now, on the calling thread. */
    public SendResult send(Channel channel, AlertEvent event) {
        String outcome = "ok";
        try {
            switch (channel.kind()) {
                case SLACK -> post(channel, "application/json", slack(event), Map.of());
                case TEAMS -> post(channel, "application/json", teams(event), Map.of());
                case WEBHOOK -> {
                    String body = webhook(event);
                    String timestamp = String.valueOf(Instant.now().getEpochSecond());
                    post(channel, "application/json", body, Map.of(
                            "X-LogAnalyzer-Timestamp", timestamp,
                            "X-LogAnalyzer-Signature", "sha256=" + sign(channel.secret(), timestamp + "." + body)));
                }
                case EMAIL -> email(channel, event);
            }
            return new SendResult(true, "Sent.");
        } catch (Exception e) {
            outcome = "failed";
            log.warn("Alert to channel {} ({}) failed: {}", channel.id(), channel.kind(), e.getMessage());
            return new SendResult(false, "Sending failed: " + friendly(e));
        } finally {
            metrics.counter("loganalyzer.notifications", "channel", channel.kind().name().toLowerCase(Locale.ROOT),
                    "outcome", outcome).increment();
        }
    }

    private void post(Channel channel, String type, String body, Map<String, String> headers) throws Exception {
        int status = transport.post(URI.create(channel.target()), type, body, headers);
        if (status < 200 || status >= 300) {
            throw new IllegalStateException("the receiver answered HTTP " + status);
        }
    }

    private void email(Channel channel, AlertEvent event) {
        JavaMailSender sender = mail.getIfAvailable();
        if (mailHost.isEmpty() || sender == null) {
            throw new IllegalStateException("email is not set up on this server (SMTP_HOST)");
        }
        SimpleMailMessage message = new SimpleMailMessage();
        if (!mailFrom.isEmpty()) {
            message.setFrom(mailFrom);
        }
        message.setTo(channel.target());
        message.setSubject("[" + event.riskLevel() + "] " + headline(event));
        message.setText(plainText(event));
        sender.send(message);
    }

    private static String friendly(Exception e) {
        String m = e.getMessage();
        if (e instanceof java.net.http.HttpTimeoutException) {
            return "the receiver did not answer in time.";
        }
        if (e instanceof java.net.UnknownHostException) {
            return "the host name could not be found.";
        }
        return m == null ? e.getClass().getSimpleName() : (m.length() > 200 ? m.substring(0, 200) : m);
    }

    // ------------------------------------------------------------------ payloads

    static String headline(AlertEvent e) {
        int n = e.findings().size();
        return n + (n == 1 ? " finding" : " findings") + " in " + e.workspaceName() + " (" + e.source() + ": " + e.fileName() + ")";
    }

    String link() {
        return publicUrl.isEmpty() ? "" : publicUrl + "/workspace.html";
    }

    String slack(AlertEvent e) throws Exception {
        StringBuilder text = new StringBuilder();
        text.append(":rotating_light: *").append(slackEscape(headline(e))).append("*\n")
                .append("Risk: *").append(e.riskLevel()).append("* (").append(e.riskScore()).append("/100)\n");
        for (Finding f : e.findings()) {
            text.append("• *").append(f.severity()).append("* ").append(slackEscape(f.title()));
            if (f.mitre() != null) {
                text.append(" — ").append(slackEscape(f.mitre()));
            }
            text.append(" (").append(f.count()).append(" events)\n");
        }
        if (!link().isEmpty()) {
            text.append("<").append(link()).append("|Open the workspace>");
        }
        return json.writeValueAsString(Map.of("text", text.toString()));
    }

    /** Adaptive card for a Teams "Workflows" incoming webhook. */
    String teams(AlertEvent e) throws Exception {
        List<Object> body = new ArrayList<>();
        body.add(Map.of("type", "TextBlock", "size", "Medium", "weight", "Bolder", "wrap", true, "text", headline(e)));
        body.add(Map.of("type", "TextBlock", "wrap", true, "text", "Risk: " + e.riskLevel() + " (" + e.riskScore() + "/100)"));
        List<Object> facts = new ArrayList<>();
        for (Finding f : e.findings()) {
            facts.add(Map.of("title", f.severity().name(), "value", f.title() + (f.mitre() == null ? "" : " — " + f.mitre())
                    + " (" + f.count() + " events)"));
        }
        body.add(Map.of("type", "FactSet", "facts", facts));
        Map<String, Object> card = new LinkedHashMap<>();
        card.put("$schema", "http://adaptivecards.io/schemas/adaptive-card.json");
        card.put("type", "AdaptiveCard");
        card.put("version", "1.4");
        card.put("body", body);
        if (!link().isEmpty()) {
            card.put("actions", List.of(Map.of("type", "Action.OpenUrl", "title", "Open the workspace", "url", link())));
        }
        return json.writeValueAsString(Map.of("type", "message", "attachments",
                List.of(Map.of("contentType", "application/vnd.microsoft.card.adaptive", "content", card))));
    }

    String webhook(AlertEvent e) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("event", "findings");
        body.put("workspaceId", e.workspaceId());
        body.put("workspace", e.workspaceName());
        body.put("source", e.source());
        body.put("file", e.fileName());
        body.put("riskLevel", e.riskLevel());
        body.put("riskScore", e.riskScore());
        body.put("findings", e.findings());
        body.put("sentAt", Instant.now().toString());
        if (!link().isEmpty()) {
            body.put("link", link());
        }
        return json.writeValueAsString(body);
    }

    String plainText(AlertEvent e) {
        StringBuilder text = new StringBuilder(headline(e)).append("\n\nRisk: ").append(e.riskLevel())
                .append(" (").append(e.riskScore()).append("/100)\n\n");
        for (Finding f : e.findings()) {
            text.append("- [").append(f.severity()).append("] ").append(f.title());
            if (f.mitre() != null) {
                text.append(" (").append(f.mitre()).append(")");
            }
            text.append(": ").append(f.description()).append("\n  Fix: ").append(f.recommendation()).append("\n");
        }
        if (!link().isEmpty()) {
            text.append("\n").append(link()).append("\n");
        }
        return text.toString();
    }

    private static String slackEscape(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    public static String sign(String secret, String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static String newSecret() {
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        return "whsec_" + HexFormat.of().formatHex(bytes);
    }

    // ---------------------------------------------------------------- validation

    /** Checks a new channel's target. Returns a message for the user, or null when it is fine. */
    public String problem(Kind kind, String target) {
        if (target == null || target.isBlank() || target.length() > 500) {
            return "Enter the " + (kind == Kind.EMAIL ? "email address" : "webhook URL") + " (up to 500 characters).";
        }
        String t = target.trim();
        if (kind == Kind.EMAIL) {
            if (!t.matches("^[^@\\s]{1,64}@[^@\\s]+\\.[^@\\s]{2,}$")) {
                return "Enter a valid email address.";
            }
            return emailAvailable() ? null : "Email is not set up on this server. Set SMTP_HOST (and SMTP_FROM) first.";
        }
        URI uri;
        try {
            uri = URI.create(t);
        } catch (IllegalArgumentException e) {
            return "That is not a valid URL.";
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null) {
            return "The webhook URL must start with https:// and have a host name.";
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        return switch (kind) {
            case SLACK -> host.equals("hooks.slack.com") ? null
                    : "A Slack incoming-webhook URL starts with https://hooks.slack.com/.";
            case TEAMS -> host.endsWith(".webhook.office.com") || host.endsWith(".logic.azure.com")
                    || host.endsWith(".powerplatform.com") || host.endsWith(".powerautomate.com") ? null
                    : "Use the URL of a Teams \"Workflows\" (Power Automate) or incoming webhook.";
            case WEBHOOK -> host.equals("localhost") || host.endsWith(".local") || host.endsWith(".internal")
                    || (com.abhijeet.loganalyzer.service.IpClassifier.isLiteral(host)
                    && !com.abhijeet.loganalyzer.service.IpClassifier.PUBLIC.equals(
                    com.abhijeet.loganalyzer.service.IpClassifier.classify(host)))
                    ? "Webhooks can only go to public internet addresses." : null;
            case EMAIL -> null;
        };
    }
}
