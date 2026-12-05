package com.abhijeet.loganalyzer;

import com.abhijeet.loganalyzer.notify.NotificationService;
import com.abhijeet.loganalyzer.notify.WebhookTransport;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Accounts, workspaces and roles, rules, indicators, alert channels and the live stream, end to end. */
@SpringBootTest
@AutoConfigureMockMvc
class TeamIntegrationTest {

    private static final AtomicInteger CLIENT = new AtomicInteger();
    private static final String PASSWORD = "correct horse battery";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private NotificationService notifications;

    private final ObjectMapper json = new ObjectMapper();
    private final List<Map<String, Object>> sent = new CopyOnWriteArrayList<>();

    record Account(MockHttpSession session, String email, long workspace, long userId) {
    }

    @BeforeEach
    void captureWebhooks() {
        notifications.setTransport((URI url, String type, String body, Map<String, String> headers) -> {
            sent.add(Map.of("url", url.toString(), "body", body, "headers", headers));
            return 200;
        });
    }

    @AfterEach
    void restoreTransport() {
        notifications.setTransport(new WebhookTransport.Http());
    }

    // ---------------------------------------------------------------- helpers

    /** Each call looks like a different client, so the sign-in rate limit never trips. */
    private MockHttpServletRequestBuilder client(MockHttpServletRequestBuilder b) {
        return b.header("X-Forwarded-For", "198.51.100." + (CLIENT.incrementAndGet() % 250));
    }

    private JsonNode body(ResultActions r) throws Exception {
        return json.readTree(r.andReturn().getResponse().getContentAsString());
    }

    private ResultActions send(MockHttpSession s, MockHttpServletRequestBuilder b, Object payload) throws Exception {
        b.session(s);
        if (payload != null) {
            b.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(payload));
        }
        return mvc.perform(client(b));
    }

    private Account register(String name) throws Exception {
        String email = name.toLowerCase() + "-" + System.nanoTime() + "@example.com";
        MockHttpSession s = new MockHttpSession();
        JsonNode me = body(send(s, post("/api/auth/register"), Map.of("email", email, "password", PASSWORD, "name", name))
                .andExpect(status().isCreated()));
        return new Account(s, email, me.path("currentWorkspace").asLong(), me.path("user").path("id").asLong());
    }

    private void upload(MockHttpSession s, String content) throws Exception {
        mvc.perform(client(multipart("/api/logs/upload")
                        .file(new MockMultipartFile("file", "app.log", "text/plain", content.getBytes())).session(s)))
                .andExpect(status().isOk());
    }

    // ------------------------------------------------------------------ tests

    @Test
    void registerSignsInAndCreatesAWorkspace() throws Exception {
        Account a = register("Alice");
        assertThat(a.workspace()).isPositive();
        send(a.session(), get("/api/auth/me"), null)
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.workspaces[0].role").value("owner"));

        send(new MockHttpSession(), post("/api/auth/login"), Map.of("email", a.email(), "password", "wrong password!!"))
                .andExpect(status().isUnauthorized());
        MockHttpSession again = new MockHttpSession();
        send(again, post("/api/auth/login"), Map.of("email", a.email(), "password", PASSWORD)).andExpect(status().isOk());
        send(again, get("/api/workspaces"), null).andExpect(jsonPath("$[0].id").value(a.workspace()));

        send(new MockHttpSession(), post("/api/auth/register"), Map.of("email", a.email(), "password", PASSWORD))
                .andExpect(status().isConflict());
        send(new MockHttpSession(), post("/api/auth/register"), Map.of("email", "x" + System.nanoTime() + "@example.com", "password", "short"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void workspacesNeedSignInAndHideFromNonMembers() throws Exception {
        mvc.perform(get("/api/workspaces")).andExpect(status().isUnauthorized());
        Account a = register("Owner");
        Account stranger = register("Stranger");
        send(stranger.session(), get("/api/workspaces/" + a.workspace()), null).andExpect(status().isNotFound());
        send(stranger.session(), get("/api/workspaces/" + a.workspace() + "/rules"), null).andExpect(status().isNotFound());
    }

    @Test
    void rolesLimitWhatMembersCanDo() throws Exception {
        Account owner = register("Owner");
        Account viewer = register("Viewer");
        String ws = "/api/workspaces/" + owner.workspace();
        send(owner.session(), post(ws + "/members"), Map.of("email", viewer.email(), "role", "viewer"))
                .andExpect(status().isCreated());

        // A viewer can look but not change.
        send(viewer.session(), get(ws), null).andExpect(jsonPath("$.role").value("viewer"));
        send(viewer.session(), post(ws + "/rules"), rule("x", "raw", "contains", "evil"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Your role (viewer) can't do this; it needs analyst or higher."));
        send(viewer.session(), get(ws + "/audit"), null).andExpect(status().isForbidden());

        // Promoted to analyst, they can write rules but not manage members.
        send(owner.session(), put(ws + "/members/" + viewer.userId()), Map.of("role", "analyst")).andExpect(status().isOk());
        send(viewer.session(), post(ws + "/rules"), rule("x", "raw", "contains", "evil")).andExpect(status().isCreated());
        send(viewer.session(), post(ws + "/members"), Map.of("email", owner.email(), "role", "viewer"))
                .andExpect(status().isForbidden());

        // An admin cannot make owners; the last owner cannot step down or leave.
        send(owner.session(), put(ws + "/members/" + viewer.userId()), Map.of("role", "admin")).andExpect(status().isOk());
        send(viewer.session(), put(ws + "/members/" + viewer.userId()), Map.of("role", "owner")).andExpect(status().isForbidden());
        send(owner.session(), put(ws + "/members/" + owner.userId()), Map.of("role", "admin")).andExpect(status().isBadRequest());
        send(owner.session(), delete(ws + "/members/" + owner.userId()), null).andExpect(status().isBadRequest());

        JsonNode audit = body(send(owner.session(), get(ws + "/audit"), null).andExpect(status().isOk()));
        assertThat(audit.toString()).contains("member.add", "member.role", "rule.create");
    }

    @Test
    void customRulesAreVersionedTestableAndApplied() throws Exception {
        Account a = register("Rules");
        String ws = "/api/workspaces/" + a.workspace();
        upload(a.session(), "2026-11-12T08:00:00Z INFO payment ok\n2026-11-12T08:00:01Z WARN evil-marker seen\n"
                + "2026-11-12T08:00:02Z WARN evil-marker seen again\n");

        send(a.session(), post(ws + "/rules"), rule("bad", "raw", "regex", "(a+)+$")).andExpect(status().isCreated());
        send(a.session(), post(ws + "/rules"), rule("broken", "raw", "regex", "([")).andExpect(status().isBadRequest());

        JsonNode test = body(send(a.session(), post(ws + "/rules/test"), rule("Marker", "raw", "contains", "evil-marker"))
                .andExpect(status().isOk()));
        assertThat(test.path("matched").asInt()).isEqualTo(2);
        assertThat(test.path("fires").asBoolean()).isTrue();

        JsonNode created = body(send(a.session(), post(ws + "/rules"), rule("Marker", "raw", "contains", "evil-marker"))
                .andExpect(status().isCreated()));
        long id = created.path("id").asLong();
        send(a.session(), put(ws + "/rules/" + id), rule("Marker v2", "raw", "contains", "never-there"))
                .andExpect(jsonPath("$.version").value(2));
        send(a.session(), get(ws + "/rules/" + id + "/versions"), null).andExpect(jsonPath("$.length()").value(2));
        send(a.session(), post(ws + "/rules/" + id + "/versions/1/restore"), null)
                .andExpect(jsonPath("$.version").value(3))
                .andExpect(jsonPath("$.value").value("evil-marker"));

        // The workspace rule now fires in the ordinary analyzer summary.
        JsonNode summary = body(send(a.session(), get("/api/logs/summary"), null));
        assertThat(summary.path("summary").path("findings").toString()).contains("CUSTOM_" + id);
        // ...but not for an anonymous visitor.
        assertThat(body(mvc.perform(get("/api/logs/summary"))).toString()).doesNotContain("CUSTOM_" + id);

        // The upload was recorded in the workspace history.
        send(a.session(), get(ws + "/runs"), null).andExpect(jsonPath("$[0].fileName").value("app.log"));
    }

    @Test
    void indicatorsMatchTheLog() throws Exception {
        Account a = register("Intel");
        String ws = "/api/workspaces/" + a.workspace();
        JsonNode r = body(send(a.session(), post(ws + "/iocs/bulk"),
                Map.of("kind", "ip", "text", "198.51.100.77 # botnet\n192.0.2.200\nnot-an-ip\n198.51.100.77")));
        assertThat(r.path("added").asInt()).isEqualTo(2);
        assertThat(r.path("duplicates").asInt()).isEqualTo(1);
        assertThat(r.path("rejected").toString()).contains("not-an-ip");

        upload(a.session(), "198.51.100.77 - - [12/Nov/2026:08:09:03 +0000] \"GET / HTTP/1.1\" 200 512 \"-\" \"curl/8\"\n");
        JsonNode intel = body(send(a.session(), get("/api/logs/threat-intel"), null));
        assertThat(intel.path("report").path("iocMatches").toString()).contains("198.51.100.77", "botnet");
        JsonNode summary = body(send(a.session(), get("/api/logs/summary"), null));
        assertThat(summary.toString()).contains("IOC_MATCH");
    }

    @Test
    void alertChannelsValidateSignAndReceiveFindings() throws Exception {
        Account a = register("Alerts");
        String ws = "/api/workspaces/" + a.workspace();
        send(a.session(), post(ws + "/channels"), Map.of("kind", "slack", "target", "https://evil.example.com/hook"))
                .andExpect(status().isBadRequest());
        send(a.session(), post(ws + "/channels"), Map.of("kind", "webhook", "target", "http://example.com/hook"))
                .andExpect(status().isBadRequest());
        send(a.session(), post(ws + "/channels"), Map.of("kind", "webhook", "target", "https://127.0.0.1/hook"))
                .andExpect(status().isBadRequest());

        JsonNode ch = body(send(a.session(), post(ws + "/channels"),
                Map.of("kind", "webhook", "target", "https://hooks.example.com/secret-path", "minSeverity", "low"))
                .andExpect(status().isCreated()));
        String secret = ch.path("secret").asText();
        assertThat(secret).startsWith("whsec_");
        assertThat(ch.path("target").asText()).doesNotContain("secret-path");

        send(a.session(), post(ws + "/channels/" + ch.path("id").asLong() + "/test"), null).andExpect(jsonPath("$.ok").value(true));
        assertThat(sent).hasSize(1);
        @SuppressWarnings("unchecked")
        Map<String, String> headers = (Map<String, String>) sent.get(0).get("headers");
        String expected = "sha256=" + NotificationService.sign(secret, headers.get("X-LogAnalyzer-Timestamp") + "." + sent.get(0).get("body"));
        assertThat(headers.get("X-LogAnalyzer-Signature")).isEqualTo(expected);

        // Loading a sample with findings sends them, off the request thread.
        sent.clear();
        send(a.session(), post("/api/logs/samples/apache"), null).andExpect(status().isOk());
        for (int i = 0; i < 50 && sent.isEmpty(); i++) {
            Thread.sleep(100);
        }
        assertThat(sent).isNotEmpty();
        assertThat(sent.get(0).get("body").toString()).contains("\"event\":\"findings\"");
    }

    @Test
    void streamingNeedsAKeyAndCanBeSnapshotted() throws Exception {
        Account a = register("Stream");
        String ws = "/api/workspaces/" + a.workspace();
        mvc.perform(post("/api/ingest").contentType(MediaType.TEXT_PLAIN).content("hello"))
                .andExpect(status().isUnauthorized());
        String key = body(send(a.session(), post(ws + "/ingest-key"), null).andExpect(status().isCreated())).path("key").asText();
        assertThat(key).startsWith("lak_");

        String lines = "Nov 12 08:00:01 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n".repeat(6);
        mvc.perform(post("/api/ingest").header("Authorization", "Bearer " + key).contentType(MediaType.TEXT_PLAIN).content(lines))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.accepted").value(6));
        mvc.perform(post("/api/ingest").header("Authorization", "Bearer " + key).contentType(MediaType.APPLICATION_JSON)
                        .content("[\"Nov 12 08:00:02 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\"]"))
                .andExpect(jsonPath("$.accepted").value(1));

        send(a.session(), post(ws + "/stream/snapshot"), null)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.loaded").value(7));
        send(a.session(), get("/api/logs/summary"), null).andExpect(jsonPath("$.file").value("live-stream.log"));

        send(a.session(), delete(ws + "/ingest-key"), null).andExpect(status().isNoContent());
        mvc.perform(post("/api/ingest").header("Authorization", "Bearer " + key).contentType(MediaType.TEXT_PLAIN).content("x"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void insightEndpointsWorkWithoutAnAccount() throws Exception {
        MockHttpSession s = new MockHttpSession();
        mvc.perform(client(post("/api/logs/samples/apache").session(s))).andExpect(status().isOk());
        mvc.perform(get("/api/logs/mitre").session(s)).andExpect(jsonPath("$.heatmap.observed").isNumber());
        mvc.perform(get("/api/logs/attack-timeline").session(s)).andExpect(jsonPath("$.timeline.actors").isArray());
        mvc.perform(get("/api/logs/threat-intel").session(s)).andExpect(jsonPath("$.report.feedMatches").isArray());
        mvc.perform(get("/api/threat-intel/status")).andExpect(jsonPath("$.feeds").isArray());
    }

    @Test
    void crossSiteWritesAndHiddenMetricsAreRefused() throws Exception {
        mvc.perform(post("/api/auth/logout").header("Sec-Fetch-Site", "cross-site")).andExpect(status().isForbidden());
        mvc.perform(post("/api/auth/logout").header("Origin", "https://evil.example").header("Host", "localhost"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/actuator/prometheus")).andExpect(status().isNotFound());
    }

    private static Map<String, Object> rule(String name, String field, String operator, String value) {
        return Map.of("name", name, "severity", "high", "field", field, "operator", operator, "value", value,
                "threshold", 2, "mitre", "T1190 Exploit Public-Facing Application");
    }
}
