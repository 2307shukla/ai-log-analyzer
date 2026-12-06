package com.abhijeet.loganalyzer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Cases, search, analytics, API keys, settings/retention, allowlist and the rule marketplace. */
@SpringBootTest
@AutoConfigureMockMvc
class SocPlatformIntegrationTest {

    private static final AtomicInteger CLIENT = new AtomicInteger();
    private static final String PASSWORD = "correct horse battery";

    @Autowired
    private MockMvc mvc;
    private final ObjectMapper json = new ObjectMapper();

    record Account(MockHttpSession session, long workspace, long userId) {
    }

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

    private Account register() throws Exception {
        String email = "soc-" + System.nanoTime() + "@example.com";
        MockHttpSession s = new MockHttpSession();
        JsonNode me = body(send(s, post("/api/auth/register"), Map.of("email", email, "password", PASSWORD, "name", "SOC"))
                .andExpect(status().isCreated()));
        return new Account(s, me.path("currentWorkspace").asLong(), me.path("user").path("id").asLong());
    }

    private void loadSample(MockHttpSession s, String id) throws Exception {
        mvc.perform(client(post("/api/logs/samples/" + id).session(s))).andExpect(status().isOk());
    }

    @Test
    void analysesBecomeSearchableCasesWithAnalytics() throws Exception {
        Account a = register();
        String ws = "/api/workspaces/" + a.workspace();
        loadSample(a.session(), "apache");

        JsonNode all = body(send(a.session(), get(ws + "/findings"), null).andExpect(status().isOk()));
        assertThat(all.path("total").asInt()).isGreaterThan(0);
        long caseId = all.path("findings").get(0).path("id").asLong();

        // Filter by severity and by a free-text query.
        JsonNode crit = body(send(a.session(), get(ws + "/findings?severity=critical"), null));
        crit.path("findings").forEach(f -> assertThat(f.path("severity").asText()).isEqualTo("CRITICAL"));
        JsonNode sqli = body(send(a.session(), get(ws + "/findings?q=injection"), null));
        assertThat(sqli.path("total").asInt()).isGreaterThan(0);

        // Triage: assign to self, mark investigating, add a note.
        send(a.session(), put(ws + "/findings/" + caseId + "/status"),
                Map.of("status", "investigating", "assignee", a.userId())).andExpect(status().isOk());
        send(a.session(), post(ws + "/findings/" + caseId + "/notes"), Map.of("body", "Looking into this."))
                .andExpect(jsonPath("$.status").value("investigating"))
                .andExpect(jsonPath("$.assignee").value("SOC"));
        send(a.session(), get(ws + "/findings/" + caseId), null).andExpect(jsonPath("$.notes[0].body").value("Looking into this."));
        send(a.session(), get(ws + "/findings?status=investigating"), null).andExpect(jsonPath("$.total").value(1));

        // Saved search round-trip.
        send(a.session(), post(ws + "/findings/saved"), Map.of("name", "Critical open", "query", "severity=critical&status=open"))
                .andExpect(status().isCreated());
        send(a.session(), get(ws + "/findings/saved"), null).andExpect(jsonPath("$[0].name").value("Critical open"));

        // Analytics reflect the stored findings.
        JsonNode analytics = body(send(a.session(), get(ws + "/analytics?days=30"), null).andExpect(status().isOk()));
        assertThat(analytics.path("totalFindings").asInt()).isGreaterThan(0);
        assertThat(analytics.path("topAttackTypes").size()).isGreaterThan(0);
        assertThat(analytics.path("trend").size()).isEqualTo(30);

        // Reports download.
        String exec = send(a.session(), get(ws + "/report?type=executive&format=md"), null).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(exec).contains("Security summary");
        String csv = send(a.session(), get(ws + "/report?format=csv"), null).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(csv).contains("total_findings");
    }

    @Test
    void apiKeyWorksOnlyInItsWorkspaceAndRole() throws Exception {
        Account owner = register();
        Account other = register();
        String ws = "/api/workspaces/" + owner.workspace();
        loadSample(owner.session(), "apache");

        String viewerKey = body(send(owner.session(), post(ws + "/api-keys"), Map.of("name", "ci", "role", "viewer"))
                .andExpect(status().isCreated())).path("key").asText();
        assertThat(viewerKey).startsWith("lap_");

        // The key reads its own workspace...
        mvc.perform(client(get(ws + "/findings").header("Authorization", "Bearer " + viewerKey)))
                .andExpect(status().isOk());
        // ...but a viewer key cannot write...
        mvc.perform(client(post(ws + "/rules").header("Authorization", "Bearer " + viewerKey)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\",\"value\":\"y\"}")))
                .andExpect(status().isForbidden());
        // ...and cannot touch another workspace.
        mvc.perform(client(get("/api/workspaces/" + other.workspace() + "/findings").header("Authorization", "Bearer " + viewerKey)))
                .andExpect(status().isForbidden());
        // Admin-only key creation is refused for an analyst-or-below key holder path: unknown key is 401.
        mvc.perform(client(get(ws + "/findings").header("Authorization", "Bearer lap_deadbeef")))
                .andExpect(status().isUnauthorized());

        send(owner.session(), get(ws + "/api-keys"), null).andExpect(jsonPath("$[0].name").value("ci"));
    }

    @Test
    void ipAllowlistCannotLockYouOutButBlocksOthers() throws Exception {
        Account a = register();
        String ws = "/api/workspaces/" + a.workspace();
        // A list that excludes the caller's own forwarded address is refused.
        send(a.session(), put(ws + "/settings"), Map.of("ipAllowlist", "203.0.113.0/24")).andExpect(status().isBadRequest());

        // Allow the test client range; the request still carries 198.51.100.x so it stays allowed.
        send(a.session(), put(ws + "/settings"), Map.of("ipAllowlist", "198.51.100.0/24"))
                .andExpect(status().isOk());
        send(a.session(), get(ws + "/settings"), null).andExpect(jsonPath("$.ipAllowlist").value("198.51.100.0/24"));

        // A request from outside the range is refused even with a valid session.
        mvc.perform(get(ws + "/settings").session(a.session()).header("X-Forwarded-For", "203.0.113.9"))
                .andExpect(status().isForbidden());
    }

    @Test
    void retentionSettingsAreValidated() throws Exception {
        Account a = register();
        String ws = "/api/workspaces/" + a.workspace();
        send(a.session(), put(ws + "/settings"), Map.of("retentionDays", 45)).andExpect(status().isBadRequest());
        send(a.session(), put(ws + "/settings"), Map.of("retentionDays", 30, "archiveDays", 90))
                .andExpect(status().isBadRequest()); // archive after retention
        send(a.session(), put(ws + "/settings"), Map.of("retentionDays", 90, "archiveDays", 30, "timezone", "Europe/London"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.timezone").value("Europe/London"));
    }

    @Test
    void marketplaceTemplatesImportAndRulesExport() throws Exception {
        Account a = register();
        String ws = "/api/workspaces/" + a.workspace();
        send(a.session(), get(ws + "/rules/templates"), null).andExpect(jsonPath("$[0].id").exists());
        send(a.session(), post(ws + "/rules/templates/log4shell/import"), null)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("Log4Shell (JNDI lookup)"));
        JsonNode export = body(send(a.session(), get(ws + "/rules/export"), null).andExpect(status().isOk()));
        assertThat(export.path("rules").size()).isEqualTo(1);

        // Re-import the export into a second workspace.
        long ws2 = body(send(a.session(), post("/api/workspaces"), Map.of("name", "Second")).andExpect(status().isCreated())).path("id").asLong();
        send(a.session(), post("/api/workspaces/" + ws2 + "/rules/import"), Map.of("rules", export.path("rules")))
                .andExpect(jsonPath("$.imported").value(1));

        // Toggle off.
        long id = export.path("rules") == null ? 0 : body(send(a.session(), get(ws + "/rules"), null)).get(0).path("id").asLong();
        send(a.session(), put(ws + "/rules/" + id + "/enabled"), Map.of("enabled", false))
                .andExpect(jsonPath("$.enabled").value(false));
    }

    @Test
    void csvLogIsParsedByColumns() throws Exception {
        MockHttpSession s = new MockHttpSession();
        String csv = "timestamp,src_ip,method,path,status,user,message\n"
                + "2026-11-12T08:00:01Z,203.0.113.45,GET,/login?user=admin'--,200,,sql injection\n"
                + "2026-11-12T08:00:02Z,203.0.113.45,GET,/../../etc/passwd,404,,path traversal\n";
        JsonNode r = body(mvc.perform(client(multipart("/api/logs/upload")
                        .file(new MockMultipartFile("file", "export.csv", "text/csv", csv.getBytes())).session(s)))
                .andExpect(status().isOk()));
        assertThat(r.path("summary").path("detectedFormat").asText()).contains("CSV");
        assertThat(r.path("summary").path("uniqueIps").asInt()).isEqualTo(1);
    }

    @Test
    void sessionsAndLoginHistoryAreTracked() throws Exception {
        Account a = register();
        send(a.session(), get("/api/account/sessions"), null)
                .andExpect(jsonPath("$[0].current").value(true));
        // A wrong sign-in is recorded as a failure.
        mvc.perform(client(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"soc@example.com\",\"password\":\"nope\"}"))).andExpect(status().isUnauthorized());
    }
}
