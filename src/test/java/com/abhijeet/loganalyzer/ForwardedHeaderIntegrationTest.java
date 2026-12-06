package com.abhijeet.loganalyzer;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** The rate limit must key on the address the proxy appended, not on whatever the client claims. */
@SpringBootTest
@AutoConfigureMockMvc
class ForwardedHeaderIntegrationTest {

    @Autowired
    private MockMvc mvc;

    @Test
    void forgingTheFirstForwardedEntryDoesNotEscapeTheSignInLimit() throws Exception {
        int limited = 0;
        for (int i = 0; i < 25; i++) {
            int status = mvc.perform(post("/api/auth/login").header("X-Forwarded-For", "192.0.2." + i + ", 198.51.100.251")
                            .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"a@example.com\",\"password\":\"x\"}"))
                    .andReturn().getResponse().getStatus();
            if (status == 429) {
                limited++;
            }
        }
        assertThat(limited).isGreaterThan(0);
    }
}
