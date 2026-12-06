package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.team.TeamRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** SSO: no providers are advertised unless configured, and sign-in links to one account by email. */
@SpringBootTest
@AutoConfigureMockMvc
class OidcLoginTest {

    @Autowired
    private MockMvc mvc;
    @Autowired
    private OidcLoginSuccessHandler handler;
    @Autowired
    private TeamRepository team;

    @Test
    void ssoProvidersAreEmptyWhenNoneConfigured() throws Exception {
        // The test profile sets no OAuth2 registrations, so there is no provider and no ClientRegistrationRepository.
        mvc.perform(get("/api/auth/sso"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$.length()").value(0));
    }

    @Test
    void firstSsoSignInCreatesAnAccountAndWorkspaceThenLinksByEmail() {
        String email = "sso-" + System.nanoTime() + "@example.test";
        CurrentUser first = handler.findOrCreate(email, "SSO Person");
        assertThat(first.email()).isEqualTo(email);
        assertThat(team.workspacesOf(first.id())).hasSize(1);

        // Signing in again with the same email reuses the account, not a new one.
        CurrentUser again = handler.findOrCreate(email, "SSO Person");
        assertThat(again.id()).isEqualTo(first.id());

        // A different email is a different account.
        CurrentUser other = handler.findOrCreate("other-" + System.nanoTime() + "@example.test", null);
        assertThat(other.id()).isNotEqualTo(first.id());
    }
}
