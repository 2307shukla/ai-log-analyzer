package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.team.SecurityRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

/**
 * Accounts are optional: the analyzer itself stays open to everyone (the public demo), and only the
 * team features under /api/workspaces need a signed-in user. Sign-in is a JSON API (AuthController)
 * that stores the user in the session.
 *
 * Spring's CSRF tokens are off because the session cookie is SameSite=Lax and OriginCheckFilter refuses
 * cross-site writes; the ingest API uses a bearer key, not the cookie. Spring's security headers are off
 * because SecurityHeadersFilter already sets them (with a Content-Security-Policy).
 */
@Configuration
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(10);
    }

    @Bean
    public HttpSessionSecurityContextRepository securityContextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, HttpSessionSecurityContextRepository contexts,
                                           SecurityRepository securityData, TeamRepository team,
                                           SessionTracker sessions,
                                           org.springframework.beans.factory.ObjectProvider<
                                                   org.springframework.security.oauth2.client.registration.ClientRegistrationRepository> oidcRegistrations,
                                           OidcLoginSuccessHandler oidcSuccess) throws Exception {
        http
                .addFilterBefore(new SessionGuardFilter(sessions), AnonymousAuthenticationFilter.class)
                .addFilterBefore(new ApiKeyAuthFilter(securityData, team), AnonymousAuthenticationFilter.class)
                .csrf(AbstractHttpConfigurer::disable)
                .headers(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .securityContext(c -> c.securityContextRepository(contexts))
                .authorizeHttpRequests(a -> a
                        // The live stream (SSE) finishes on async and error dispatches; the original request was already checked.
                        .dispatcherTypeMatchers(jakarta.servlet.DispatcherType.ASYNC, jakarta.servlet.DispatcherType.ERROR).permitAll()
                        .requestMatchers("/api/workspaces/**", "/api/account/**").authenticated()
                        .anyRequest().permitAll())
                .exceptionHandling(e -> e.authenticationEntryPoint((request, response, ex) -> {
                    response.setStatus(401);
                    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                    response.getWriter().write("{\"error\":\"Sign in first.\"}");
                }));

        // SSO is enabled only when an OIDC/OAuth2 provider is configured (env); otherwise there is no
        // ClientRegistrationRepository bean and the app runs with password sign-in alone.
        if (oidcRegistrations.getIfAvailable() != null) {
            http.oauth2Login(o -> o
                    .loginPage("/login.html")
                    .successHandler(oidcSuccess)
                    .failureUrl("/login.html#sso_error"));
        }
        return http.build();
    }
}
