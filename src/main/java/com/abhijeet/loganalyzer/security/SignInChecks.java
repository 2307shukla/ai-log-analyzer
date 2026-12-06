package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.team.SecurityRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** The second sign-in step: a code from an authenticator app, or one of the single-use recovery codes. */
@Service
public class SignInChecks {

    private final SecurityRepository repository;

    public SignInChecks(SecurityRepository repository) {
        this.repository = repository;
    }

    /** True when the code is right and has not been used before; it is used up by this call. */
    public boolean secondFactor(long userId, String code) {
        SecurityRepository.Security s = repository.security(userId);
        String c = code == null ? "" : code.trim();
        long step = Totp.verify(s.totpSecret(), c, Instant.now().getEpochSecond(), s.totpLastStep());
        if (step >= 0) {
            return repository.useStep(userId, step);
        }
        if (s.recoveryCodes() == null || c.length() < 8 || c.length() > 40) {
            return false;
        }
        List<String> left = new ArrayList<>(List.of(s.recoveryCodes().split(",")));
        return left.remove(Tokens.sha256(c.toLowerCase(Locale.ROOT)))
                && repository.replaceRecoveryCodes(userId, s.recoveryCodes(), String.join(",", left));
    }
}
