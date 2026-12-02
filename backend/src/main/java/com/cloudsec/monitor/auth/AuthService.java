package com.cloudsec.monitor.auth;

import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.auth.AuthController.RegisterRequest;
import com.cloudsec.monitor.auth.AuthController.UserResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       AuditService auditService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
    }

    @Transactional
    public UserResponse register(RegisterRequest req) {
        if (userRepository.existsByUsername(req.username())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Username is already taken");
        }
        if (userRepository.existsByEmail(req.email())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Email is already registered");
        }

        UserEntity user = new UserEntity();
        user.setUsername(req.username());
        user.setEmail(req.email().toLowerCase());
        user.setPasswordHash(passwordEncoder.encode(req.password()));
        user.setRole("USER");
        user.setEnabled(true);
        user.setCreatedAt(Instant.now());
        userRepository.save(user);

        auditService.record(req.username(), "REGISTER", "user", user.getId(), "New user registered");
        return toResponse(user);
    }

    @Transactional
    public void recordSuccessfulLogin(String username) {
        userRepository.findByUsername(username).ifPresent(user -> {
            user.setLastLoginAt(Instant.now());
            userRepository.save(user);
        });
        auditService.record(username, "LOGIN_SUCCESS", null);
    }

    public void recordFailedLogin(String username) {
        auditService.record(username, "LOGIN_FAILURE", "Failed login attempt");
    }

    public void recordLogout(String username) {
        auditService.record(username, "LOGOUT", null);
    }

    public UserResponse toResponse(UserEntity user) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRole(),
                user.isEnabled(),
                user.getCreatedAt(),
                user.getLastLoginAt()
        );
    }

    /**
     * In-memory login attempt tracker.
     * Tracks failures per (username + IP) key within a 15-minute window.
     */
    @Component
    public static class LoginAttemptTracker {

        private static final int MAX_FAILURES = 5;
        private static final long WINDOW_SECONDS = 15 * 60;

        record AttemptRecord(int count, Instant windowStart) {}

        private final Map<String, AttemptRecord> attempts = new ConcurrentHashMap<>();

        private String key(String username, String ip) {
            return username.toLowerCase() + "|" + (ip != null ? ip : "unknown");
        }

        public void recordFailure(String username, String ip) {
            String k = key(username, ip);
            attempts.compute(k, (ignored, existing) -> {
                if (existing == null || isExpired(existing)) {
                    return new AttemptRecord(1, Instant.now());
                }
                return new AttemptRecord(existing.count() + 1, existing.windowStart());
            });
        }

        public void clearAttempts(String username, String ip) {
            attempts.remove(key(username, ip));
        }

        public boolean isBlocked(String username, String ip) {
            AttemptRecord rec = attempts.get(key(username, ip));
            if (rec == null || isExpired(rec)) {
                return false;
            }
            return rec.count() >= MAX_FAILURES;
        }

        public long retryAfterSeconds(String username, String ip) {
            AttemptRecord rec = attempts.get(key(username, ip));
            if (rec == null) return 0;
            long elapsed = Instant.now().getEpochSecond() - rec.windowStart().getEpochSecond();
            return Math.max(0, WINDOW_SECONDS - elapsed);
        }

        private boolean isExpired(AttemptRecord rec) {
            long elapsed = Instant.now().getEpochSecond() - rec.windowStart().getEpochSecond();
            return elapsed >= WINDOW_SECONDS;
        }
    }
}
