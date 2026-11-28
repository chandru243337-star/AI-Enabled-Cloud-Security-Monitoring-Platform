package com.cloudsec.monitor.auth;

import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory login attempt tracker.
 * Tracks failures per (username + IP) key within a 15-minute window.
 * Resets on application restart (documented limitation per BUILD_SPEC S7.1).
 */
@Component
public class LoginAttemptTracker {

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
