package com.cloudsec.monitor.auth.dto;

import java.time.Instant;

public record UserResponse(
    Long id,
    String username,
    String email,
    String role,
    boolean enabled,
    Instant createdAt,
    Instant lastLoginAt
) {}
