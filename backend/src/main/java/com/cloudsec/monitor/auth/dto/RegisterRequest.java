package com.cloudsec.monitor.auth.dto;

import jakarta.validation.constraints.*;

public record RegisterRequest(
    @NotBlank @Size(min = 3, max = 30) @Pattern(regexp = "[A-Za-z0-9_.\\-]+") String username,
    @NotBlank @Email String email,
    @NotBlank @Size(min = 10, max = 100)
    @Pattern(regexp = ".*[A-Za-z].*", message = "Password must contain at least one letter")
    @Pattern(regexp = ".*\\d.*", message = "Password must contain at least one digit")
    String password
) {}
