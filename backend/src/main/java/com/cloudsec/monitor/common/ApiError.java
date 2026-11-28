package com.cloudsec.monitor.common;

import java.time.Instant;
import java.util.List;

public record ApiError(
        Instant timestamp,
        int status,
        String error,
        String message,
        String path,
        List<FieldErrorDetail> fieldErrors
) {
    public static ApiError of(int status, String error, String message, String path) {
        return new ApiError(Instant.now(), status, error, message, path, List.of());
    }

    public static ApiError of(int status, String error, String message, String path, List<FieldErrorDetail> fieldErrors) {
        return new ApiError(Instant.now(), status, error, message, path, fieldErrors != null ? fieldErrors : List.of());
    }

    public record FieldErrorDetail(String field, String message) {}
}
