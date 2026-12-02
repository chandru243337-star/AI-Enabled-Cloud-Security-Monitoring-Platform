package com.cloudsec.monitor.auth;

import com.cloudsec.monitor.auth.AuthService.LoginAttemptTracker;
import com.cloudsec.monitor.common.GlobalExceptionHandler.ApiError;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    public record LoginRequest(
            @NotBlank String username,
            @NotBlank String password
    ) {}

    public record RegisterRequest(
            @NotBlank @Size(min = 3, max = 30) @Pattern(regexp = "[A-Za-z0-9_.\\-]+") String username,
            @NotBlank @Email String email,
            @NotBlank @Size(min = 10, max = 100)
            @Pattern(regexp = ".*[A-Za-z].*", message = "Password must contain at least one letter")
            @Pattern(regexp = ".*\\d.*", message = "Password must contain at least one digit")
            String password
    ) {}

    public record UserResponse(
            Long id,
            String username,
            String email,
            String role,
            boolean enabled,
            Instant createdAt,
            Instant lastLoginAt
    ) {}

    private final AuthService authService;
    private final AuthenticationManager authenticationManager;
    private final LoginAttemptTracker lockout;
    private final UserRepository userRepository;

    public AuthController(AuthService authService,
                          AuthenticationManager authenticationManager,
                          LoginAttemptTracker lockout,
                          UserRepository userRepository) {
        this.authService = authService;
        this.authenticationManager = authenticationManager;
        this.lockout = lockout;
        this.userRepository = userRepository;
    }

    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest req) {
        UserResponse created = authService.register(req);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest req,
                                   HttpServletRequest request,
                                   HttpServletResponse response) {
        String ip = request.getRemoteAddr();

        if (lockout.isBlocked(req.username(), ip)) {
            long retryAfter = lockout.retryAfterSeconds(req.username(), ip);
            response.setHeader("Retry-After", String.valueOf(retryAfter));
            return ResponseEntity.status(429)
                    .body(ApiError.of(429, "Too Many Requests",
                            "Account temporarily locked due to too many failed attempts. Try again in " + retryAfter + " seconds.",
                            "/api/auth/login"));
        }

        try {
            Authentication auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(req.username(), req.password())
            );

            HttpSession oldSession = request.getSession(false);
            if (oldSession != null) {
                oldSession.invalidate();
            }
            HttpSession newSession = request.getSession(true);

            SecurityContext ctx = SecurityContextHolder.createEmptyContext();
            ctx.setAuthentication(auth);
            SecurityContextHolder.setContext(ctx);
            newSession.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, ctx);

            lockout.clearAttempts(req.username(), ip);
            authService.recordSuccessfulLogin(req.username());

            UserEntity user = userRepository.findByUsername(req.username()).orElseThrow();
            return ResponseEntity.ok(authService.toResponse(user));

        } catch (BadCredentialsException | DisabledException ex) {
            lockout.recordFailure(req.username(), ip);
            authService.recordFailedLogin(req.username());
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(ApiError.of(401, "Unauthorized", "Invalid credentials", "/api/auth/login"));
        }
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request) {
        Principal principal = request.getUserPrincipal();
        if (principal != null) {
            authService.recordLogout(principal.getName());
        }
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/me")
    public ResponseEntity<UserResponse> me(Principal principal) {
        if (principal == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        return userRepository.findByUsername(principal.getName())
                .map(u -> ResponseEntity.ok(authService.toResponse(u)))
                .orElse(ResponseEntity.status(HttpStatus.UNAUTHORIZED).build());
    }

    @GetMapping("/csrf")
    public ResponseEntity<Map<String, String>> csrf(HttpServletRequest request) {
        CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (token == null) {
            return ResponseEntity.ok(Map.of("headerName", "X-XSRF-TOKEN", "token", ""));
        }
        token.getToken();
        return ResponseEntity.ok(Map.of("headerName", token.getHeaderName(), "token", token.getToken()));
    }
}
