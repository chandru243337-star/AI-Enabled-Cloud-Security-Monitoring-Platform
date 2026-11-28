package com.cloudsec.monitor.config;

import com.cloudsec.monitor.auth.UserEntity;
import com.cloudsec.monitor.auth.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Component
public class DataSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AppProperties appProperties;

    public DataSeeder(UserRepository userRepository,
                      PasswordEncoder passwordEncoder,
                      AppProperties appProperties) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.appProperties = appProperties;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        seedBootstrapAdmin();
    }

    private void seedBootstrapAdmin() {
        boolean adminExists = userRepository.findAll().stream()
            .anyMatch(u -> "ADMIN".equals(u.getRole()));
        if (adminExists) {
            return;
        }

        AppProperties.Bootstrap.Admin adminCfg = appProperties.bootstrap().admin();
        if (adminCfg.username() == null || adminCfg.username().isBlank()
                || adminCfg.password() == null || adminCfg.password().isBlank()) {
            log.info("No ADMIN user found and APP_BOOTSTRAP_ADMIN_* env vars are not set. " +
                     "Set them in .env to create the initial admin account.");
            return;
        }

        UserEntity admin = new UserEntity();
        admin.setUsername(adminCfg.username());
        admin.setEmail(adminCfg.email());
        admin.setPasswordHash(passwordEncoder.encode(adminCfg.password()));
        admin.setRole("ADMIN");
        admin.setEnabled(true);
        admin.setCreatedAt(Instant.now());
        userRepository.save(admin);
        log.info("Bootstrap ADMIN account created for username: {}", adminCfg.username());
    }
}
