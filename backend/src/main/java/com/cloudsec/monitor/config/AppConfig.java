package com.cloudsec.monitor.config;

import com.cloudsec.monitor.auth.UserEntity;
import com.cloudsec.monitor.auth.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.time.Instant;
import java.util.List;

@Configuration
@EnableConfigurationProperties(AppConfig.AppProperties.class)
public class AppConfig implements WebMvcConfigurer {

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/**")
                .addResourceLocations("classpath:/static/");
    }

    @ConfigurationProperties(prefix = "app")
    public record AppProperties(
            String name,
            String version,
            Upload upload,
            Detection detection,
            Alerts alerts,
            Response response,
            Bootstrap bootstrap,
            Llm llm,
            Aws aws
    ) {
        public record Upload(long maxBytes, int maxRecords) {}
        public record Detection(boolean autoRunAfterUpload) {}
        public record Alerts(String minSeverity) {}
        public record Response(boolean safeTestMode) {}
        public record Bootstrap(Admin admin) {
            public record Admin(String username, String email, String password) {}
        }
        public record Llm(String provider, String apiKey, String model, String baseUrl) {}
        public record Aws(boolean enabled, String region, String profile) {}
    }

    @Service
    public static class AppUserDetailsService implements UserDetailsService {

        private final UserRepository userRepository;

        public AppUserDetailsService(UserRepository userRepository) {
            this.userRepository = userRepository;
        }

        @Override
        public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
            UserEntity entity = userRepository.findByUsername(username)
                    .orElseThrow(() -> new UsernameNotFoundException("User not found: " + username));

            return new User(
                    entity.getUsername(),
                    entity.getPasswordHash(),
                    entity.isEnabled(),
                    true, true, true,
                    List.of(new SimpleGrantedAuthority("ROLE_" + entity.getRole()))
            );
        }
    }

    @Component
    public static class DataSeeder implements ApplicationRunner {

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
}
