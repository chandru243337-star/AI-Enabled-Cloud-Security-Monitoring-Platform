package com.cloudsec.monitor.logs;

import org.springframework.data.jpa.repository.JpaRepository;

public interface LogUploadRepository extends JpaRepository<LogUpload, Long> {
    boolean existsBySha256(String sha256);
}
