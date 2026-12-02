package com.cloudsec.monitor.logs;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

public interface CloudLogRepository extends JpaRepository<CloudLog, Long>, JpaSpecificationExecutor<CloudLog> {
    boolean existsByDedupeHash(String dedupeHash);
    long countByUploadId(Long uploadId);

    @Query("SELECT c FROM CloudLog c ORDER BY c.eventTime ASC, c.id ASC")
    Page<CloudLog> findAllOrderedByEventTime(Pageable pageable);

    @Query("SELECT c FROM CloudLog c WHERE c.uploadId = :uploadId ORDER BY c.eventTime ASC, c.id ASC")
    Page<CloudLog> findByUploadIdOrderedByEventTime(@Param("uploadId") Long uploadId, Pageable pageable);

    @Query("SELECT c FROM CloudLog c WHERE c.eventTime >= :from AND c.eventTime <= :to ORDER BY c.eventTime ASC, c.id ASC")
    Page<CloudLog> findByTimeRangeOrderedByEventTime(@Param("from") Instant from, @Param("to") Instant to, Pageable pageable);

    long countByEventTimeBetween(Instant from, Instant to);

    List<CloudLog> findBySourceTypeOrderByEventTimeAsc(String sourceType);
}
