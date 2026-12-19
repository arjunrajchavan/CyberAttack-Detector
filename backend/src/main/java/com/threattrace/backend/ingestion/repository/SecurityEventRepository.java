package com.threattrace.backend.ingestion.repository;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, UUID> {

    long countByRunId(String runId);

    void deleteByRunId(String runId);

    Page<SecurityEvent> findByRunId(String runId, Pageable pageable);

    Page<SecurityEvent> findByRunIdAndSourceType(String runId, String sourceType, Pageable pageable);

    Page<SecurityEvent> findBySourceType(String sourceType, Pageable pageable);

    List<SecurityEvent> findByRunId(String runId, Sort sort);

    List<SecurityEvent> findByRunIdAndSourceType(String runId, String sourceType, Sort sort);

    List<SecurityEvent> findBySourceType(String sourceType, Sort sort);
}
