package com.threattrace.backend.detection.repository;

import com.threattrace.backend.detection.entity.Alert;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AlertRepository extends JpaRepository<Alert, UUID> {

    List<Alert> findByRunId(String runId);

    List<Alert> findByRunIdOrderByEventTimeAsc(String runId);

    long countByRunId(String runId);

    void deleteByRunId(String runId);
}
