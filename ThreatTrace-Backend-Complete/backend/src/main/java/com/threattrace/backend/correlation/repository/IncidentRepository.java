package com.threattrace.backend.correlation.repository;

import com.threattrace.backend.correlation.entity.Incident;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface IncidentRepository extends JpaRepository<Incident, UUID> {

    List<Incident> findByRunIdOrderByRiskScoreDesc(String runId);

    List<Incident> findAllByOrderByRiskScoreDesc();

    long countByRunId(String runId);

    void deleteByRunId(String runId);
}
