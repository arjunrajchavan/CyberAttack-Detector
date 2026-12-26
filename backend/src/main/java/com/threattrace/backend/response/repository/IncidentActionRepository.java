package com.threattrace.backend.response.repository;

import com.threattrace.backend.response.entity.IncidentAction;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface IncidentActionRepository extends JpaRepository<IncidentAction, UUID> {

    List<IncidentAction> findByIncidentIdOrderByPositionAsc(UUID incidentId);

    void deleteByRunId(String runId);
}
