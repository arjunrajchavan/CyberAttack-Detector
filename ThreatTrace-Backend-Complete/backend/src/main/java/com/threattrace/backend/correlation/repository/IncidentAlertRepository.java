package com.threattrace.backend.correlation.repository;

import com.threattrace.backend.correlation.entity.IncidentAlert;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface IncidentAlertRepository extends JpaRepository<IncidentAlert, Long> {

    List<IncidentAlert> findByIncidentId(UUID incidentId);

    List<IncidentAlert> findByRunId(String runId);

    void deleteByRunId(String runId);
}
