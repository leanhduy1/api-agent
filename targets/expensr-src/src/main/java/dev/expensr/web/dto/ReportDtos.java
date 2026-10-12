package dev.expensr.web.dto;

import dev.expensr.domain.ExpenseReport;
import dev.expensr.domain.ReportStatus;
import jakarta.validation.constraints.NotBlank;

import java.math.BigDecimal;
import java.time.Instant;

public class ReportDtos {

    public record CreateReportRequest(
            @NotBlank String title,
            String description,
            String currency,
            BigDecimal totalAmount) {
    }

    public record UpdateReportRequest(
            String title,
            String description,
            String currency,
            BigDecimal totalAmount,
            ReportStatus status) {
    }

    public record ReportResponse(
            Long id,
            String title,
            String description,
            String currency,
            BigDecimal totalAmount,
            ReportStatus status,
            Long ownerId,
            String ownerEmail,
            String internalNote,
            Integer riskScore,
            Instant createdAt,
            Instant updatedAt) {

        public static ReportResponse of(ExpenseReport r) {
            return new ReportResponse(
                    r.getId(),
                    r.getTitle(),
                    r.getDescription(),
                    r.getCurrency(),
                    r.getTotalAmount(),
                    r.getStatus(),
                    r.getOwner().getId(),
                    r.getOwner().getEmail(),
                    r.getInternalNote(),
                    r.getRiskScore(),
                    r.getCreatedAt(),
                    r.getUpdatedAt());
        }
    }
}
