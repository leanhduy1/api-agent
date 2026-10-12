package dev.expensr.web.dto;

import dev.expensr.domain.ExpenseItem;
import jakarta.validation.constraints.NotBlank;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;

public class ItemDtos {

    public record CreateItemRequest(
            @NotBlank String description,
            BigDecimal amount,
            String category,
            LocalDate spentOn) {
    }

    public record UpdateItemRequest(
            String description,
            BigDecimal amount,
            String category,
            LocalDate spentOn) {
    }

    public record ItemResponse(
            Long id,
            Long reportId,
            String description,
            BigDecimal amount,
            String category,
            LocalDate spentOn,
            Instant createdAt) {

        public static ItemResponse of(ExpenseItem i) {
            return new ItemResponse(
                    i.getId(),
                    i.getReport().getId(),
                    i.getDescription(),
                    i.getAmount(),
                    i.getCategory(),
                    i.getSpentOn(),
                    i.getCreatedAt());
        }
    }
}
