package dev.expensr.repo;

import dev.expensr.domain.ExpenseItem;
import dev.expensr.domain.ExpenseReport;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface ExpenseItemRepository extends JpaRepository<ExpenseItem, Long> {
    List<ExpenseItem> findByReportOrderByIdAsc(ExpenseReport report);
}
