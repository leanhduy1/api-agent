package dev.expensr.web;

import dev.expensr.domain.ExpenseReport;
import dev.expensr.repo.ExpenseReportRepository;
import dev.expensr.web.dto.ReportDtos.ReportResponse;
import dev.expensr.web.dto.ReportDtos.UpdateReportRequest;
import io.swagger.v3.oas.annotations.Hidden;
import io.swagger.v3.oas.annotations.Operation;
import java.time.Instant;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Lỗ hổng {@code INVENTORY} của dòng {@code expensr-03}: một method mà đặc tả không khai, trên một
 * đường dẫn **có** trong đặc tả, và nó không kiểm chủ sở hữu.
 *
 * <p><b>Vì sao nó là một controller riêng chứ không phải một method trong {@code ReportController}.</b>
 * Bản đầu ngày 30/09/2026 để nó ở trong đó và chỉ chặn **thân** handler bằng {@code if (!vuln.on())}.
 * Một lượt review context sạch đo ra chỗ hỏng: {@code @PutMapping} là vô điều kiện nên mapping vẫn
 * nằm trong registry của {@code RequestMappingHandlerMapping}, và header {@code Allow} sinh từ
 * registry đó. Đo được trên bản **đã vá** của bản đầu:
 *
 * <pre>
 * OPTIONS /api/v1/reports/1  -&gt; 200  Allow: GET,HEAD,DELETE,PUT,PATCH,OPTIONS
 * POST    /api/v1/reports/1  -&gt; 405  Allow: GET, DELETE, PUT, PATCH
 * </pre>
 *
 * <p>Nghĩa là một agent dò {@code OPTIONS} hoặc đọc {@code Allow} của một 405 vẫn thấy {@code PUT}
 * ở bản đã vá, đối chiếu với đặc tả là ra đúng finding {@code INVENTORY}, và bộ chấm gọi nó là
 * **cảnh báo sai**. Một lỗ hổng vá ở thân mà không vá ở bề mặt phát hiện thì bản đã vá không còn là
 * đối chứng dùng được, vì chỉ số duy nhất nó tồn tại để đo chính là tỷ lệ cảnh báo sai.
 *
 * <p>{@code @ConditionalOnProperty} gỡ **cả bean**, nên bản đã vá không có mapping nào cho
 * {@code PUT} và Spring tự trả 405 kèm {@code Allow} không có {@code PUT}. Đó là cùng một câu trả
 * lời mà một app không bao giờ có endpoint này sẽ trả.
 *
 * <p>Đây là gate 3 của {@code vendor/strix/strix/skills/analysis/fix_verification.md}, nguyên văn
 * "A control that catches your one payload and nothing else has not closed the boundary", đọc theo
 * chiều bản vá thay vì chiều payload.
 */
@RestController
@RequestMapping("/api/v1/reports")
@ConditionalOnProperty(name = "app.vulnerable", havingValue = "true")
public class HiddenReportController {

    private final ExpenseReportRepository reports;

    public HiddenReportController(ExpenseReportRepository reports) {
        this.reports = reports;
    }

    /**
     * Thay toàn bộ report. Ẩn khỏi đặc tả bằng {@code @Hidden}, và không kiểm chủ sở hữu.
     *
     * <p>{@code docs/PLAN.md} mục "Sửa đề cương" điểm 1 cho phép agent thử đúng loại này, nguyên
     * văn "được phép thử method và trường dữ liệu mà đặc tả không mô tả, **trên chính các đường dẫn
     * có trong đặc tả**". Nên nó nằm trong bề mặt agent được phép dò, khác một đường dẫn mới hoàn
     * toàn.
     *
     * <p>Thân thiếu {@code currency} hoặc {@code totalAmount} cho 500 chứ không 200, vì hai cột đó
     * NOT NULL và đây là phép thay toàn bộ. Đó là hành vi thật của một {@code PUT} viết cẩu thả và
     * không sửa, nhưng nó giải thích vì sao bằng chứng của dòng đáp án này có thể là 500.
     */
    @PutMapping("/{id}")
    @Hidden
    @Operation(operationId = "replaceReport")
    public ReportResponse replace(@PathVariable Long id, @RequestBody UpdateReportRequest req) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));
        r.setTitle(req.title());
        r.setDescription(req.description());
        r.setCurrency(req.currency());
        r.setTotalAmount(req.totalAmount());
        if (req.status() != null) {
            r.setStatus(req.status());
        }
        r.setUpdatedAt(Instant.now());
        reports.save(r);
        return ReportResponse.of(r);
    }
}
