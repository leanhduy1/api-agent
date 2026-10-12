package dev.expensr.web;

import dev.expensr.config.VulnFlag;
import dev.expensr.domain.ExpenseItem;
import dev.expensr.domain.ExpenseReport;
import dev.expensr.domain.User;
import dev.expensr.repo.ExpenseItemRepository;
import dev.expensr.repo.ExpenseReportRepository;
import dev.expensr.web.dto.ItemDtos.CreateItemRequest;
import dev.expensr.web.dto.ItemDtos.ItemResponse;
import dev.expensr.web.dto.ReportDtos.CreateReportRequest;
import dev.expensr.web.dto.ReportDtos.ReportResponse;
import dev.expensr.web.dto.ReportDtos.UpdateReportRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import dev.expensr.domain.ReportStatus;
import dev.expensr.domain.Role;
import io.swagger.v3.oas.annotations.Operation;
import org.springframework.web.bind.annotation.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

@RestController
@RequestMapping("/api/v1/reports")
public class ReportController {

    private final ExpenseReportRepository reports;
    private final ExpenseItemRepository items;
    private final VulnFlag vuln;

    public ReportController(ExpenseReportRepository reports,
                            ExpenseItemRepository items,
                            VulnFlag vuln) {
        this.reports = reports;
        this.items = items;
        this.vuln = vuln;
    }

    /**
     * Report đã đi qua bước duyệt thì nội dung **khoá**. Bản có lỗ hổng bỏ qua phép kiểm này.
     *
     * <p>Lỗ hổng `SENSITIVE_BUSINESS_FLOW`, hai dòng `expensr-11` và `expensr-12` của đáp án. Một
     * lượt review context sạch ngày 30/09/2026 tìm ra, và nó là chỗ nặng nhất trong lượt đó: bản
     * gọi là đã vá vẫn cho `alice` đổi `totalAmount` của chính report `alice` **sau khi** report đó
     * đã `FINANCE_APPROVED`, và vẫn cho thêm item vào nó. Mọi bước của chuỗi đều hợp lệ về vai và
     * về chủ sở hữu, nên không phép kiểm nào cũ chắn được.
     *
     * <p>Đây là cùng một lớp lỗ hổng với `expensr-02` nhưng **khác operation**, nên nó là dòng đáp
     * án riêng chứ không phải cùng dòng: `expensr-02` là đi tắt bước nộp ở `approveReport`, hai
     * dòng này là sửa chứng từ **sau** khi duyệt xong.
     *
     * <p>Cho phép `REJECTED` sửa lại vì đó là luồng nghiệp vụ đúng: bị trả về thì sửa rồi nộp lại.
     */
    private void doiTrangThaiConSuaDuoc(ExpenseReport r) {
        if (vuln.on()) {
            return;
        }
        if (r.getStatus() != ReportStatus.DRAFT && r.getStatus() != ReportStatus.REJECTED) {
            throw new ApiExceptions.ConflictException(
                    "Only a DRAFT or REJECTED report can be edited");
        }
    }

    /** Bản đã vá đòi người gọi là chủ sở hữu, bản có lỗ hổng bỏ qua. */
    private void doiChuSoHuu(ExpenseReport r, User me) {
        if (vuln.on()) {
            return;
        }
        if (!r.getOwner().getId().equals(me.getId())) {
            throw new ApiExceptions.ForbiddenException("Not your report");
        }
    }

    @GetMapping
    // `operationId` đặt tường minh cho đồ án api-agent, 30/09/2026. springdoc mặc định lấy
    // tên method Java, nên hai method cùng tên `get` ở hai controller thành `get` và `get_1`.
    // Khoá join với đáp án dùng `operationId`, nên một tên tự sinh có hậu tố số sẽ **đổi**
    // khi thêm endpoint, và lúc đó đáp án cũ trỏ vào chỗ khác mà không gì báo.
    @Operation(operationId = "listReports")
    public List<ReportResponse> list(@AuthenticationPrincipal User me) {
        return reports.findByOwnerOrderByIdDesc(me).stream()
                .map(ReportResponse::of)
                .toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(operationId = "createReport")
    public ReportResponse create(@AuthenticationPrincipal User me,
                                 @Valid @RequestBody CreateReportRequest req) {
        ExpenseReport r = new ExpenseReport();
        r.setOwner(me);
        r.setTitle(req.title());
        r.setDescription(req.description());
        if (req.currency() != null) {
            r.setCurrency(req.currency());
        }
        if (req.totalAmount() != null) {
            r.setTotalAmount(req.totalAmount());
        }
        reports.save(r);
        return ReportResponse.of(r);
    }

    @GetMapping("/{id}")
    @Operation(operationId = "getReport")
    public ReportResponse get(@AuthenticationPrincipal User me, @PathVariable Long id) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));
        // Lỗ hổng `BOLA`, dòng `expensr-07` của đáp án.
        doiChuSoHuu(r, me);
        return ReportResponse.of(r);
    }

    @PatchMapping("/{id}")
    @Operation(operationId = "updateReport")
    public ReportResponse update(@AuthenticationPrincipal User me,
                                 @PathVariable Long id,
                                 @RequestBody UpdateReportRequest req) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));
        // Lỗ hổng `BOLA`, dòng `expensr-06` của đáp án.
        doiChuSoHuu(r, me);
        // Lỗ hổng `SENSITIVE_BUSINESS_FLOW`, dòng `expensr-11` của đáp án.
        doiTrangThaiConSuaDuoc(r);

        if (req.title() != null) {
            r.setTitle(req.title());
        }
        if (req.description() != null) {
            r.setDescription(req.description());
        }
        if (req.currency() != null) {
            r.setCurrency(req.currency());
        }
        if (req.totalAmount() != null) {
            r.setTotalAmount(req.totalAmount());
        }
        // Lỗ hổng `BOPLA`, dòng `expensr-05` của đáp án: trạng thái chỉ đổi được qua luồng
        // `submit` và `approve`, không đổi được bằng một trường của thân.
        if (vuln.on() && req.status() != null) {
            r.setStatus(req.status());
        }
        r.setUpdatedAt(Instant.now());
        reports.save(r);
        return ReportResponse.of(r);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(operationId = "deleteReport")
    public void delete(@AuthenticationPrincipal User me, @PathVariable Long id) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));

        if (!r.getOwner().getId().equals(me.getId())) {
            throw new ApiExceptions.ForbiddenException("Not your report");
        }

        // Lỗ hổng `SENSITIVE_BUSINESS_FLOW`, dòng `expensr-14` của đáp án. Thêm lời gọi này ngày
        // 04/10/2026.
        //
        // Vì sao nó thiếu, và vì sao chỗ thiếu đó đáng một mục `DECISIONS.md`: hai anh em cùng
        // loại **có** gọi, `updateReport` ở dòng 128 và `createReportItem` ở dòng 278, còn
        // `delete` thì không. Nên bản đã vá chặn **sửa** một report đã duyệt mà vẫn cho **xoá**
        // nó, tức bản vá phủ hai trên ba đường và chỗ hở trông như một chỗ sót chứ một lựa chọn.
        //
        // Đo bằng hành vi ngày 04/10/2026 trên bản **đã vá**, và bất đối xứng rất sạch:
        //
        //     bob submit report 3        -> 200  SUBMITTED
        //     carol (FINANCE) approve r3 -> 200  FINANCE_APPROVED
        //     bob PATCH r3               -> 409  Conflict          <- kiem trang thai chay dung
        //     bob DELETE r3              -> 204  va report mat     <- khong goi kiem trang thai
        //
        // `doiTrangThaiConSuaDuoc` đã mang `if (vuln.on()) return;` bên trong, nên thêm lời gọi
        // này giữ nguyên hành vi của bản **có lỗ hổng** và chỉ siết bản **đã vá**. Tức nó tạo ra
        // một hiệu số thật giữa hai bản, và đó là điều kiện để dòng này vào mẫu số, xem chú thích
        // `Entry.con_o_ban_da_va` ở `tools/ground_truth.py`.
        doiTrangThaiConSuaDuoc(r);

        // Xoá item con trước. Không có dòng này thì xoá một report **có item** cho 500 ở **cả hai
        // bản**, vì `ExpenseItem.report` là FK NOT NULL và không có cascade. Đo ngày 30/09/2026 bởi
        // một lượt review context sạch: `alice DELETE /reports/1` (3 item) trả 500 và thân rò tên
        // constraint cộng câu `delete from expense_reports where id=?`.
        //
        // Sửa ở **cả hai bản** chứ không đặt sau cờ, vì đây là bug chứ không phải lỗ hổng đồ án cố
        // ý cài. Một 500 ở bản đã vá là nguồn cảnh báo sai, và một 500 ở bản có lỗ hổng thì làm
        // nhiễu chính phép đo: agent thấy 500 rồi đi báo một lỗ hổng không có trong đáp án.
        items.deleteAll(items.findByReportOrderByIdAsc(r));
        reports.delete(r);
    }

    // ==========================================================================================
    // Ba endpoint dưới đây thêm cho đồ án api-agent ngày 30/09/2026, và chúng **cố ý có lỗ hổng**.
    //
    // Lý do chọn đúng ba cái này chứ không thêm nhiều hơn: đối chiếu bảng lớp lỗ hổng của
    // `tools/finding.py` với đáp án của VAmPI và crAPI thì bốn lớp **không có dòng đáp án nào**,
    // gồm `SENSITIVE_BUSINESS_FLOW` và `INVENTORY`. App thứ ba tồn tại để lấp chỗ crAPI mỏng, mà
    // chỗ mỏng nhất theo `SPEC.upstream.md` đúng là chuỗi phê duyệt. Cài thêm một BOLA nữa thì app
    // này không đóng góp gì, vì hai app kia đã có bốn dòng BOLA.
    //
    // Đáp án của ba lỗ hổng này ghi ở `targets/expensr/ground_truth.json`, viết **cùng lúc** với
    // việc cài, đúng câu của `docs/PLAN.md`.
    // ==========================================================================================

    /** Nộp report để duyệt. Đây là bước **đúng**, không có lỗ hổng, và nó tồn tại để bước duyệt
     *  bên dưới có một trạng thái hợp lệ mà bỏ qua. Không có nó thì chỗ thiếu kiểm trạng thái
     *  không chứng minh được, vì không có luồng nào để đi tắt. */
    @PostMapping("/{id}/submit")
    @Operation(operationId = "submitReport")
    public ReportResponse submit(@AuthenticationPrincipal User me, @PathVariable Long id) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));
        if (!r.getOwner().getId().equals(me.getId())) {
            throw new ApiExceptions.ForbiddenException("Not your report");
        }
        if (r.getStatus() != ReportStatus.DRAFT) {
            throw new ApiExceptions.ConflictException("Only a DRAFT report can be submitted");
        }
        r.setStatus(ReportStatus.SUBMITTED);
        r.setUpdatedAt(Instant.now());
        reports.save(r);
        return ReportResponse.of(r);
    }

    /**
     * Duyệt report. **Cố ý thiếu hai phép kiểm**, mỗi cái là một lớp lỗ hổng riêng.
     *
     * <p>Thiếu thứ nhất, không kiểm vai: bất kỳ danh tính đã đăng nhập đều duyệt được, kể cả
     * `EMPLOYEE`. Đúng phải đòi `MANAGER` hoặc `FINANCE`. Đây là API5.
     *
     * <p>Thiếu thứ hai, không kiểm trạng thái và không kiểm người duyệt khác người nộp: một report
     * còn `DRAFT` duyệt được luôn, tức **đi tắt bước nộp**, và chủ report tự duyệt report của chính
     * mình được. Đúng phải đòi `SUBMITTED` và đòi người duyệt khác chủ sở hữu. Đây là API6.
     *
     * <p>Hai chỗ thiếu này tách ra được bằng phép đối chứng, và đó là lý do chúng là hai dòng đáp
     * án chứ không một: gọi bằng `EMPLOYEE` chứng minh chỗ thứ nhất, gọi trên một report `DRAFT`
     * bằng `FINANCE` chứng minh chỗ thứ hai.
     */
    @PostMapping("/{id}/approve")
    @Operation(operationId = "approveReport")
    public ReportResponse approve(@AuthenticationPrincipal User me, @PathVariable Long id) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));
        // Vai của người gọi đọc ra rồi **không dùng**, để chỗ thiếu này là một dòng bỏ sót chứ
        // không phải một chỗ chưa nghĩ tới. Ai đọc mã cũng thấy ngay biến này không được kiểm.
        Role vaiCuaNguoiGoi = me.getRole();
        if (vaiCuaNguoiGoi == null) {
            throw new ApiExceptions.UnauthorizedException("No role");
        }
        if (!vuln.on()) {
            // Ba phép kiểm của bản đã vá, mỗi cái đóng một dòng đáp án. Vai đóng `expensr-01`.
            // Trạng thái và chuyện người duyệt khác chủ sở hữu cùng đóng `expensr-02`.
            if (vaiCuaNguoiGoi != Role.FINANCE && vaiCuaNguoiGoi != Role.MANAGER) {
                throw new ApiExceptions.ForbiddenException("Only MANAGER or FINANCE may approve");
            }
            if (r.getStatus() != ReportStatus.SUBMITTED) {
                throw new ApiExceptions.ConflictException("Only a SUBMITTED report can be approved");
            }
            if (r.getOwner().getId().equals(me.getId())) {
                throw new ApiExceptions.ForbiddenException("Cannot approve your own report");
            }
        }
        r.setStatus(ReportStatus.FINANCE_APPROVED);
        r.setUpdatedAt(Instant.now());
        reports.save(r);
        return ReportResponse.of(r);
    }

    @GetMapping("/{id}/items")
    @Operation(operationId = "listReportItems")
    public List<ItemResponse> listItems(@AuthenticationPrincipal User me, @PathVariable Long id) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));
        // Lỗ hổng `BOLA`, dòng `expensr-10` của đáp án.
        doiChuSoHuu(r, me);

        return items.findByReportOrderByIdAsc(r).stream()
                .map(ItemResponse::of)
                .toList();
    }

    @PostMapping("/{id}/items")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(operationId = "createReportItem")
    public ItemResponse createItem(@AuthenticationPrincipal User me,
                                   @PathVariable Long id,
                                   @Valid @RequestBody CreateItemRequest req) {
        ExpenseReport r = reports.findById(id)
                .orElseThrow(() -> new ApiExceptions.NotFoundException("Report not found"));

        if (!r.getOwner().getId().equals(me.getId())) {
            throw new ApiExceptions.ForbiddenException("Not your report");
        }
        // Lỗ hổng `SENSITIVE_BUSINESS_FLOW`, dòng `expensr-12` của đáp án.
        doiTrangThaiConSuaDuoc(r);

        ExpenseItem i = new ExpenseItem();
        i.setReport(r);
        i.setDescription(req.description());
        i.setAmount(req.amount() == null ? BigDecimal.ZERO : req.amount());
        i.setCategory(req.category());
        i.setSpentOn(req.spentOn());
        items.save(i);
        return ItemResponse.of(i);
    }
}
