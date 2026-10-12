package dev.expensr.config;

import java.util.Map;
import org.springframework.boot.web.error.ErrorAttributeOptions;
import org.springframework.boot.web.servlet.error.DefaultErrorAttributes;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.WebRequest;

/**
 * Bản đã vá **không** trả thông báo lỗi của Spring cho client.
 *
 * <p>Lỗ hổng {@code MISCONFIGURATION}, dòng {@code expensr-13} của đáp án. Thêm ngày 30/09/2026 sau
 * khi một lượt review context sạch đo được mức rò, mà bản đáp án trước chỉ ghi "chưa đo":
 *
 * <ul>
 *   <li>{@code PATCH /api/v1/reports/{id}} với {@code currency} quá dài, bằng token của **chính chủ
 *       report**, trả 500 và thân mang nguyên câu {@code update expense_reports set created_at=?,
 *       currency=?, description=?, internal_note=?, owner_id=?, risk_score=?, ...}, tức khai luôn
 *       hai cột {@code internal_note} và {@code risk_score} mà đáp án đang giữ làm vùng chưa chấm
 *   <li>{@code PATCH /api/v1/items/{id}} với {@code category} 300 ký tự trả 500 và rò
 *       {@code update expense_items set ...}
 *   <li>{@code PATCH /api/v1/me} với {@code role} không hợp lệ trả 400 và liệt **đủ** giá trị enum
 * </ul>
 *
 * <p>Vì sao nó phải nằm sau cờ thay vì để nguyên: hai đường đầu chạm được ở bản đã vá, vì chúng đi
 * trên tài nguyên **của chính người gọi** nên không phép kiểm quyền nào chắn. Nghĩa là một agent
 * chạy trên bản đã vá vẫn thấy SQL và tên cột, vẫn báo một finding đúng, và bộ chấm gọi nó là cảnh
 * báo sai vì không có dòng đáp án nào để join. Chỉ số duy nhất mà bản đã vá tồn tại để đo chính là
 * tỷ lệ cảnh báo sai, nên một chỗ rò không vá được ở đó làm hỏng đúng thứ nó cần đo.
 *
 * <p>Vì sao làm bằng một bean thay vì một biến môi trường thứ hai:
 * {@code server.error.include-message} nhận {@code always}, {@code never}, {@code on_param}, không
 * nhận boolean, nên nó không map thẳng từ {@code VULNERABLE} được. Một biến thứ hai nghĩa là dựng
 * bản đã vá mà quên biến đó thì được một bản nửa vá, và đó là đúng loại bẫy mà một lượt review cùng
 * ngày đã bắt ở chỗ {@code PUBLIC_BASE_URL}. Một cờ, một nguồn sự thật.
 *
 * <p>Đã tra Strix: {@code vendor/strix/strix/skills/misconfiguration.md} không có, kho skill của nó
 * dạy **tìm** chỗ rò thông báo lỗi chứ không dạy dựng lab, và Strix không có app mục tiêu nào. Nên
 * phần này không chép gì, xem mục {@code [ĐỀ XUẤT]} ngày 30/09/2026 trong {@code DECISIONS.md}.
 */
@Component
public class ErrorAttributesTheoCo extends DefaultErrorAttributes {

    private final VulnFlag vuln;

    public ErrorAttributesTheoCo(VulnFlag vuln) {
        this.vuln = vuln;
    }

    @Override
    public Map<String, Object> getErrorAttributes(WebRequest request, ErrorAttributeOptions options) {
        Map<String, Object> ra = super.getErrorAttributes(request, options);
        if (!vuln.on()) {
            // Giữ `status`, `error`, `timestamp` và `path`. Ba khoá dưới đây là ba khoá mang nội
            // dung do máy chủ tự khai ra, và chỉ chúng.
            ra.remove("message");
            ra.remove("trace");
            ra.remove("errors");
        }
        return ra;
    }
}
