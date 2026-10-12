package dev.expensr.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Cờ bật tắt toàn bộ lỗ hổng của lab, thêm cho đồ án api-agent ngày 30/09/2026.
 *
 * <p>Đặt bằng biến môi trường {@code VULNERABLE}, mặc định {@code true}. Đặt tên và cách bật tắt
 * **giống VAmPI** có chủ ý: VAmPI dùng biến {@code vulnerable}, nên ba app của đồ án bật tắt theo
 * cùng một hình dạng và kịch bản đo không phải nhớ ba cách.
 *
 * <p>Vì sao đồ án cần cờ này: đề cương mục 5.2 đo "tỷ lệ cảnh báo sai trên **bản đã vá**", và phép
 * đo đó đứng trên giả định mọi finding trên bản đã vá là cảnh báo sai. Đo ngày 30/09/2026 thì giả
 * định đó **không** đúng với hai app kia. Đếm theo **dòng đáp án**, tức đúng mẫu số mà bộ chấm dùng:
 * bản {@code vulnerable=0} của VAmPI vá 6 trên 10, vì **bốn** dòng không nằm sau cờ
 * {@code if vuln:}, đo lại ngày 30/09/2026 sau một lượt review;
 * crAPI vá 0 trên 16 vì nó **không có** bản đã vá nào và người học đã chốt là không vá. expensr vá
 * 13 trên 13.
 *
 * <p>Câu đúng là "bản đã vá phủ toàn bộ **13 dòng đáp án**", không phải "toàn bộ tập lỗ hổng đã
 * biết". Một lượt review context sạch ngày 30/09/2026 bắt bản trước của câu này, và nó bắt đúng:
 * lượt đó tìm ra ba lỗ hổng thật mà đáp án chưa có dòng nào, nên "toàn bộ tập đã biết" là một tuyên
 * bố về thứ không ai đếm được. Ba lỗ hổng đó giờ là {@code expensr-11}, {@code 12} và {@code 13}.
 *
 * <p>Một luật khi thêm lỗ hổng mới về sau: mọi lỗ hổng **phải** nằm sau cờ này. Một lỗ hổng không
 * tắt được là một dòng đáp án phải mang {@code con_o_ban_da_va} trong
 * {@code targets/expensr/ground_truth.json}, tức một ngoại lệ mà bộ chấm phải nhớ, và chỗ phải nhớ
 * là chỗ sẽ quên.
 */
@Component
public class VulnFlag {

    private final boolean vulnerable;

    public VulnFlag(@Value("${app.vulnerable:true}") boolean vulnerable) {
        this.vulnerable = vulnerable;
    }

    /** True nghĩa là bản cố ý có lỗ hổng, tức bản dùng để đo tỷ lệ phát hiện đúng. */
    public boolean on() {
        return vulnerable;
    }
}
