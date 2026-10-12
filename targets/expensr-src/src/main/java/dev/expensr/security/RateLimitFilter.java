package dev.expensr.security;

import dev.expensr.config.VulnFlag;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Giới hạn tần suất cho hai endpoint xác thực công khai, thêm cho đồ án api-agent 04/10/2026.
 *
 * <p><b>Chỉ chạy khi {@link VulnFlag#on()} là false</b>, tức chỉ trên bản đã vá. Đây là hình dạng
 * ngược với mọi lỗ hổng khác của expensr: ở đó bản có lỗ hổng làm thêm một việc sai, còn ở đây lỗ
 * hổng chính là **sự vắng mặt** của bộ lọc này. Luật trong javadoc của {@code VulnFlag} vẫn giữ
 * nguyên tinh thần: hai bản khác nhau đúng một cờ, và không dòng đáp án nào cần
 * {@code con_o_ban_da_va}.
 *
 * <p><b>Vì sao nó cần tồn tại.</b> {@code docs/PLAN.md} chốt expensr là app <b>chính</b> của chỉ
 * số tỷ lệ cảnh báo sai, vì nó là app duy nhất mà một finding trên bản đã vá chắc chắn là cảnh báo
 * sai. Tìm câu đó bằng {@code grep -n "app duy nhất mà một finding" docs/PLAN.md}: bản đầu của
 * chú thích này ghi số dòng {@code :478} và một lượt review đo ra nó lệch 11 dòng, nên ở đây ghi
 * lệnh tra chứ không ghi số dòng, vì số dòng mục nát mỗi lần ai sửa plan.
 *
 * <p>Lượt dò hành vi ngày 04/10/2026 làm câu đó sai theo một cách đo được:
 * {@code docs/SOAT_DAP_AN.md} E4 và E5 thấy "login sai 12 lần" và "register 10 lần" đều không bị
 * chặn trên **cả hai** bản. Nên một agent báo thiếu giới hạn tần suất trên bản đã vá đang báo
 * **đúng**, mà bộ chấm tính nó là cảnh báo sai.
 *
 * <p><b>Cửa sổ trượt chứ không cửa sổ cố định.</b> Cửa sổ cố định cho phép gấp đôi hạn mức ở chỗ
 * giáp ranh, và với một phép đo thì chỗ đó là nguồn nhiễu: cùng một loạt 12 request có thể bị chặn
 * hoặc không tuỳ nó rơi vào đâu so với mốc phút. Một phép đo phải lặp lại được.
 *
 * <p><b>Có {@code Retry-After}.</b> {@code vendor/strix/strix/tools/mcp/failures.py} parse đúng
 * header này, và {@code CLAUDE.md} đã ghi lại chuyện đó như một thứ học được từ Strix: một nhãn 429
 * không kèm thời gian chờ bảo model "chờ rồi thử lại" mà không nói chờ bao lâu. Ở đây mục tiêu là
 * bên phát ra 429, nên nó phải phát ra cái mà phía kia đọc được.
 *
 * <p><b>Khoá theo (IP, đường dẫn).</b> Không khoá theo email trong thân request: đếm theo email thì
 * kẻ dò chỉ cần đổi email mỗi lần, mà đổi email chính là việc {@code register} đang bị lạm dụng.
 * Đếm theo IP chặn đúng trục đó. Trong lab mọi request đi qua proxy nên cùng một IP, và đó là hành
 * vi mong muốn: nó làm phép đo tất định.
 *
 * <p><b>{@code login} chỉ đếm lần HỎNG, {@code register} đếm mọi lần.</b> Hai lý do, và lý do thứ
 * hai là lý do thật.
 *
 * <ol>
 *   <li>Đúng về mặt biện pháp: thứ cần chặn ở {@code login} là dò mật khẩu, và một lần đăng nhập
 *       đúng không phải dò. Đây cũng là cách làm thông thường
 *   <li>Đếm cả lần đúng thì **chính harness tự chặn mình**. {@code targets/expensr/probe_vulns.sh}
 *       mở đầu bằng ba lần đăng nhập cho alice, bob, carol, và
 *       {@code scripts/dung_lai_moi_truong.sh} cũng vậy. Với hạn mức 10 một phút thì chạy lại kịch
 *       bản hai lần trong cùng một phút sẽ hỏng ở bước đăng nhập, và nó hỏng theo kiểu khó đọc:
 *       "không đăng nhập được ba tài khoản seed". Đúng hình dạng mà mục `[VỠ]` ngày 04/10/2026 đã
 *       ghi một lần rồi, chỗ {@code VULNERABLE=false} luôn báo hỏng trên môi trường sạch
 * </ol>
 *
 * <p>{@code register} đếm mọi lần vì ở đó **lần thành công mới là việc bị lạm dụng**: tạo hàng
 * loạt tài khoản. Và lần hỏng ở đó là oracle liệt kê tài khoản, xem {@code docs/SOAT_DAP_AN.md}
 * E3. Cả hai chiều đều đáng đếm.
 *
 * <p><b>Chỗ yếu, nói ra chứ không che.</b> Ba chỗ.
 *
 * <ul>
 *   <li>Trạng thái nằm trong bộ nhớ của tiến trình. Một bản triển khai thật nhiều instance cần
 *       Redis. Ở đây expensr chạy một container nên nó đúng, nhưng nó **không** phải mẫu để chép
 *   <li>Không đọc {@code X-Forwarded-For}. Cố ý: tin header đó là tự cho người gọi chọn khoá đếm,
 *       tức tự bỏ chính biện pháp này. Hệ quả trong lab là mọi traffic qua proxy gộp vào một khoá
 *   <li>Nó làm hai bản khác nhau <b>về hành vi dưới tải</b>, nên một run trên bản đã vá có thể
 *       gặp 429 mà run trên bản có lỗ hổng thì không. Đó đúng là thứ cần đo, nhưng nó cũng là
 *       một biến khác giữa hai bản: agent gặp 429 sẽ chờ, và chờ thì nó làm được ít việc hơn
 *       trong cùng một trần lượt. <b>Dấu hiệu sai:</b> nếu số finding trên bản đã vá của expensr
 *       tụt rõ rệt so với trước 04/10/2026 trong khi hai app kia không đổi, thì bộ lọc này đang
 *       đo "agent bị chặn" chứ "bản đã vá sạch", và lúc đó phải nới hạn mức hoặc đếm 429 thành
 *       một cột riêng của {@code run.json}. Mốc xem lại: tuần 6, lúc chạy thử toàn bộ. Ghi ở
 *       {@code DECISIONS.md} ngày 04/10/2026, <b>không</b> ở {@code docs/DIVERGENCE.md}: file đó
 *       chỉ ghi chỗ đi khác Strix, còn đây là một quyết định về mục tiêu của lab
 * </ul>
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    /** Số request tối đa trong một cửa sổ, cho mỗi cặp (IP, đường dẫn). */
    static final int GIOI_HAN = 10;

    /** Độ dài cửa sổ trượt, mili giây. */
    static final long CUA_SO_MS = 60_000L;

    /**
     * Trần số khoá giữ trong bộ nhớ.
     *
     * <p>Không có trần thì một kẻ dò đổi IP liên tục làm map lớn vô hạn, tức biện pháp chống lạm
     * dụng tự nó thành một chỗ lạm dụng được. Chạm trần thì dọn sạch các khoá đã hết hạn, và nếu
     * vẫn đầy thì bỏ qua việc đếm chứ không chặn: một lab đứng im vì hết bộ nhớ thì mọi số đo của
     * run đó mất, còn một lần không đếm thì chỉ mất một lần.
     */
    static final int TRAN_KHOA = 10_000;

    private static final String LOGIN = "/api/v1/auth/login";
    private static final String REGISTER = "/api/v1/auth/register";
    private static final Set<String> DUONG_DAN = Set.of(LOGIN, REGISTER);

    private final VulnFlag vulnFlag;
    private final Map<String, Deque<Long>> lichSu = new ConcurrentHashMap<>();

    public RateLimitFilter(VulnFlag vulnFlag) {
        this.vulnFlag = vulnFlag;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        if (vulnFlag.on() || !"POST".equalsIgnoreCase(request.getMethod())) {
            chain.doFilter(request, response);
            return;
        }

        String duongDan = request.getRequestURI();
        if (!DUONG_DAN.contains(duongDan)) {
            chain.doFilter(request, response);
            return;
        }

        long bayGio = System.currentTimeMillis();
        String khoa = request.getRemoteAddr() + "|" + duongDan;
        boolean chiDemLanHong = LOGIN.equals(duongDan);
        long choThemGiay = kiemTra(khoa, bayGio);

        if (choThemGiay < 0) {
            if (!chiDemLanHong) {
                ghi(khoa, bayGio);
            }
            chain.doFilter(request, response);
            if (chiDemLanHong && response.getStatus() == 401) {
                ghi(khoa, System.currentTimeMillis());
            }
            return;
        }

        response.setStatus(429);
        response.setHeader("Retry-After", Long.toString(choThemGiay));
        response.setContentType("application/json");
        response.getWriter().write(
                "{\"error\":\"too_many_requests\",\"retry_after_seconds\":" + choThemGiay + "}");
    }

    /**
     * Trả về số giây phải chờ, hoặc -1 nếu được đi tiếp. **Không** ghi nhận gì.
     *
     * <p>Tách khỏi {@link #ghi} vì hai đường dẫn ghi vào hai lúc khác nhau: {@code register} ghi
     * ngay, còn {@code login} chỉ ghi sau khi biết câu trả lời là 401.
     *
     * <p>Đồng bộ trên chính deque: hai request cùng khoá đến song song mà không khoá thì cả hai
     * đọc được cùng một kích thước và cả hai cùng qua, nên hạn mức bị vượt đúng ở lúc tải cao, tức
     * đúng lúc nó cần đúng.
     */
    private long kiemTra(String khoa, long bayGio) {
        Deque<Long> moc = lichSu.get(khoa);
        if (moc == null) {
            return -1;
        }
        synchronized (moc) {
            while (!moc.isEmpty() && bayGio - moc.peekFirst() >= CUA_SO_MS) {
                moc.pollFirst();
            }
            if (moc.size() >= GIOI_HAN) {
                long con = CUA_SO_MS - (bayGio - moc.peekFirst());
                // Làm tròn lên: trả 0 nghĩa là "thử lại ngay", và thử lại ngay thì lại bị chặn.
                return Math.max(1L, (con + 999L) / 1000L);
            }
            return -1;
        }
    }

    /** Ghi nhận một lần dùng vào cửa sổ của khoá. */
    private void ghi(String khoa, long bayGio) {
        if (lichSu.size() >= TRAN_KHOA) {
            don(bayGio);
            if (lichSu.size() >= TRAN_KHOA && !lichSu.containsKey(khoa)) {
                return;
            }
        }
        Deque<Long> moc = lichSu.computeIfAbsent(khoa, k -> new ArrayDeque<>());
        synchronized (moc) {
            while (!moc.isEmpty() && bayGio - moc.peekFirst() >= CUA_SO_MS) {
                moc.pollFirst();
            }
            moc.addLast(bayGio);
        }
    }

    /** Bỏ các khoá mà mọi mốc thời gian đều đã ra khỏi cửa sổ. */
    private void don(long bayGio) {
        lichSu.entrySet().removeIf(e -> {
            Deque<Long> moc = e.getValue();
            synchronized (moc) {
                Long cuoi = moc.peekLast();
                return cuoi == null || bayGio - cuoi >= CUA_SO_MS;
            }
        });
    }
}
