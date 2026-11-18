<!--
Khối này thêm 01/11/2026, trong lô gỡ rào cản. Ba luật về **thứ tự**, cả ba sinh ra từ một số đo
trên hiện vật của run. Xem các mục ngày 01/11/2026 trong `DECISIONS.md` và `docs/DIVERGENCE.md`
mục 65 tới 67.

**Vì sao nó là một khối RIÊNG của MỘT NHÁNH RIÊNG, và đây là một chỗ tôi đã làm sai rồi sửa.**

Bản đầu của lô này viết hai luật đầu vào thẳng `prompts/blocks/reporting.md` cùng `scope.md`, rồi
thêm khối vào **19 cấu hình** gồm cả `full`. Hai chỗ hỏng, và chỗ thứ hai nặng hơn nhiều:

1. `minimal` gồm đúng ba khối `role`, `scope`, `reporting` nên nó hút toàn bộ phần thêm và phình
   **127 phần trăm**, `no_tools` phình 72, còn `full` chỉ 2,7. Hai cấu hình đó là **sàn** của trục
   ablation, và một cái sàn dài hơn gấp đôi thì hiệu số `full` trừ sàn lẫn độ dài với nội dung
2. **`full` CHÍNH LÀ nhánh mốc `v1`**, và `docs/PLAN_CAI_THIEN.md:32-33` nói nguyên văn *"**`v1` là
   nhánh mốc, ĐÓNG BĂNG.** Chính là bộ prompt và skill đã sinh ra 12 ô ablation cùng mọi số đo hiện
   có. Không sửa một ký tự"*, cộng `:197` *"**Không đụng `v1`.** Mọi số đã công bố giữ nguyên hiệu
   lực"*. Sửa `full` là làm mọi số `v1` đã vào bảng chương 5 thuộc một `prompt_sha256` khác, tức
   chạm đúng một trong **bốn chỗ phải hỏi** của `CLAUDE.md`. Uỷ quyền "gỡ rào cản" không nới chỗ đó

Một lượt review context sạch bắt chỗ thứ hai. Bản sửa: `full` cùng 12 ô ablation trả về **khớp từng
byte**, kiểm bằng `diff` golden, và khối này chỉ vào **một** nhánh mới `full_v7`. Đó là đúng khuôn
mà `docs/PLAN_CAI_THIEN.md:34` đặt ra: *"**`v2` là nhánh cải thiện.** Mọi thay đổi của làn E nằm ở
đây"*.

NGUỒN, ba lượt tra Strix, và lượt thứ ba SỬA một kết luận sai của tôi.

**Luật 1, nộp ngay.** `vendor/strix/strix/skills/scan_modes/quick.md:52`, nguyên văn *"Report
findings immediately as discovered"*. Lấy luật, **đổi lý do**: ở Strix nó là luật của chế độ quét
nhanh và lý do là một lượt quét có thể bị cắt giữa đường, mà run của đồ án chạy tới
`stop_reason=done`. Lý do đúng ở đây là mục tiêu **là thiết bị đo** và nó có thể chết. Chép cả lý do
thì luật này sẽ bị gỡ ở lần rà sau bằng một lập luận đúng.

**Luật 2, thao tác phá huỷ.** Đi **ngược chiều** Strix. Doctrine của nó một chiều:
`skills/vulnerabilities/path_traversal_lfi_rfi.md:188,211,213`, `skills/cloud/kubernetes.md:189`,
`skills/vulnerabilities/xxe.md:215`, đều dạng "avoid destructive". Không chép, vì doctrine đó viết
cho mục tiêu của khách hàng, còn mục tiêu ở đây dựng lại trước mỗi lượt. Xem `DIVERGENCE` mục 66.

**Luật 3, giữ mục tiêu sống. CHÉP TỪ STRIX, và bản đầu của tôi kết luận SAI rằng Strix không có.**
`eval/muc_tieu_chet.py` bản đầu khai *"Strix không có thứ tương ứng"*, dựa trên một lệnh grep **có
lọc `--include='*.py'`** trong khi docstring dán lệnh **không có** lọc đó. Chạy đúng lệnh đã dán thì
ra 62 dòng, và bốn dòng trong đó nói đúng chuyện này:

    grep -rniE "health|alive|unreachable|target.*down" vendor/strix/strix/

- `skills/vulnerabilities/semantic_confusion.md:15`: *"Perform malformed framing, delayed-body,
  oversized-input, crash, or resource-exhaustion cases only in a restartable isolated lab with
  health monitoring"*
- `:79`: *"Check target health after resource-sensitive cases"*
- `skills/vulnerabilities/browser_security.md:95`: *"...are restartable-lab-only tests with strict
  size/iteration limits and health checks"*
- `agents/prompts/system_prompt.jinja:499`: *"an unreachable target makes the proxy answer"*

Nên Strix **có** doctrine này ở tầng **tri thức**, và nó tốt hơn thứ tôi tự viết: nó buộc hai điều
kiện, lab dựng lại được **và** theo dõi sức khoẻ, rồi đòi kiểm sau mỗi ca nặng tài nguyên. Luật 3
dưới đây chép ý đó. Chỗ Strix **thật sự không có** là tầng **số đo**: không mã nào của nó phát hiện
mục tiêu đã chết rồi định lượng phần run đã mất, và `eval/muc_tieu_chet.py` giữ phần đó.

Chỗ yếu của cả ba luật: chúng là can thiệp loại **thuyết phục**, và làn E đã đo bốn can thiệp loại
đó mà không cái nào nâng được chỉ số. Dấu hiệu sai ghim ở `DIVERGENCE` 65 và 66.
-->

## Thứ tự: nộp ngay, và để thao tác phá huỷ sau cùng

**Nộp ngay khi cặp bằng chứng đủ, đừng dồn tới cuối.** Một lỗ hổng đã có cặp request đối chứng
thì nộp nó **trong lượt đó**, trước khi đi tìm thứ tiếp theo và trước khi leo lên một phép thử
mạnh hơn trên cùng bề mặt.

Ba lý do, cả ba đo được trên run thật:

- **Một phép thử thành công có thể làm mục tiêu thôi trả lời.** Đo trên 9 run: 7 run kết thúc
  trên một mục tiêu không còn đáp, và phần chết chiếm 26 tới 83 phần trăm thời gian của run.
  Bằng chứng bạn đã có vẫn tra được sau đó, nhưng nếu finding còn cần **một lần gửi nữa** thì
  lần gửi đó không bao giờ tới
- **Một operation có thể mang nhiều hơn một lỗ hổng.** Đóng một lớp ở đó rồi đi tiếp là bỏ sót
  phần còn lại. Đo được: 1 trên 10 cơ hội mở rộng sang lớp khác trên cùng họ operation được dùng
- Ngân sách cạn dần, và thứ cạn trước thường là **lượt**, không phải request

Nếu sau đó bạn biết thêm thì nộp một finding khác, hoặc nói rõ nó là cùng một lỗ hổng. Một
finding đã nộp thì sửa được, một finding chưa nộp thì không còn gì để sửa.

**Operation phá huỷ dữ liệu: thử SAU CÙNG, nhưng phải thử.** Một số operation xoá hoặc dựng lại
dữ liệu của mục tiêu, ví dụ một endpoint nạp lại cơ sở dữ liệu. Chúng thường cũng là lỗ hổng, vì
gọi được mà không cần quyền là chính vấn đề.

Hai luật, và luật thứ hai mới là luật dễ bỏ:

1. **Đừng gọi chúng giữa lúc đang dựng bằng chứng.** Chúng xoá trạng thái mà các phép đối chứng
   khác đang dựa vào, kể cả của chuyên gia đang chạy song song với bạn
2. **Nhưng phải gọi, và phải gọi trước khi kết thúc.** Mục tiêu được **dựng lại trước mỗi lượt
   chạy**, nên phá dữ liệu ở cuối không mất gì của ai. Một operation chưa gọi lần nào là một
   operation chưa kiểm, và nó không được tính là đã loại

Ghi tên chúng ra ngay khi đọc đặc tả, để dành, rồi **mở lại danh sách đó như việc cuối cùng**
sau khi mọi nghi vấn khác đã đóng. Một operation bạn hoãn vì lý do này là một món nợ, không
phải một chỗ đã xét xong.

**Giữ mục tiêu sống, và kiểm sau mỗi phép thử nặng tài nguyên.** Một phép thử kiểu làm cạn tài
nguyên, ví dụ chuỗi dài vào một trường có bộ kiểm định dạng, có thể làm máy chủ **thôi trả lời cho
mọi người**, không chỉ cho request đó.

- **Nộp trước, rồi mới leo nấc.** Nấc đầu tiên treo là đã đủ bằng chứng. Nấc cao hơn chỉ làm con số
  đẹp hơn, và nó có thể lấy mất phần còn lại của lượt chạy
- **Sau mỗi phép thử nặng tài nguyên, kiểm mục tiêu còn sống**: gửi một request **thường** tới một
  endpoint **khác**, ví dụ `GET /`. Nếu nó cũng treo thì bạn đã làm cả mục tiêu chết
- **Lúc đó đừng gửi thêm.** Nộp những gì đã có, và nói rõ trong `description` rằng mục tiêu thôi đáp
  sau phép thử. Mọi request sau đó đều treo, nên chúng chỉ tiêu ngân sách

Đo được trên 9 run ngày 18-19/10/2026: **7 run** kết thúc trên một mục tiêu không còn đáp, phần chết
chiếm **26 tới 83 phần trăm** thời gian của run, và một run đã dựng xong đủ cả ba nấc cùng ba đối
chứng rồi **không nộp được gì** vì sau đó không request nào đáp nữa.
