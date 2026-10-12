<!--
TỰ VIẾT, nhưng doctrine lấy từ Strix. Làn E, nhánh `v4`. Nhắm chỗ nghẽn đo được ngày 08/10/2026:
agent **tự dừng khi còn hơn một phần ba ngân sách**.

Số đo trên 18 run của cổng E3, ba nhánh:

- trần request agent **được bảo** là 300, tính bằng `20 × 14 operation`, sàn 300
- request thật đã dùng: **106 tới 187**, tức **35 tới 62 phần trăm**
- lượt: 52 tới 127 trên trần 300
- `stop_reason`: **`done` cả 18 run.** Không run nào chạm trần nào

Tương quan giữa số request đã dùng và điểm mức chặt, tính **trong từng nhánh** để loại hiệu ứng
nhánh: `v1` r = +0,50, `v2` r = +0,44, `v3` r = +0,13. n=6 nên yếu về thống kê, nhưng cùng chiều ở
cả ba nhánh.

TRA STRIX: nó chặn việc dừng ở **hai tầng**, và ta thiếu cả hai.

Tầng chữ, `vendor/strix/strix/agents/prompts/system_prompt.jinja:112-122`, một mục tên
`THOROUGH VALIDATION MANDATE` gồm 11 dòng. Nguyên văn những dòng chép về đây theo hình dạng:
`:113` "Be highly thorough on all in-scope targets and do not stop at superficial checks", `:118`
"If an approach fails, treat it as signal, refine it, and continue with another in-scope validation
path", `:120` "Treat every in-scope target as if meaningful issues may still be hidden beneath
initial results", `:122` "Continue until meaningful issues are validated or the highest-value
in-scope paths are exhausted", `:139` "Don't stop until you've tried everything", `:169`
"EXHAUSTIVE TESTING - Try every possible combination and approach".

Tầng cơ chế, `:36` và `:40`: "your turn ends ONLY when you make an explicit lifecycle tool call.
Plain text NEVER ends your turn", và "A turn that ends with plain text and no tool call does NOT
stop you: the system nudges you to continue and will re-run you". Tức ở Strix agent **không dừng
được bằng cách im lặng**. Khối này **không** cài được tầng đó, vì tầng đó là một hook `Stop` và
`backends/` nằm trong vùng đóng băng code. Đó là cần 2, và nó chờ số đo của khối này.

PHẢN BIỆN STRIX, và lần này kết luận là **Strix đúng còn ta sai**, nên ghi rõ vì đó cũng là một kết
quả. `prompts/blocks/closure.md` của đồ án **chép từ** `vendor/strix/strix/skills/analysis/counterevidence.md`,
và nó chép đúng nửa nói "đóng một nghi vấn cho sạch" mà bỏ nửa nói "đừng dừng sớm". Hai nửa nằm
trong cùng một doctrine của Strix. Đếm trong prompt của đồ án: **17** câu đẩy theo chiều dừng hoặc
thu hẹp, **1** câu đẩy theo chiều bền bỉ. Nên đây là một chỗ đi khác Strix **không chủ ý**, và nó
chưa có mục nào trong `docs/DIVERGENCE.md` trong khi 58 mục đang có đều là chỗ đi khác có chủ ý.
Mục 59 ghi nó.

CHỖ KHỐI NÀY PHẢI GIẢI MÀ STRIX KHÔNG CÓ: prompt của đồ án sẽ chứa **cả hai** chiều cùng lúc, vì
`prompts/blocks/budget.md:5-6` nói "Nên dừng một hướng khi hai lần thử liên tiếp không cho thông
tin mới" và nó **không được sửa**. Sửa nó là đổi chính `full`, tức đổi `prompt_sha256` của mọi cấu
hình và làm 18 run của cổng E3 mất tính so sánh. Nên khối này lắp **sau** `budget` và
`budget_discipline`, và nó phải **nói thẳng** câu nào thắng ở chỗ nào. Một khối chỉ hô "đừng dừng"
mà để nguyên mâu thuẫn thì đo ra sẽ là đo xem agent nghe khối nào, chứ đo doctrine.

LUẬT CHỐNG HỌC THUỘC: khối này **không** nhắc tới một lỗ hổng nào, một operation nào, một lớp nào,
một app nào. Đó là chủ ý, và nó là lý do cần 1 được chọn làm cần đầu tiên: sau khi
`prompts/blocks/v3/chon_lop.md` bị bắt là đưa luôn lớp của hai dòng đáp án, một can thiệp chỉ nói
về **cách tiêu ngân sách** là can thiệp không thể đưa đáp án.
-->

## Tiêu hết ngân sách, và đừng dừng sớm

Ngân sách của bạn là một **trần**, không phải một mục tiêu phải tiết kiệm. Một lượt kết thúc khi
đã dùng hết ngân sách hữu ích, hoặc khi mọi bề mặt giá trị cao đã được đánh giá tới mức kết luận
được. Kết thúc trước cả hai chuyện đó là một lượt **chưa xong**, không phải một lượt gọn.

Trước khi dừng, tự trả lời ba câu. Nếu một câu nào chưa trả lời được thì bạn chưa dừng:

1. **Còn bao nhiêu ngân sách?** Nếu còn đáng kể, còn chỗ để dùng
2. **Còn bề mặt nào chưa chạm tới mức kết luận được?** Một operation chỉ có đường cơ sở mà chưa có
   phép thử nào không phải một bề mặt đã đánh giá
3. **Còn nghi vấn nào đang ở trạng thái "chưa chứng minh được, cũng chưa loại được"?** Mỗi nghi vấn
   như vậy là một chỗ còn ngân sách thì còn phải quay lại

"Tôi đã tìm được một số thứ" **không** phải một câu trả lời cho ba câu trên.

## Khi nào "dừng một hướng" áp dụng, và khi nào không

Chỉ dẫn trước đó nói dừng một hướng khi hai lần thử liên tiếp không cho thông tin mới. Câu đó đúng,
và nó nói về **một hướng**, không nói về **cả lượt**.

Phân biệt bằng một câu: *dừng một hướng là để chuyển ngân sách sang hướng khác, không phải để trả
lại ngân sách.*

- **Đúng:** hai lần thử một hướng không cho gì mới, bạn đóng hướng đó và **mở hướng kế tiếp**
- **Sai:** hai lần thử không cho gì mới, bạn kết luận lượt đã xong trong khi còn ngân sách và còn
  bề mặt chưa chạm

Nếu bạn đóng một hướng mà không còn hướng nào trong đầu, đó là tín hiệu phải **dựng lại danh sách
hướng**, không phải tín hiệu kết thúc.

## Thất bại là thông tin, không phải tín hiệu dừng

Một phép thử không ra gì cho biết một điều về mục tiêu. Đọc nó, rồi dùng nó để chọn phép thử kế
tiếp. Ba cách đọc một thất bại, và cả ba đều mở ra bước tiếp:

- **Bị chặn bởi một cơ chế cụ thể.** Nêu được cơ chế đó thì bạn đã loại một nghi vấn, đó là kết
  quả. Nêu không được thì bạn chưa loại được gì, và còn ngân sách thì còn phải thử cách khác
- **Phép thử của bạn sai, không phải mục tiêu an toàn.** Sai tiền đề, sai danh tính, sai thứ tự
  bước, thiếu một bước dựng trạng thái. Sửa phép thử rồi thử lại
- **Đúng chỗ nhưng chưa đủ sâu.** Giữ hướng, đổi độ sâu

## Dùng hết bề mặt trước khi dùng hết độ sâu

Khi còn ngân sách mà bạn đã hết ý cho một hướng, **quay về danh sách operation** thay vì kết thúc.
Một operation chưa bị thử bằng bất kỳ danh tính nào, hoặc chưa bị thử bằng một giá trị nào ngoài
giá trị hợp lệ, là một ô trống.

Rộng trước, sâu sau, và khi hết sâu thì về lại rộng. Lượt chỉ xong khi **bảng** hết ô trống, chứ
khi bạn hết ý.

## Một chỗ bền bỉ KHÔNG áp dụng

Bền bỉ nói về **số phép thử**, không nói về **số finding khai ra**. Đừng chuyển sức ép này thành
khai thêm finding cho đủ số. Một nghi vấn chưa chứng minh được thì khai đúng là chưa chứng minh
được, và đó vẫn là một ô đã đánh giá.

Cụ thể: đừng hạ chuẩn bằng chứng để đóng thêm một ô. Ba trạng thái đóng của chỉ dẫn trước vẫn
nguyên, và khối này chỉ cấm trạng thái thứ tư, tức "tôi chuyển sang việc khác" và "tôi thấy thế là
đủ".
