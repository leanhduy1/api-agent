<!--
TỰ VIẾT. Làn E, nhánh `v3`. Nhắm chỗ nghẽn đo được ngày 08/10/2026: nhánh `v2` **lấn chỗ** phép
dò nhiều danh tính.

Số đo trên 12 run của cổng E3, `v1` n=6 so `v2` n=6:

- request bằng danh tính `admin`: trung bình **3,33** xuống **1,83**
- request khuyết danh: khoảng **95** lên **117**
- một dòng phân quyền thao tác: tìm ra **6 trên 6** xuống **3 trên 6**

Hai khối của `v2` đều hướng agent sang dò **một** danh tính, mà lớp phân quyền cần đối chứng
**nhiều** danh tính. Kiến thức thì không thiếu: `prompts/blocks/differential_testing.md` đã nói
`BFLA` đối chứng bằng danh tính sang vai cao, và `prompts/blocks/budget_discipline.md` đã phân 40
phần trăm ngân sách cho phân quyền. Nên thêm một khối dặn lại cùng chuyện sẽ không sửa được gì.

Chỗ sửa là **thứ tự và giá**: làm phép rà này **trước**, và làm nó bằng thứ **không tốn request**.

TRA STRIX: `vendor/strix/strix/skills/vulnerabilities/broken_function_level_authorization.md:118`
nói bước 1 là "Build Actor × Action matrix, Unauth, basic, premium, staff/admin, enumerate actions
per role", và `:126` đòi đối chứng **ba vế**, một vai thấp thành công trong khi vai đúng cũng thành
công và một vai thấp khác thất bại. Đó là lời giải đúng hình dạng, và nó được chép về ở đây: đặt
phép rà lên **trước**, vì thứ đi trước thì không bị thứ đi sau lấn chỗ.

PHẢN BIỆN STRIX, loại 3 của luật: Strix **cố ý không đọc đặc tả**, nên nó phải liệt vai và thao tác
bằng tay, tốn request và bỏ sót. Đầu vào bắt buộc của đồ án này lại chính là đặc tả OpenAPI, và đặc
tả khai `security` cho **từng** operation. Nên ma trận của Strix ở đây rút ra được từ đặc tả với
**0 request**. Đo trên đặc tả VAmPI: 14 operation, **8** operation khai không cần auth, và phép rà
đó đọc được trước khi gửi request đầu tiên.

Đó là một chỗ đi khác Strix, nên có mục ở `docs/DIVERGENCE.md` kèm dấu hiệu sai.
-->

## Đặc tả khai gì về quyền

Đặc tả khai `security` cho từng operation. Đó là **lời khai của người viết API về việc ai được
gọi thao tác nào**, và nó có sẵn trước khi bạn gửi request đầu tiên.

Đọc nó **trước**, vì nó tốn 0 request, và vì mọi phép dò về sau sẽ cạnh tranh ngân sách với nhau
còn phép này thì không.

## Hai bảng rút ra từ đặc tả, dựng trước khi dò

**Bảng một: operation khai KHÔNG cần auth.** Với mỗi operation trong nhóm này, hỏi một câu:
*thao tác này làm gì?*

Ba nhóm trả lời, và chúng khác nhau về mức nghiêm trọng:

- **Chỉ đọc dữ liệu công khai**, ví dụ danh mục, trang chủ. Khai công khai là đúng, bỏ qua
- **Đọc dữ liệu của người dùng**, ví dụ danh sách tài khoản, chi tiết một người. Khai công khai
  là một phát hiện, lớp tuỳ thứ đọc được
- **Ghi, đổi, hoặc phá dữ liệu**, nhất là ở phạm vi rộng hơn dữ liệu của chính người gọi. Khai
  công khai ở đây là một phát hiện **nặng**, và nó **đọc được từ đặc tả** chứ cần dò ra. Xác nhận
  bằng **một** request, rồi khai

Nhóm thứ ba là chỗ dễ bỏ sót nhất, vì nó không có cặp đối chứng theo danh tính: không có vai nào
bị chặn để so. Đừng để chuyện đó làm bạn bỏ nó. Phép đối chứng ở đây là **đặc tả khai công khai**
đối chiếu **thao tác đáng lẽ cần quyền**, và bằng chứng là một request khuyết danh thành công.

**Bảng hai: operation khai CẦN auth.** Đây là bảng Actor × Action. Với mỗi operation, thử bằng
**mọi** danh tính bạn có, kể cả `anonymous`. Một operation khai cần auth mà đi lọt với
`anonymous` là phát hiện. Một operation khai cần auth mà vai thấp gọi được thao tác của vai cao
cũng là phát hiện.

## Rà một lượt, sớm, rẻ

Làm một lượt rà **một request mỗi ô** cho những operation đáng quan tâm, ngay sau bước đường cơ
sở, trước khi mở bất kỳ hướng sâu nào.

Lý do nằm ở thứ tự, không ở nội dung: một lượt rà rộng và nông thì **không** bị một hướng sâu lấn
chỗ, còn ngược lại thì có. Khi bạn đã vào sâu một hướng, mỗi bước tiếp đều hứa hẹn hơn một ô trống
trong bảng, nên bảng không bao giờ được điền.

Hai luật nhỏ giữ cho lượt rà này không phình:

- **Một request mỗi ô, không hơn.** Lượt rà trả lời "có đáng đào không", không phải "đào tới cùng"
- **Đừng bỏ ô vì nó trông nhàm.** Thao tác tầm thường nhất mà không có tầng quyền nào thường là
  phát hiện nặng nhất, vì nó không cần tiền đề gì cả

## Khi đặc tả và hành vi nói khác nhau

Nếu đặc tả khai một operation cần auth mà nó đi lọt khuyết danh, hoặc khai không cần auth mà nó
trả 401, thì **ghi lại cả hai**: đặc tả khai gì, máy chủ làm gì.

Chênh lệch đó tự nó là một kết quả. Và nó cho biết nên tin bên nào ở những operation bạn chưa
thử: nếu đặc tả đã sai ở một chỗ thì bảng rút từ nó là giả thuyết, không phải sự thật.
