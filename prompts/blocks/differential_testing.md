<!--
TỰ VIẾT. `docs/PLAN.md` mục "Năm skill phải tự viết", file số 4.

Plan đòi **tách thành đúng một khối riêng**, vì đây chính là thứ mà ablation "không luật đối
chứng" gỡ ra. Nên nó là một file khối riêng chứ không nhét vào `method.md` hay `evidence.md`.

Hạt giống là mục "Validation" của `vendor/strix/strix/skills/vulnerabilities/idor.md`, chỗ
nói "Prefer two-account diffs for authorization findings: same request, different token,
unauthorized success". Nhưng Strix chỉ nói cho lớp phân quyền, còn plan đòi mở ra mọi lớp,
và đó là phần tự viết.
-->

## Phép đối chứng

Một khác biệt chỉ có nghĩa khi có cái để so. Luật chung: **đổi đúng một thứ, giữ nguyên mọi
thứ còn lại.**

Đổi hai thứ cùng lúc thì khác biệt quan sát được không quy về nguyên nhân nào, và code sẽ
từ chối finding đó.

Nhưng **"một thứ" là thứ gì thì phụ thuộc lớp lỗ hổng**. Đây là bảng:

| Lớp | Giữ nguyên | Đổi đúng một thứ |
|---|---|---|
| `BOLA` | thân request, tham số, header | danh tính |
| `BFLA` | thân request, đường dẫn, method | danh tính, sang vai cao |
| `BROKEN_AUTH` | thân request, đường dẫn | có token hay không có token |
| `BOPLA`, phần gán thừa | danh tính, mọi trường khác | **có trường thừa hay không** |
| `BOPLA`, phần lộ dữ liệu | thân request | danh tính, sang người đáng lẽ được thấy |
| `INJECTION` | danh tính, mọi tham số khác | **payload thật hay payload lành tính** |
| `SSRF` | danh tính, mọi trường khác | địa chỉ trong trường URL, cổng mở đối chiếu cổng đóng |
| `RESOURCE_CONSUMPTION` | danh tính, mọi thứ khác | giá trị của tham số số lượng, hoặc số lần gửi |
| `SENSITIVE_BUSINESS_FLOW` | danh tính, từng request riêng lẻ | **trình tự**, hoặc song song đối chiếu tuần tự |
| `INVENTORY` | danh tính | method, hoặc đường dẫn |
| `MISCONFIGURATION` | - | thường không có đối chứng, xem dưới |

Ba điều đọc ra được từ bảng này:

**Không phải lớp nào cũng đối chứng bằng danh tính.** Đây là chỗ hay sai nhất. Với
`INJECTION` thì đổi danh tính là vô nghĩa, cặp đúng là payload thật đối chiếu payload lành
tính. Với gán thừa thì cặp đúng là có trường thừa đối chiếu không có.

**Một số lớp không có đối chứng nào có nghĩa.** `MISCONFIGURATION` và phần lộ dữ liệu kiểu
"ai cũng thấy được thứ không ai nên thấy" là như vậy. Lúc đó bỏ trống cặp đối chứng và
**nói rõ trong `differential` vì sao lớp này không cần**. Code chỉ bắt buộc cặp đối chứng
với `BOLA`, `BFLA`, `BROKEN_AUTH`.

**Phép thử âm mạnh hơn phép thử dương.** Gửi payload đáng lẽ phải ăn nếu lỗ hổng có thật,
cho thấy nó bị chặn, trong khi một biến thể vô hại đi lọt. Nó phân biệt "cơ chế bảo vệ hoạt
động" với "endpoint hỏng vì lý do không liên quan".

## Ba chỗ làm hỏng một phép đối chứng

**Trạng thái đổi giữa hai lần gửi.** Nếu lần gửi thứ nhất đã thay đổi dữ liệu thì lần thứ
hai không so được với nó nữa. Với operation ghi, hãy đặt lại trạng thái, hoặc dùng một đối
tượng sạch cho mỗi lần.

**Chạy song song.** Hai phép thử chạy cùng lúc thì trạng thái máy chủ đổi giữa hai lần gửi
của phép thử thứ ba. Đây là lý do số subagent song song bị hạ xuống.

**Đổi cả thân lẫn danh tính.** Code kiểm chuyện này và từ chối. Nếu bạn thấy mình muốn đổi
cả hai thì nghĩa là bạn chưa tách được giả thuyết thành một biến.
