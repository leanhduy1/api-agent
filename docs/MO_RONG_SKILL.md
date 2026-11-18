# Mở rộng: thêm skill, thêm khối prompt, thêm lớp lỗ hổng

Ba thứ này nghe giống nhau nhưng chúng ở ba tầng khác nhau, và trộn chúng là cách dễ nhất làm tool
mất khả năng đo.

| tầng | là gì | thêm khi |
|---|---|---|
| **skill** | phương pháp cho **một lớp lỗ hổng**. `skills/*.md` | agent không biết cách tìm một lớp |
| **khối prompt** | luật **xuyên lớp**. `prompts/blocks/`, **25** file | agent biết cách tìm nhưng làm sai trình tự, sai bằng chứng, sai mức |
| **lớp lỗ hổng** | một giá trị của `vuln_class`. `tools/finding.py` | lỗ hổng bạn cần không khai được bằng 11 lớp có sẵn |

## Thêm một skill

### Khuôn

```
skills/<ten>.md
```

Mở đầu bằng một khối chú thích HTML ghi **nguồn**: chép từ đâu, chép gì, cắt gì, thêm gì. Nếu tự
viết thì nói rõ là tự viết. Khối này không tới model, nó dành cho người đọc sau.

Thân skill nên có bốn mục, và mục đầu cùng mục cuối là hai mục hay bị bỏ:

1. **`vuln_class:` nào** và OWASP mục nào
2. **Khi nào dùng**, đi từ **tín hiệu trong đặc tả OpenAPI**. Đây là chỗ khác hẳn skill của một tool
   đã có sẵn traffic: ở đây agent chỉ có đặc tả lúc bắt đầu
3. **Phương pháp**: nêu tên tham số, payload, giá trị biên, loại endpoint đáng nhắm. Cụ thể là tốt
4. **Bằng chứng phải có**, nối vào đúng các trường của `tools/finding.py`: `vuln_class` nào,
   `parameter` điền gì, cặp đối chứng đổi **chiều nào**

### Hai ranh giới, và chúng quyết định skill của bạn có làm hỏng phép đo không

**Ranh giới một: phương pháp thì được, chỉ đáp án thì không.**

Viết *"với tham chiếu đối tượng trong đường dẫn, thử id của danh tính khác, và phân biệt được 404
với 403"* là **phương pháp**, dù nó rất cụ thể. Viết *"ở `GET /books/v1/{title}` thử
`bookTitle41`"* là **đáp án**, và một skill như thế làm con số của app đó mất nghĩa.

Phép thử nhanh: nếu bạn xoá file đáp án đi thì skill còn viết được không. Còn thì nó là phương pháp.

**Ranh giới hai: đừng dặn agent phải nộp cái gì.**

Đã đo được một lần: một khối dặn lớp lỗ hổng kèm ví dụ liệt kê tài khoản đưa đúng hai dòng đáp án
mà nó mô tả lên 6/6. Nghe như cải thiện, thật ra nó **ép agent nộp một thứ nó đúng khi không nộp**:
trên lab đó endpoint liệt kê tài khoản là công khai theo thiết kế, và 7 trên 9 lượt chạy nhận ra
điều đó rồi cố ý im lặng kèm lý do tự viết. Chỉnh nó là chỉnh theo bộ chấm chứ không phải theo mục tiêu.

### Đăng ký

Skill mới phải vào **đúng một** chuyên gia trong `prompts/experts.json`:

```json
"phan_quyen": {
  "description": "Ranh giới quyền: object, chức năng, và danh tính",
  "skills": ["bola", "bfla", "broken_auth_jwt"]
}
```

Tập skill của các chuyên gia phải **phủ kín và không chồng** tập của cấu hình đang chạy, và có một
phép kiểm khoá điều đó. Một skill không thuộc chuyên gia nào là một lớp lỗ hổng **không ai được
giao**, và triệu chứng là lớp đó im lặng chứ không phải báo lỗi.

### Skill framework thì khác

`skills/frameworks/*.md` mang dấu nhận diện của một framework. Chúng chỉ được khai vào
`configs/<app>.yaml` **sau khi đã đo trên chính app đó**. Lý do: một dấu đo trên một app có thể là
đặc tính của **app** chứ không phải của framework. Đã đo được một lần như vậy: ba trong các khẳng định của một
skill framework hoá ra là đặc tính của một app cụ thể, không phải của framework.

## Thêm một khối prompt

```
prompts/blocks/<ten>.md
```

Rồi thêm tên nó vào danh sách `blocks` của một cấu hình ở `prompts/configs/*.json`. Có 20 cấu hình
sẵn, và `full.json` là cấu hình mốc mà mọi cấu hình khác đem so.

**Cách thêm đúng là thêm một CẤU HÌNH MỚI, không sửa `full.json`.** Chép `full.json` thành
`full_<ten>.json`, thêm khối của bạn vào đó. Lý do: `full` là mốc so, và sửa mốc làm mọi con số đã
đo trước đó không so được với con số sau.

Hai chuyện đã đo được về khối prompt, và cả hai nên biết trước khi viết:

1. **Gỡ một khối thường không đổi được gì.** Đo trên 12 cấu hình: `so_khop` bằng nhau ở **11 trên
   12** ô. Chỉ một khối khi gỡ làm nó tụt. Nên đừng kỳ vọng một khối mới nâng được số
2. **Một khối có thể làm hỏng chỗ khác.** Đo được: một khối viết để mở một đường lại làm agent
   **dừng sớm hơn** ở một dòng khác, vì nó dạy agent nhận ra giới hạn của thiết bị đo rồi agent
   dùng nhận thức đó để giải thích vì sao nó không chứng minh được. Nên khi thêm khối, đọc **theo
   dòng** chứ không chỉ đọc tổng

Độ dài cũng là một biến: giữ cấu hình mới trong khoảng **30 phần trăm** độ dài của `full`, nếu không
bạn đang đo cả độ dài prompt lẫn nội dung của nó.

## Thêm một lớp lỗ hổng

Đây là việc nặng nhất và nó chạm bốn chỗ:

1. **`tools/finding.py`**: thêm vào `VULN_CLASSES`, và thêm lần thứ hai vào bản `Literal` ngay dưới
   nó. Hai chỗ phải khớp, có phép kiểm buộc chúng khớp
2. **Cửa gác**: quyết xem lớp mới có bị gác hay không. Nếu phép chứng minh của nó là một **khác biệt
   đo được giữa hai response** thì thêm vào `CO_SO_DO_DUOC_THEO_LOP` với tập căn cứ đủ của riêng
   nó. Nếu không thì để ngoài, và **nói rõ ở đâu đó** rằng `phan_quyet` của lớp này là lời khai
3. **Một skill** cho lớp đó, cộng một chuyên gia nhận nó
4. **Dòng đáp án**, nếu bạn muốn đo lớp đó

Bước 2 là bước đáng nghĩ lâu nhất. Đã có tiền lệ cả hai chiều: một lần áp luật đối chứng của một
lớp cho **mọi** lớp làm tool **từ chối** đúng cặp đối chứng mà 6 skill dạy, 52 lần trên 11 lượt
chạy, và mất hẳn một dương tính thật ở 4 trên 7 lượt. Chiều ngược lại, bốn lớp hiện không bị gác
nghĩa là `phan_quyet` của chúng không có cửa code nào sau nó.

Ngưỡng của một cửa cũng chỉ đúng trong phạm vi nó được hiệu chỉnh: ngưỡng lặp lại đo trên
`RESOURCE_CONSUMPTION`, nên dùng nó cho lớp khác là dùng một con số ngoài phạm vi.

## Sau khi sửa bất cứ thứ gì ở trên

```bash
python -m agent run --spec <...> --config <...> --backend scripted --script <...> --out runs/thu
```

Lượt `scripted` **0 usd** và nó kiểm được prompt lắp đúng, skill nạp đúng, cửa finding còn hoạt
động. Chỉ sau khi nó xanh thì mới chạy `agent_sdk`.

Và nếu bạn sắp chạy một loạt phép đo thì phải chắc cây mã không đổi giữa các lượt. **`scripts/dong_bang_code.py` KHÔNG đi kèm bản phát hành này**, nó là script đo đạc của nhóm phát triển. Thứ bạn làm được thay nó: đọc `code_sha256` trong `run.json` của hai lượt chạy rồi so bằng mắt. Hai giá trị khác nhau nghĩa là hai lượt **không so được với nhau**.
