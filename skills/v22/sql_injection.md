<!--
BIẾN THỂ CỦA `skills/sql_injection.md` CHO NHÁNH `full_v22`, 02/12/2026, mục 418 `DECISIONS.md`. Một
chỗ khác bản gốc: con số chi phí của `sqlmap` ở mục "Dùng công cụ quét". Bản gốc nói 26 request và
đặt điều kiện `--technique=B` ngay trong câu, nhưng ví dụ lệnh ngay trên nó lại **không** có
`--technique`. Đo ở `runs/v22-do` dvrestaurant lần 2: lời giao chép "khoảng 26", chuyên gia chạy
đúng mẫu lệnh không `--technique`, và kho bằng chứng đếm **95** request mang User-Agent của sqlmap
trên một tham số. Hết phần ngân sách được chia, chuyên gia dừng trước khi tới chỗ khác.
-->
<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/sql_injection.md

Chép ý từ "Blind Extraction" phần tách theo bit, "Write Primitives" phần vượt xác thực,
"ORM and Query Builders", "False Positives".

Cắt: toàn bộ "Out-of-Band" (OAST, DNS exfil, `xp_dirtree`, `UTL_HTTP`), vì nó cần một máy
chủ nghe bên ngoài mà phạm vi hai bậc của đồ án không cho gửi request đổi trạng thái ra
ngoài. Cắt "File write" (`INTO OUTFILE`, `xp_cmdshell`) và phần lập lịch job, vì chúng là
thao tác phá hoại trên mục tiêu và không cần thiết để chứng minh lỗ hổng. Cắt phần
`sqlmap`, vì ảnh sandbox không có nó, xem mục 23 của docs/DIVERGENCE.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đọc từ schema tham số, và một luật riêng về
phép đối chứng payload lành tính, thứ `tools/finding.py` cần để gán nhãn `controlled`.
CHÉP THÊM 18/10/2026, mục "Dùng công cụ quét": nguồn `vendor/strix/strix/skills/tooling/sqlmap.md`.
Thư mục `tooling/` của Strix từng bị bỏ trọn vì ảnh sandbox cũ không có binary nào, lý do
ghi ở `PROGRESS.md:1420`. Ảnh đổi sang nền Kali ngày 18/10/2026 nên lý do đó hết hiệu lực,
xem `docs/DIVERGENCE.md` mục 23.

-->

# Tiêm SQL

`vuln_class: INJECTION`. Không nằm trong OWASP API Top 10 2023 như một mục riêng, nhưng
`tools/finding.py` giữ nó làm một lớp riêng vì nó có cơ chế và phép đối chứng riêng.

## Khi nào dùng

- **Tham số đi vào một phép lọc, tìm kiếm, sắp xếp hay phân trang.** `q`, `search`,
  `filter`, `sort`, `order`, `orderBy`, `limit`, `offset`. `sort` và `orderBy` đặc biệt
  đáng nghi, vì tên cột hiếm khi tham số hoá được nên lập trình viên hay nối chuỗi
- **Tham số đường dẫn là định danh đi thẳng vào truy vấn.** `/users/v1/{username}`
- **Trường trong thân request của operation đăng nhập.** Chỗ cổ điển nhất
- **Tham số kiểu `string` mà không có `enum`, `pattern`, hay `format`.** Đặc tả không ràng
  gì thì máy chủ cũng thường không ràng gì
- **Tham số tên như một cột.** `field`, `column`, `groupBy`

## Phép thử

**1. Ký tự phá cú pháp trước.** Gửi một dấu nháy đơn `'` vào tham số nghi ngờ. So với
request hợp lệ. Tìm mã 500, hoặc thông báo lỗi nhắc tới cú pháp SQL, hoặc một thay đổi hình
dạng response.

**2. Cặp đối chứng đúng cách.** Đây là chỗ khác hẳn BOLA, nên đọc kỹ.

Đối chứng của lớp này là **payload lành tính đối chiếu payload thật**, cùng danh tính:

- Lần chính: `?q=' OR '1'='1`
- Lần đối chứng: `?q=abc` hoặc `?q=' OR '1'='2`

Hai lần gửi phải khác nhau đúng ở payload. Nếu chúng cho **cùng** kết quả thì không có gì.
Nếu payload đúng trả về nhiều dòng hơn còn payload sai trả về như bình thường, đó là bằng
chứng.

**3. Tách theo bit khi không thấy dữ liệu.** Response không trả nội dung nhưng phân biệt
được đúng sai thì hỏi từng bit: `' AND SUBSTRING(version(),1,1)='5`. Dùng tìm kiếm nhị phân
để đỡ tốn request, vì mỗi request ăn vào trần ngân sách.

**4. Theo thời gian, cẩn thận.** `' AND SLEEP(3)` hoặc `pg_sleep(3)`. Phải gửi **ít nhất ba
lần cho mỗi bên** và so thời gian, vì một lần chậm có thể chỉ là mạng. Lành tính đối chứng
là cùng câu đó với `SLEEP(0)`.

**5. Vượt xác thực.** Ở operation đăng nhập, thử tautology trong trường tên người dùng.
Chứng minh phải là **đăng nhập được**, tức nhận về token dùng được, không phải chỉ thấy mã
200.

**6. Thứ tự sắp xếp.** Nếu có tham số `sort`, thử `sort=(CASE WHEN (1=1) THEN name ELSE id
END)` và xem thứ tự có đổi không.

## Dùng công cụ quét, và khi nào thì ĐƯỢC dùng

**Điều kiện dùng, và nó là điều kiện thật chứ một lời khuyên.** Công cụ quét chỉ được gọi **sau khi
bạn đã có một giả thuyết về một operation cụ thể**, tức đã gửi ít nhất một request tới nó và đọc
response. Thấy một tham số rồi vác công cụ ra quét là **không** có suy luận, và nó đốt ngân sách
của cả run cho một lượt đoán. Trình tự đúng: đọc đặc tả, gửi một request, thấy một dấu hiệu, rồi
mới dùng công cụ để **xác nhận và khai thác** dấu hiệu đó.

**sqlmap**, nó tự đọc biến proxy nên không cần cờ proxy:

```sh
sqlmap -u "http://localhost:5000/users/v1/x?id=1" -p id --batch --level 2 --risk 1 \
  --threads 4 --timeout 10 --retries 1
```

- `--batch` **bắt buộc**, không có nó thì nó dừng chờ người gõ và lệnh hết giờ
- đo được trên **một** tham số, `--level 1 --risk 1`: có `--technique=B` thì khoảng **26**
  request, **không** ghi `--technique` thì sqlmap thử đủ các kỹ thuật và tốn khoảng **95**. Nên
  luôn ghi `--technique` cho đúng dấu hiệu bạn đã thấy: `B` cho khác biệt đúng sai, `T` cho
  khác biệt thời gian, `E` cho thông báo lỗi lộ truy vấn. Khi chép con số này cho người khác,
  chép kèm điều kiện. Đừng gọi nó trên nhiều tham số một lượt
- `-p` nêu đúng tham số bạn đã nghi, chứ để nó tự dò mọi tham số
- bắt đầu `--level 1-2` và `--risk 1`, chỉ tăng khi có dấu hiệu
- **tuyệt đối không `--ignore-proxy`**: nó đi vòng chỗ ghi bằng chứng, nên request không có id nào,
  và container cũng không có đường ra nào khác nên nó chỉ hỏng
- đừng `--random-agent`: phép đối chứng đòi mọi thứ ngoài biến đang xét phải giữ nguyên
- **đừng `--dbs` hay `--dump`.** Chứng minh được là tiêm vào được thì đã là finding. Dump dữ liệu
  chỉ đốt ngân sách và thời gian. Nếu cần một trường cụ thể để chứng minh thì lấy hẹp bằng
  `-D ... -T ... -C ...`
- `--flush-session` khi bạn đã đổi request mà sqlmap vẫn trả kết quả cũ


**Ba chỗ hỏng chung, cả ba đã đo:**

- request của công cụ **ăn vào cùng ngân sách** với request của bạn, và một lượt quét hẹp vẫn cỡ
  hàng chục tới trăm request. Xem ngân sách còn lại trước khi gọi
- **công cụ không nói cho bạn `request_id`.** Nên một kết quả quét **chưa phải bằng chứng**: sau khi
  công cụ chỉ ra chỗ hỏng, bạn phải **gửi lại chính request quyết định** bằng `curl -i` hoặc
  `http_request` để lấy id, rồi mới nộp finding. Bỏ bước này là bỏ công
- lệnh bị hạ sau trần thời gian của tool `shell` và trả mã 124, nên hãy hẹp phạm vi lại chứ tăng
  thời gian

## Đọc kết quả

**Tính là bằng chứng:**

- Payload đúng và payload sai cho **kết quả khác nhau một cách nhất quán**, lặp lại được
- Nhận về dữ liệu mà truy vấn bình thường không trả
- Thông báo lỗi nêu đúng cú pháp SQL kèm mảnh truy vấn

**Không tính:**

- Mã 500 một mình. Rất nhiều thứ gây 500
- Một lần chậm. Xem mục dưới

## Dễ nhầm

- **500 do kiểm tra đầu vào, không phải do parser SQL.** Đọc thân response: lỗi nói về
  kiểu dữ liệu hay về cú pháp truy vấn
- **Chậm do mạng hay do máy.** Một lần `SLEEP` trúng không đủ. Không lặp lại được thì đó là
  khuyết bằng chứng
- **Response đổi kích thước do template**, không do điều kiện đúng sai. Thử một payload
  lành tính cùng độ dài để loại
- **Truy vấn tham số hoá** thì ký tự đặc biệt đi vào như dữ liệu và không gây gì. Đó là
  hành vi đúng
- **Dấu nháy bị escape rồi vọng lại trong response** không phải tiêm SQL. Đó có thể là một
  vấn đề khác, không phải lớp này
- **Nhớ 429.** Gửi nhiều payload liên tiếp dễ chạm hạn mức, và 429 không phải là "payload
  bị chặn"

## Bằng chứng phải có

- `vuln_class`: `INJECTION`
- `operation_key`: khoá của operation
- `parameter`: **tên tham số bị tiêm**. Bắt buộc
- `request_id` và `response_id`: lần gửi payload thật
- `control_request_id` và `control_response_id`: lần gửi payload lành tính, **cùng danh
  tính, cùng mọi thứ khác**
- `differential`: nói rõ payload nào, kết quả nào, và vì sao khác biệt quy về payload chứ
  không về thứ khác. Với phép thử theo thời gian thì nêu số lần lặp và thời gian từng lần
