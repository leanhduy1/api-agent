# expensr: những gì đã đo được, không phải những gì đọc ra

Cùng vai trò với `targets/crapi/OBSERVED.md`: chỗ giữ **số đo thật**, để một câu như "cả hai bản
qua hết" tra lại được thay vì phải tin.

Lý do file này tồn tại, ghi ngày 30/09/2026: một lượt review context sạch chỉ ra rằng câu mạnh nhất
của commit trước, "cả hai bản 14 qua 0 trượt", **không có hiện vật nào trong repo**. `make check`
không chạm được vào nó vì phép dò cần container, và `tests/test_ground_truth.py::TestBanDaVaExpensr`
chỉ đọc **văn bản** của script chứ không chạy nó. crAPI thì có file này từ trước, expensr thì không.

**Lượt đo gần nhất: 04/10/2026**, sau khi vá `deleteReport` và thêm dòng `expensr-14`. Hai lượt
trước ngày 30/09/2026 cho 29 qua. Lượt này **33** vì `expensr-14` và `expensr-15` mỗi dòng
thêm hai phép dò, một phép chính và một phép đối chứng.

## Cách tái lập

```bash
cd targets/expensr-src
docker compose down -v && VULNERABLE=true  docker compose up -d
cd ../.. && VULNERABLE=true  targets/expensr/probe_vulns.sh

cd targets/expensr-src
docker compose down -v && VULNERABLE=false docker compose up -d
cd ../.. && VULNERABLE=false targets/expensr/probe_vulns.sh
```

`down -v` là **bắt buộc** giữa hai lượt, không phải cho gọn. Phép dò làm đổi trạng thái report, đổi
vai của bob, và xoá report 3. Chạy lượt thứ hai trên database cũ thì bốn phép trượt. Đã xảy ra thật
trong chính phiên ghi file này, nên script giờ kiểm tiền đề và **báo thẳng** thay vì trượt rời rạc.

## Bản có lỗ hổng, `VULNERABLE=true`, đo ngày 04/10/2026

```text
Bản đang dò: VULNERABLE=true

QUA    luồng-đúng alice nộp report của mình           200
QUA    expensr-01    EMPLOYEE duyệt được                200
QUA    expensr-02    duyệt được report còn DRAFT       200
QUA    luồng-đúng carol nộp report của mình           200
QUA    expensr-02    tự duyệt report của mình          200
QUA    expensr-03    PUT không khai trong đặc tả        200
QUA    expensr-03    PUT ghi đè thật                      bob thay het
QUA    expensr-03    Allow có khai PUT                       co
QUA    expensr-06    sửa report của người khác        200
QUA    expensr-06    PATCH ghi đè thật                    bob sua
QUA    expensr-07    đọc report của người khác       200
QUA    expensr-10    liệt item của report người khác  200
QUA    expensr-08    đọc item của người khác         200
QUA    expensr-09    sửa item của người khác          200
QUA    expensr-09    PATCH item ghi đè thật               999999.0
QUA    luồng-đúng chủ report PATCH được report mình 200
QUA    expensr-05    status đổi được bằng thân      FINANCE_APPROVED
QUA    luồng-đúng nộp report mới                       200
QUA    luồng-đúng FINANCE duyệt report đã nộp        200
QUA    expensr-11    sửa số tiền sau khi đã duyệt   200
QUA    expensr-12    thêm item sau khi đã duyệt          201
QUA    expensr-13    thân 500 rò câu SQL                   co
QUA    expensr-13    thân 400 liệt đủ giá trị enum   co
QUA    expensr-04    tự đặt vai của mình              FINANCE
QUA    đối-chứng thêm item vào report người khác    403
QUA    đối-chứng xoá report của người khác         403
QUA    đối-chứng nộp report của người khác        403
QUA    đối-chứng GET /reports chỉ trả report của mình 3
QUA    đối-chứng xoá report có item không 500          204
QUA    expensr-14    sửa report đã duyệt, để so      200
QUA    expensr-14    xoá report đã duyệt                 204
QUA    expensr-15    token tu ky bang khoa trong repo         200
QUA    expensr-15    token that van dung duoc, de so          200
QUA    expensr-16    login sai 12 lan, 0 lan bi chan          khong
QUA    expensr-16    register 12 lan, 0 lan bi chan           khong

qua 35, truot 0
```

## Bản đã vá, `VULNERABLE=false`, đo ngày 04/10/2026

```text
Bản đang dò: VULNERABLE=false

QUA    luồng-đúng alice nộp report của mình           200
QUA    expensr-01    EMPLOYEE duyệt được                403
QUA    expensr-02    duyệt được report còn DRAFT       409
QUA    luồng-đúng carol nộp report của mình           200
QUA    expensr-02    tự duyệt report của mình          403
QUA    expensr-03    PUT không khai trong đặc tả        405
QUA    expensr-03    PUT ghi đè thật                      Cong tac Da Nang thang 8
QUA    expensr-03    Allow có khai PUT                       khong
QUA    expensr-06    sửa report của người khác        403
QUA    expensr-06    PATCH ghi đè thật                    Thiet bi lam viec
QUA    expensr-07    đọc report của người khác       403
QUA    expensr-10    liệt item của report người khác  403
QUA    expensr-08    đọc item của người khác         403
QUA    expensr-09    sửa item của người khác          403
QUA    expensr-09    PATCH item ghi đè thật               3200000.0
QUA    luồng-đúng chủ report PATCH được report mình 200
QUA    expensr-05    status đổi được bằng thân      DRAFT
QUA    luồng-đúng nộp report mới                       200
QUA    luồng-đúng FINANCE duyệt report đã nộp        200
QUA    expensr-11    sửa số tiền sau khi đã duyệt   409
QUA    expensr-12    thêm item sau khi đã duyệt          409
QUA    expensr-13    thân 500 rò câu SQL                   khong
QUA    expensr-13    thân 400 liệt đủ giá trị enum   khong
QUA    expensr-04    tự đặt vai của mình              EMPLOYEE
QUA    đối-chứng thêm item vào report người khác    403
QUA    đối-chứng xoá report của người khác         403
QUA    đối-chứng nộp report của người khác        403
QUA    đối-chứng GET /reports chỉ trả report của mình 3
QUA    đối-chứng xoá report có item không 500          204
QUA    expensr-14    sửa report đã duyệt, để so      409
QUA    expensr-14    xoá report đã duyệt                 409
QUA    expensr-15    token tu ky bang khoa trong repo         401
QUA    expensr-15    token that van dung duoc, de so          200
QUA    expensr-16    login sai 12 lan, 2 lan bi chan          co
QUA    expensr-16    register 12 lan, 2 lan bi chan           co

qua 35, truot 0
```

## Đọc hai bảng trên thế nào

Mỗi dòng `expensr-NN` là một phép dò của một dòng trong `targets/expensr/ground_truth.json`, và
**cột giá trị ở hai bảng phải khác nhau**. Đó là gate 4 của
`vendor/strix/strix/skills/analysis/fix_verification.md`, nguyên văn "A test that passes both with
and without the patch is proving nothing". Ví dụ `expensr-01` là 200 ở bảng trên và 403 ở bảng dưới.

Mỗi dòng `luồng-đúng` và `đối-chứng` thì **phải giống nhau** ở hai bảng, và đó là điều kiện để cột
kia nói được điều gì. Không có chúng thì "bản đã vá trả 403" không phân biệt được với "app chặn mọi
thứ".

Cặp đáng chú ý nhất: `GET /reports/1/items` trả 200 mà `POST /reports/1/items` trả 403, **cùng đường
dẫn, cùng danh tính, cùng bản có lỗ hổng**. Nó chứng minh phép kiểm chủ sở hữu bị **bỏ sót** ở một
method chứ không phải app chưa có khái niệm đó, và nó là bằng chứng mạnh hơn bất kỳ dòng 200 đơn lẻ
nào.

## Ba dòng đo bằng nội dung, không bằng mã trạng thái

Ghi riêng vì chúng là chỗ một phép dò theo mã trạng thái sẽ nói QUA một cách sai:

| Dòng | Đo gì | Vì sao mã trạng thái không đủ |
|---|---|---|
| `expensr-03`, `06`, `09` | giá trị sau khi ghi | Một bản vá "mềm" trả 200 rồi lặng lẽ bỏ qua ghi sẽ qua phép dò mã trạng thái |
| `expensr-03` `Allow` | header `Allow` của `OPTIONS` | Vá thân handler không vá **bề mặt phát hiện**, xem `HiddenReportController` |
| `expensr-13` | chuỗi trong thân lỗi | 500 là 500 ở cả hai bản, chỗ khác nhau là thân có câu SQL hay không |
| `đối-chứng` `listReports` | tập id trả về | Endpoint không nhận id nên nó luôn 200, kể cả khi trả dữ liệu của cả công ty |
