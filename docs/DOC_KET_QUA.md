# Đọc kết quả một run

Tài liệu này nói cách đọc `findings.json`. Nó là thứ phải đọc trước khi tin hay không tin một
finding, vì **hai finding cùng nằm trong file đó có thể mang hai mức bằng chứng rất khác nhau**.

## Trước mọi thứ khác: `stop_reason` của `run.json`

```bash
python -c "import json;print(json.load(open('runs/<id>/run.json'))['stop_reason'])"
```

| giá trị | nghĩa |
|---|---|
| `done` | agent tự kết thúc. **Chỉ giá trị này nghĩa là run trọn vẹn** |
| `budget` | hết ngân sách. Đây là một kết cục **được thiết kế**, không phải lỗi |
| `max_turns` | chạm trần lượt. Danh sách finding gần như chắc chắn thiếu |
| `refusal` | model từ chối |
| `error` | hỏng. Thường là hạn mức hoặc mục tiêu chết |
| `dang_chay` | run **chưa xong**, hoặc nó đã bị giết bằng tín hiệu nên khối dọn không chạy |

Một `findings.json` của run `max_turns` hay `error` vẫn đọc được, nhưng **đừng đếm nó** như một
phép đo: nó là danh sách dở.

## Hai mức phán quyết

Mỗi finding mang `verdict`, và nó chỉ có hai giá trị:

- **`phan_quyet`**: agent khai rằng nó đã **chứng minh** được. Để khai được giá trị này, finding
  phải đi qua một cửa code tuỳ theo lớp lỗ hổng, xem mục dưới
- **`de_xuat`**: agent khai một **giả thuyết**. Nó thấy dấu hiệu nhưng chưa dựng được chuỗi bằng
  chứng. Đây **không** phải finding hạng hai đáng bỏ, nó là chỗ đáng đọc tay nhất

Đếm `phan_quyet` thì được một con số, đếm cả hai thì được một con số khác, và **hai con số đó trả
lời hai câu hỏi khác nhau**. Nói rõ bạn đang đếm cái nào.

## BẢY mức căn cứ, và CODE tính chúng chứ không phải model

Trường `co_so_phan_quyet` là thứ quan trọng nhất của một finding. **Model không đặt được giá trị
này.** Code đọc kho bằng chứng rồi tự tính, nên nó là một phép đo chứ không phải một lời khai.

Xếp từ **mạnh xuống yếu**. *(Bản trước của mục này ghi "sáu mức" trong khi bảng có bảy dòng, sửa
12/10/2026. Mã nguồn cũng tự lệch ở hai chỗ, một chú thích ghi "năm nhãn" và một docstring đánh số
tới 6 rồi bỏ sót `treo_doi_chung`.)*

| giá trị | nghĩa | đo được? |
|---|---|---|
| `doi_chung_khac_biet` | có cặp đối chứng đổi **đúng một chiều**, và hai response khác nhau đo được | **có** |
| `hieu_ung_doc_lai` | có một request **thứ ba** cho thấy trạng thái đã đổi thật | **có** |
| `treo_doi_chung` | lần gửi chứng minh **không có response**, cộng một đối chứng cùng operation **có** response | **có** |
| `lap_lai_dem_duoc` | kho có đủ số request cùng operation cùng danh tính, không bị chặn | **có** |
| `trang_thai_doi` | cặp đối chứng **không đổi chiều nào** mà hai response vẫn khác | **có** |
| `doi_chung_giong_nhau` | có đủ hai id đối chứng mà **không đo được khác biệt nào** | không |
| `chi_mot_response` | không có gì ngoài một request | không |

Năm giá trị đầu thuộc tập `CO_SO_DO_DUOC` trong `tools/finding.py`. Hai giá trị cuối **không**.

**Một finding `verdict="phan_quyet"` mang `co_so_phan_quyet="chi_mot_response"` là chuyện bình
thường và nó không phải bug.** Lý do: chỉ **bốn** lớp lỗ hổng bị gác bằng cửa code, còn lại thì
`phan_quyet` là lời khai của model. Xem mục kế tiếp.

### Ba tầng thước, và chọn tầng nào là quyết định của bạn

Cùng một `findings.json` cho ba con số khác nhau:

1. **Khớp đáp án**: finding join được với một dòng ground truth theo khoá `(lớp, operation, tham số)`
2. **Khớp và đã phán quyết**: cộng điều kiện `verdict == "phan_quyet"`
3. **Khớp, đã phán quyết, và có căn cứ đo được**: cộng điều kiện `co_so_phan_quyet` thuộc
   `CO_SO_DO_DUOC`

Đo trên một lab thật, ba tầng này cho **6,5 rồi 6,0 rồi khoảng 4,5** trên cùng một bộ run. Nên một
câu kiểu *"tool tìm được 7 lỗ hổng"* chưa nói gì nếu chưa nói nó là tầng nào.

## Lớp nào bị gác bằng code, lớp nào không

Bốn lớp có cửa code chặn `phan_quyet`, tức `co_so_phan_quyet` phải thuộc một tập cho phép riêng của
lớp đó:

`INJECTION`, `SSRF`, `RESOURCE_CONSUMPTION`, `SENSITIVE_BUSINESS_FLOW`.

Ba lớp có cửa đòi cặp đối chứng đổi danh tính: `BOLA`, `BFLA`, `BROKEN_AUTH`.

**Một cửa nữa, và nó bắt ba lớp:** `BOLA`, `BFLA`, `BOPLA` đều khai *"danh tính X làm được thao tác
trên tài nguyên của Y"*. Nếu response chứng minh là **404** thì thao tác đó **không xảy ra**, nên
một `phan_quyet` như vậy bị từ chối. Đo trước khi bật cửa này: 245 finding `phan_quyet` trên 26 thư
mục run, **2** chạm nó, và cả hai là cùng một finding.

Bốn lớp **không có cửa căn cứ**: `BOPLA`, `MISCONFIGURATION`, `INVENTORY`, `UNSAFE_CONSUMPTION`. Với
chúng thì `phan_quyet` không bị cửa **căn cứ** nào chặn, và `co_so_phan_quyet` chỉ là **nhãn** để bạn
đọc. Hai lớp đầu như vậy **có chủ đích**, vì phép chứng minh của chúng là so hai operation chứ không phải hai
danh tính. Hai lớp sau thì chưa ai làm cửa, và đó là một chỗ hở đã biết.

**Chú ý: `BOPLA` không có cửa căn cứ nhưng NÓ CÓ cửa 404.** *(Sửa 12/10/2026: bản trước của mục này
khai `BOPLA` là lớp "không bị gác" không kèm điều kiện, và đó là nói sai. Một lượt đánh giá tài liệu
bằng agent context sạch tìm ra.)* Nên nếu một `BOPLA` `phan_quyet` của bạn bị từ chối, hãy đọc câu
từ chối: rất có thể response chứng minh là 404.

## Trường `evidence`, và cách tra ngược

```json
{
  "request_id": 62,
  "response_id": 62,
  "differential": "...",
  "control_request_id": 63,
  "control_response_id": 63,
  "hieu_ung_request_id": 74,
  "hieu_ung_response_id": 74,
  "observed": {"status": 200, "body_bytes": 57}
}
```

| trường | nghĩa |
|---|---|
| `request_id`, `response_id` | lượt trao đổi **chứng minh**. `response_id` là `null` khi lần gửi đã **treo**, và lúc đó chính cái treo là bằng chứng |
| `differential` | văn xuôi do model viết. **Đây là lời khai**, đọc nó như một lập luận cần kiểm |
| `control_*` | cặp **đối chứng**. Thiếu nó thì không có mức căn cứ nào mạnh |
| `hieu_ung_*` | request thứ ba chứng minh trạng thái đã đổi |
| `observed` | `status` và số byte thân của **cả hai** response, do code đo |

Mọi id ở trên tra ngược được trong `evidence.sqlite`:

```bash
sqlite3 runs/<id>/evidence.sqlite \
  "SELECT id, method, path, identity FROM requests WHERE id = 62"
sqlite3 runs/<id>/evidence.sqlite \
  "SELECT status, length(body) FROM responses WHERE request_id = 62"
```

**Nếu một id không tra ra thì finding đó đã không được nhận từ đầu.** Code kiểm chuyện này lúc nộp,
và nó từ chối finding nào không tra ra. Đó là lý do bạn không cần tự kiểm chuyện tồn tại, chỉ cần
kiểm chuyện **lập luận có đúng không**.

## Ba cột của `run.json` đáng đọc cùng lúc

| cột | vì sao |
|---|---|
| `tu_choi_bang_chung` | số lần `submit_finding` **bị code từ chối**. Đo trên lab: 26 tới 50 phần trăm số lần nộp. Con số 0 ở đây là dấu hiệu đáng ngờ, nó nghĩa là cửa gác chưa bao giờ phải làm việc |
| `findings_duplicate` | số finding bị khử vì trùng khoá |
| `khoang_lang_lon_nhat` | khoảng lặng dài nhất giữa hai lời gọi tool. Nó **đo** chuyện agent đứng yên, nó không chặn |

## Hiện vật sinh bằng code, không do model viết

`poc/<id>.sh`, `poc/<id>.http`, `report.md`, `coverage.json`, `do_phu.md`. Cả năm dựng lại từ
`evidence.sqlite`, nên chúng nói đúng thứ đã xảy ra. Token thật **không** vào `poc/`.

`identities.json` thì **có** token thật của lab. Đó là lý do đừng chia sẻ cả thư mục `runs/`.
