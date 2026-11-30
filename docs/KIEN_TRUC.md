# Kiến trúc: mười gói, và một request đi qua chúng thế nào

Tài liệu này là **bản đồ**: nó trả lời *"sửa ở đâu"*. Nó **không** trả lời *"phần này hiện
triển khai thế nào"*.

**Nếu bạn được giao một khối để cải thiện thì đọc tài liệu của khối đó**, trong `docs/khoi/`. Mỗi
file nói cách tiếp cận đang dùng và vì sao, bất biến không được làm vỡ, **chỗ đã sập thật** kèm hậu
quả đo được, chỗ còn hở, và cách kiểm sau khi sửa.

| khối | file | quy mô |
|---|---|---|
| `tools/` | **`khoi/TOOLS.md`** | 15 file, 6.386 dòng. Trái tim là `finding.py` với 1.802 dòng |
| `proxy/` và `sandbox/` | **`khoi/PROXY_SANDBOX.md`** | 8 file, 2.127 dòng. Khối **dễ làm vỡ chốt thiết kế nhất** |
| `agent/` và `backends/` | **`khoi/AGENT_BACKENDS.md`** | 15 file, 6.135 dòng. Chỗ mọi thứ gặp nhau |
| `eval/` | **`khoi/EVAL.md`** | 32 file, 7.181 dòng *(số của cây nguồn, bản phát hành ít hơn 2 file đo đạc)*. Khối **duy nhất** được đọc đáp án |
| `prompts/` và `skills/` | **`khoi/PROMPT_SKILL.md`** | 67 file dữ liệu, 0 dòng Python |

Người chỉ **chạy** tool thì `README.md` cộng `docs/DOC_KET_QUA.md` và `docs/XU_LY_SU_CO.md` là đủ.

*(Sửa 12/10/2026: bản trước viết "`README.md` là đủ", và một lượt đánh giá chỉ ra nó không đúng. Hai
câu hỏi mà người **chạy** tool sẽ gặp lại chỉ có câu trả lời trong tài liệu dành cho người **sửa**:
vì sao không dùng `mtime` của `run.json` để đoán lượt nào đang chạy, và trần thời gian của một
request nằm ở đâu. Chỗ sai là ở đường đọc, không ở nội dung.)*

## Ba chốt thiết kế, đọc trước khi sửa bất cứ gì

Ba câu dưới đây là thứ cả kiến trúc dựng để giữ. Sửa một chỗ làm vỡ một trong ba câu này thì nó
không còn là cùng một tool nữa.

1. **Proxy là chokepoint DUY NHẤT, và nó cũng là kho bằng chứng.** Mọi request của agent đi qua
   `proxy/`, và `proxy/` là nơi duy nhất ghi `evidence.sqlite`. Nên không có đường nào để một
   request tới mục tiêu mà không để lại dấu, và cũng không có đường nào ghi một dấu mà không gửi
   request thật
2. **Finding do CODE gác, không do model khai.** `tools/finding.py` tra từng id bằng chứng trong
   kho, từ chối finding nào không tra ra, và **tự tính** `co_so_phan_quyet`. Model không đặt được
   trường đó
3. **Hướng dữ liệu một chiều với đáp án.** Không file nào trong `agent/`, `tools/`, `backends/`,
   `proxy/`, `sandbox/` được đọc `targets/*/ground_truth.json`. Bộ chấm ở `eval/` thì đọc. Vi phạm
   chiều này làm mọi phép đo mất nghĩa, và có một phép kiểm khoá nó

## Mười gói

| gói | vai trò | biết gì về LLM |
|---|---|---|
| `tools/` | module Python thuần: đặc tả, HTTP, danh tính, finding, PoC, báo cáo | **không gì** |
| `proxy/` | addon mitmproxy. Chokepoint, chính sách allowlist, kho bằng chứng | không |
| `sandbox/` | container của agent, mạng `--internal`, CA cert | không |
| `prompts/` | khối prompt, mỗi khối một file, lắp theo cấu hình | là dữ liệu |
| `skills/` | kho skill markdown theo lớp lỗ hổng | là dữ liệu |
| `configs/` | cấu hình môi trường từng app: `base_url`, danh tính, trần | là dữ liệu |
| `targets/` | đặc tả OpenAPI và script dựng lab | là dữ liệu |
| `backends/` | `scripted` cho test, `agent_sdk` mặc định, `litellm`/`litellm_coord` dự phòng | **có** |
| `agent/` | vòng đời một run: lắp prompt, đăng ký tool, ghi hiện vật | **có** |
| `eval/` | độ phủ, bộ chấm, ma trận đo đạc | không |

**`eval/` không bỏ được** dù trông như đồ đo: `agent/record.py` gọi `eval.do_phu.dung_ma_tran` ở
cuối mỗi run để dựng ma trận độ phủ.

## Một lời gọi tool đi đâu

```
model gọi  http_request(method, path, as_identity)
    │
    ├─ agent/tools.py        kiểm đối số, chặn credential đi ngoài `as_identity`
    │                        bọc kết quả bằng tools/noi_dung_ngoai.py để tách
    │                        lời harness khỏi byte của mục tiêu
    ├─ tools/http.py         gắn token của danh tính, gắn header nguồn, gửi
    │                        qua proxy. Trần thời gian 20 giây nằm Ở ĐÂY
    ├─ proxy/addon.py        hook `request`:  ghi dòng `requests`, gán request_id
    │                        chính sách:      allowlist rút từ `servers` của đặc tả
    │                        hook `response`: ghi dòng `responses`
    │                        hook `error`:    ghi dòng `ket_cuc` khi không có response
    ├─ mục tiêu              trả lời, hoặc không
    └─ về model              status, request_id, response_id, thân đã cắt
```

`request_id` về cho model **qua header của response**. Hệ quả: một lần gửi **treo** thì model không
có cách nào biết id của nó, và đó là lý do tool `evidence_timeout` tồn tại.

## Một finding đi đâu

```
model gọi  submit_finding(vuln_class, operation_key, parameter, verdict, evidence)
    │
    ├─ tools/finding.py  _check_evidence
    │   ├─ mọi id phải tra ra trong kho, nếu không thì TỪ CHỐI
    │   ├─ request chứng minh phải thuộc đúng `operation_key` đã khai
    │   ├─ với bốn lớp bị gác: đối chứng phải cùng operation của ĐẶC TẢ
    │   ├─ cặp đối chứng phải đổi ĐÚNG MỘT chiều: danh tính, tải, hay operation
    │   └─ host ngoài allowlist không dùng được làm bằng chứng
    ├─ _co_so_phan_quyet  code TÍNH căn cứ từ kho, xếp từ mạnh xuống yếu
    ├─ cửa theo lớp       `phan_quyet` của bốn lớp đòi căn cứ thuộc tập của lớp đó
    └─ khử trùng lặp      theo khoá `(lớp, operation, tham số)`
```

Mỗi lần từ chối đều trả về một câu **chỉ đường đi tiếp**, không chỉ nói sai. Con số đếm chúng vào
`run.json` ở trường `tu_choi_bang_chung`.

## Chỗ nào sửa cho việc gì

| muốn làm | sửa ở |
|---|---|
| thêm một app mục tiêu | `configs/`, `targets/`, xem `docs/THEM_MUC_TIEU.md` |
| thêm một lớp lỗ hổng, hay dạy agent một phương pháp | `skills/`, `prompts/`, xem `docs/MO_RONG_SKILL.md` |
| đổi luật nhận bằng chứng | `tools/finding.py`. **Đọc hết docstring trước**, mỗi cửa ở đó có một lý do đo được |
| đổi chính sách mạng | `proxy/addon.py` cộng `sandbox/`. Đây là chỗ dễ làm vỡ chốt 1 nhất |
| đổi cách đếm hay cách chấm | `eval/` |
| thêm một tool cho model | `agent/tools.py`. Docstring **không** tới model, chỉ phần dưới `Args:` tới |

## Hai chỗ dễ sập mà không báo lỗi

**Một, docstring của tool không tới model.** `tools/registry.py` dựng schema từ chữ ký hàm và phần
dưới `Args:`. Một lời dặn quan trọng viết trong thân docstring sẽ **không bao giờ** đến model. Muốn
nó đến thì đặt vào mô tả tham số, hoặc vào kết quả trả về của chính tool.

**Hai, một tham số không có giá trị mặc định là tham số BẮT BUỘC trong schema.** Nên nếu bạn muốn
model được phép bỏ trống một trường, nó phải có default, không chỉ cần kiểu `| None`.

## Backend nào cho việc gì

| backend | dùng khi | tốn hạn mức |
|---|---|---|
| `scripted` | test, CI, phép thử âm. Phát lại một kịch bản JSON viết sẵn | **không** |
| `agent_sdk` | chạy thật. Mặc định của mọi phép đo | có |
| `litellm` | dự phòng cho model khác, một agent. **Đường tích hợp thật chưa chạy lần nào** | có |
| `litellm_coord` | như `litellm`, cộng điều phối động qua tool `giao_viec` (tuần tự, không song song). Cũng **chưa chạy thật** | có |

`scripted` là lý do bộ phép kiểm chạy được mà không tốn gì. Mọi thay đổi ở `tools/finding.py` nên
có một phép kiểm đi qua `scripted` trước khi nó được tin.
