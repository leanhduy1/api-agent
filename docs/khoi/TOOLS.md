# Khối `tools/`: 15 file, 6.386 dòng, **không file nào biết gì về LLM**

Tài liệu cho người **nhận khối này để cải thiện**. Nó nói từng phần hiện triển khai thế nào, cách
tiếp cận đang dùng, bất biến không được làm vỡ, và chỗ còn hở.

## Trách nhiệm, và thứ nó KHÔNG chịu trách nhiệm

**Chịu:** đọc đặc tả, gửi HTTP, quản danh tính, **gác việc nhận finding**, sinh PoC và báo cáo,
lắp prompt, đăng ký tool, verifier replay.

**Không chịu:** gọi model (đó là `backends/`), ghi kho bằng chứng (đó là `proxy/`), chấm điểm (đó là
`eval/`).

**Luật của cả khối:** không file nào trong đây import gì từ `backends/` hay `agent/`, và không file
nào đọc `targets/*/ground_truth.json`. Chiều phụ thuộc là một chiều, và có phép kiểm khoá nó.

## Từng file

| file | dòng | làm gì | phép kiểm |
|---|---|---|---|
| `finding.py` | **1802** | **Trái tim của tool.** Gác việc nhận finding, tính căn cứ phán quyết, khử trùng lặp | `test_finding.py` 69 |
| `ground_truth.py` | 666 | Đọc và kiểm đáp án của một app | `test_ground_truth.py` 61 |
| `spec.py` | 636 | Đọc OpenAPI 3.x, dựng inventory operation, khớp request vào operation | `test_spec.py` 38 |
| `registry.py` | 574 | Sổ tool, **sinh JSON schema từ type hints** | `test_registry.py` 33 |
| `replay.py` | 464 | Verifier replay: gửi lại cặp đối chứng, đòi khác biệt còn đó | `test_replay.py` 28 |
| `http.py` | 423 | Đường chính thức gửi request. Trần thời gian **nằm ở đây** | `test_http.py` 20 |
| `identity.py` | 415 | Credential, đăng nhập, token, làm mới | `test_identity.py` 20 |
| `do_thi.py` | 369 | Đồ thị quan hệ tài nguyên, suy từ đặc tả **bằng code** | `test_do_thi.py` 27 |
| `prompt.py` | 308 | Lắp prompt từ khối rời theo cấu hình | `test_prompt_assembly.py` 44 |
| `xuat.py` | 260 | `findings.csv` và `report.md` | `test_xuat.py` 13 |
| `noi_dung_ngoai.py` | 130 | Bọc nội dung do **bên ngoài** kiểm soát trước khi vào context | |
| `bao_phu_import.py` | 132 | Bao đóng theo import, dùng cho vân tay mã | |
| `budget.py` | 119 | Ngân sách một run, tính theo **số request HTTP** | `test_budget.py` 17 |
| `report_safety.py` | 88 | Ba hàm phải có **trước** mọi exporter | |

## Cách tiếp cận của từng phần

### `finding.py`: bốn phép kiểm mà CODE làm thay, model không lách được

Đây là lý do tồn tại của cả tool. Nếu `evidence` là văn xuôi do model viết thì một model đọc đặc tả
rồi phán *"endpoint này nhiều khả năng có BOLA"* sẽ được chấm là phát hiện đúng **dù chưa gửi
request nào**, và lúc đó hiệu số giữa cấu hình đầy đủ với cấu hình "không có công cụ" không đo được
cái nó định đo.

**Bốn NHÓM LUẬT, theo thứ tự chạy.** Nói "nhóm" chứ không phải "cửa" có lý do: `finding.py` có **36** chỗ
`raise FindingRejected`, trong đó `_submit` có **7** và `_check_evidence` có **6**. Bốn mục dưới đây
là bốn **loại** điều kiện, không phải bốn chỗ từ chối. *(Sửa 12/10/2026 sau một lượt đánh giá tài
liệu đếm ra con số thật.)*

1. **Mọi id phải tra ra** trong SQLite của proxy. Không tra ra thì từ chối
2. **Request chứng minh phải thuộc đúng `operation_key`** đã khai, khớp qua `spec.match_request`
3. **Cặp đối chứng phải đổi đúng MỘT chiều**: danh tính, tải, hoặc operation. Đổi hai chiều thì
   khác biệt quan sát được không quy về chiều nào
4. **Căn cứ do code tính**, không do model khai. Xem `docs/DOC_KET_QUA.md` cho sáu mức

**Cửa gác theo lớp, và đây là chỗ cần hiểu trước khi sửa:**

| nhóm | lớp | cửa |
|---|---|---|
| đòi đối chứng đổi **danh tính** | `BOLA`, `BFLA`, `BROKEN_AUTH` | `LOP_CAN_DOI_CHUNG` |
| đòi căn cứ thuộc tập **riêng của lớp** | `INJECTION`, `SSRF`, `RESOURCE_CONSUMPTION`, `SENSITIVE_BUSINESS_FLOW` | `CO_SO_DO_DUOC_THEO_LOP` |
| đòi thao tác **đã xảy ra**, tức response chứng minh **không được là 404** | `BOLA`, `BFLA`, **`BOPLA`** | `LOP_DOI_THAO_TAC_XAY_RA` |
| **không cửa căn cứ nào** | `BOPLA`, `MISCONFIGURATION`, `INVENTORY`, `UNSAFE_CONSUMPTION` | |

**`BOPLA` ở cả hai hàng cuối, và đó không phải lỗi gõ:** nó không có cửa **căn cứ**, nhưng nó
**có** cửa 404. *(Sửa 12/10/2026: bản trước của bảng này chỉ có hàng cuối và khai `BOPLA` là "không
bị gác", nên nó nói sai. Một lượt đánh giá tài liệu bằng agent context sạch tìm ra, và nó nói đúng
hậu quả: người nhận khối tin bảng đó thì không hiểu vì sao một `BOPLA` `phan_quyet` bị từ chối.)*

Cửa 404 có lý do đo được: ba lớp đó đều khai *"danh tính X làm được thao tác trên tài nguyên của
Y"*, và một 404 nghĩa là máy chủ nói nó **không tìm thấy** tài nguyên, nên không có gì để nói về
phân quyền. Đo trước khi bật: 245 finding `phan_quyet` trên 26 thư mục run, **2** chạm nó.

`MISCONFIGURATION` và `BOPLA` không có cửa **căn cứ** là **có chủ đích**: phép chứng minh của chúng
là so **hai operation** chứ không phải hai danh tính, ví dụ lấy một endpoint liệt kê làm đối chứng cho một
endpoint debug. `INVENTORY` và `UNSAFE_CONSUMPTION` thì **chưa ai làm cửa**, và đó là chỗ hở, xem
mục dưới.

### `spec.py`: parse thật, và đó là một lần cố ý đi khác Strix

Strix **cố ý không** parse đặc tả, nó chỉ nhận dạng file rồi để agent đọc file thô. Cách đó không
mất gì vì model thấy nguyên bản, nhưng nó cũng **không cho ai chứng minh độ phủ bằng máy**. Ở đây độ
phủ là một con số phải chứng minh được, nên phải parse. Giá phải trả: một đặc tả hỏng hoặc dùng
tính năng lạ sẽ làm tool kén hơn.

`match_request(method, path)` là hàm quan trọng nhất của file, vì nó là thứ cho phép hai đường dẫn
**khác nhau** thuộc **cùng** một operation, ví dụ `/users/v1/alice` và `/users/v1/bob` cùng map vào
khuôn `/users/v1/{username}`.

### `http.py`: ba việc mà `curl` không tự làm

Agent **có shell** nên nó gõ được `curl`. Đó là lý do kho bằng chứng đặt ở proxy chứ không phải ở đây. File này
là lớp tiện dụng, cộng ba việc:

- **Nhận `as_identity`, không nhận header `Authorization` thô.** Agent chọn *ai* gửi, không chọn
  *gửi gì* ở chỗ xác thực. Đây là điều kiện để phép đối chứng đổi danh tính có nghĩa
- **Tự làm mới token** rồi gửi lại **đúng một lần** khi mục tiêu trả một mã trong `refresh_on`
- **Đếm số lần gửi**, tách riêng số lần gửi **ném**. Hai bộ đếm vì một lần kết nối hỏng không để
  lại dòng nào trong kho, và gộp chúng làm một phép đẳng thức của bộ kiểm setup đỏ sai lý do

**Trần thời gian 20 giây nằm ở file này**, không ở proxy. Hệ quả quan trọng: khi mục tiêu treo thì
chính client này hết giờ và đóng kết nối, nên proxy chỉ thấy **client ngắt**.

### `identity.py`: mỗi danh tính một ô riêng, không chia sẻ trạng thái

Nếu token của hai danh tính lẫn vào nhau thì **mọi finding BOLA đều sai mà không có gì báo lỗi**.
Nên module giữ mỗi danh tính trong một ô riêng. `refresh_on` mặc định chỉ `401`, nhưng không phải
API nào cũng dùng 401, nên nó khai được theo app.

### `registry.py`: hai luật

1. **`call` không bao giờ ném ra ngoài.** Mọi lỗi thành một `ToolResult` có `is_error`, vì lỗi của
   tool là **thông tin gửi ngược cho model** chứ không phải một sự cố của chương trình. Model đọc được lỗi thì
   nó sửa và thử lại, còn một exception lọt ra thì làm sập cả run
2. **Schema sinh từ type hints**, không khai tay. Khai tay thì schema lệch khỏi chữ ký mà không ai
   biết

### `noi_dung_ngoai.py`: tách lời harness khỏi byte của mục tiêu

Kết quả tool về cho model dưới dạng JSON hai khoá: `harness` cho thứ harness tự đo, `ngoai` cho thứ
mục tiêu viết ra. **JSON chứ không phải một dấu phân cách**, vì một dấu phân cách bất kỳ là chuỗi mà mục tiêu
gõ được, kể cả một nonce ngẫu nhiên, vì nonce nằm trong context nên mục tiêu đọc được nó.

### `replay.py`: tất định, không có model nào tham gia

Gửi lại cặp đối chứng và đòi khác biệt **đúng hướng**. Kết quả mang nhãn `nguon: may_do`, khác
`judge.json` mang `model_tu_khai`. **Bốn** trạng thái chứ không phải hai, và trạng thái `khong_chay_duoc` tách
riêng cố ý: gộp một sự cố hạ tầng vào `unverified` là để một lỗi vận hành đi vào bảng kết quả dưới
dạng một finding đáng ngờ.

**Mặc định tắt**, vì replay gửi lại request thật nên với lỗ hổng **ghi** nó làm bẩn mục tiêu.

## Bất biến: làm vỡ một trong bốn câu này là làm vỡ tool

1. **Model không đặt được `co_so_phan_quyet`.** Nó là trường do code tính
2. **Không id bằng chứng nào được nhận mà không tra ra trong kho**
3. **Chiều phụ thuộc một chiều:** `tools/` không import `agent/` hay `backends/`, và không đọc đáp án
4. **Mỗi lần từ chối phải trả về một câu chỉ đường đi tiếp**, không chỉ nói sai. Đây không phải
   chuyện lịch sự, nó là chuyện tỷ lệ nộp lại thành công

## Chỗ đã sập thật, đừng dẫm lại

| chuyện | hậu quả đo được |
|---|---|
| Áp luật đối chứng của `BOLA` cho **mọi** lớp | **từ chối** đúng cặp đối chứng mà 6 skill dạy, **52 lần trên 11 lượt chạy**, và **4 trên 7** lượt mất hẳn một dương tính thật |
| Cửa `parameter` đòi tên thuộc bề mặt đặc tả, trong khi skill dạy đọc **header** | 4 lần bị từ chối, và một lần model đổi `parameter` sang **một giá trị sai mà hợp lệ**, tức nó đổi khoá đối chiếu và bộ chấm không có cách nào báo |
| Cửa "đối chứng cùng operation" so **đường dẫn thô** | mọi phép tiêm ở **tham số đường dẫn** không nộp được cặp đối chứng, vì payload nằm trong chính đường dẫn. 4 trên 6 lượt chỉ đạt `de_xuat` dù đã dựng bốn cặp đối chứng |
| `_so_chieu_doi` đếm khác biệt đường dẫn là chiều **operation** | một cặp đổi payload ở **cả** đường dẫn **lẫn** thân request đếm ra 2 chiều rồi bị từ chối oan |
| Ngưỡng lặp lại hiệu chỉnh trên **một** lớp, dùng cho lớp khác | `lap_lai_dem_duoc` thành căn cứ cho `INJECTION`, mà "gửi 5 lần tới cùng chỗ" là hành vi fuzz bình thường |

**Mẫu chung của năm dòng trên: một cửa chặn đúng đường mà harness DẠY agent đi.** Khi bạn thêm hay
siết một cửa, câu hỏi đầu tiên là *"skill nào đang dạy agent làm việc mà cửa này sẽ từ chối"*.

## Chỗ còn hở, biết mà chưa làm

1. **Bốn lớp không có cửa nào**, và `INVENTORY` **có** một dòng đáp án. Nên nó là một lớp ăn điểm
   được mà vừa không có cửa vừa không nằm trong danh sách ngoại lệ cố ý
2. **Lỗ hổng ĐỌC mức đối tượng không có căn cứ đúng.** Với chúng, bằng chứng là hai response
   **giống hệt nhau**, tức người ngoài thấy y như chủ sở hữu. Mà bảng căn cứ xếp `doi_chung_giong_nhau`
   gần **đáy**. Đo được: một dòng đáp án đạt phán quyết **6/6** mà có căn cứ **0/6**, cả sáu cùng
   nhãn đó. Đề xuất đang có: một căn cứ mới đòi ba điều kiện, trong đó điều kiện ba là *"thân response
   chứa username của một danh tính khác danh tính đã gửi"*, đo được từ `configs/`. Chỗ yếu của nó:
   một endpoint liệt kê **công khai theo thiết kế** cũng thoả, nên nó cần siết thêm
3. **`harness` kiểm lần đọc lại CÓ THẬT, không kiểm nó ĐÚNG.** Đó là việc của replay, mà replay mặc
   định tắt
4. **`UNSAFE_CONSUMPTION` có 0 dòng đáp án**, nên lớp đó chưa bao giờ được đo

## Sau khi sửa, kiểm thế nào

### Bộ phép kiểm đơn vị KHÔNG đi kèm bản phát hành này, và đây là chỗ bạn bị chặn

**Đích `check` không có trong `Makefile` của bản phát hành, và thư mục `tests/` không đi kèm.** Mọi
con số phép kiểm trong tài liệu này là số của **cây nguồn** của nhóm phát triển, không phải thứ bạn
chạy được.

Lý do nó bị loại, và nó là lý do thật chứ không phải một lựa chọn tuỳ tiện: **83 trên 115 file phép kiểm phụ
thuộc hiện vật đo đạc của đồ án**, tức thư mục `runs/` cùng các bản ghim trong `docs/`, và 58 file
phụ thuộc những script đo đạc cũng không đi kèm. Đưa cả `tests/` vào sẽ cho một bộ phép kiểm **đỏ
phần lớn** vì thiếu dữ liệu, và một bộ kiểm đỏ sẵn thì không ai đọc.

**Đường kiểm thật sự có trên bản phát hành này:**

```bash
.venv/bin/python -m agent run --help          # nạp được mọi module, 0 giây
make check-proxy                              # chokepoint và phép đếm request. CẦN Docker
make check-sandbox                             # cách ly container. CẦN Docker
make check-run                                 # end-to-end hai pha trên lab thật. CẦN Docker
make truoc-khi-chay                            # tiền kiểm hạn mức
```

Cộng một lượt `--backend scripted` trên lab thật, **0 usd**, và đó là vòng phản hồi nhanh nhất bạn
có: nó kiểm prompt lắp đúng, tool đăng ký đúng, kho bằng chứng ghi được, và cửa finding còn hoạt
động.

**Nếu bạn nhận khối này để sửa thật thì xin `tests/` từ nhóm phát triển.** Không có nó, cách duy
nhất biết bạn sửa đúng là một lượt chạy thật, và lượt đó tốn hạn mức.


`make check-run` **pha hai là một phép thử ÂM**: nó chạy một kịch bản nộp một finding không chứng
minh được và đòi nó **bị từ chối**. Nếu bạn nới một cửa thì pha này là chỗ phát hiện ra.

**Mọi thay đổi ở `finding.py` nên có một phép kiểm đi qua backend `scripted` trước khi nó được tin**,
vì `scripted` 0 usd nên vòng phản hồi là vài giây.

### Và một luật của repo áp cho khối này

Một phép kiểm **chống trôi**, tức loại khoá một tính chất chứ không phải kiểm hành vi một hàm, phải mang trong
docstring một dòng `Phép đột biến:` nói đã **cố ý phá** tính chất đó bằng cách nào và phép kiểm đã
**đỏ**. Chạy bằng `python scripts/dot_bien.py`, đừng chạy bằng tay: vòng làm tay bằng `cp` cho kết
quả **sai cả hai chiều**, và chiều báo xanh một phép đột biến không bắt được là chiều không ai thấy.

Đã có **hai** phép đột biến trong repo này được khai mà khi chạy thật thì **không bắt**. Cả hai đều
vì phép kiểm chạm một **dấu hiệu** của tính chất thay vì chính nó.
