# Khối `agent/` và `backends/`: 15 file, 6.135 dòng. Vòng đời một run, và chỗ duy nhất biết LLM

Tài liệu cho người **nhận khối này để cải thiện**. Đặc điểm của khối: nó là chỗ **mọi thứ khác gặp
nhau**, nên một thay đổi ở đây lan xa hơn mọi khối khác.

## Trách nhiệm

**`agent/`:** vòng đời một run. Thứ tự dựng tài nguyên, lắp prompt, đăng ký tool cho model, ghi hiện
vật, in tiến độ, và một validator judge.

**`backends/`:** **thứ duy nhất trong repo biết tới LLM.** Mọi module khác làm việc với các kiểu ở
`backends/base.py`, nên đổi backend không kéo theo sửa tool hay sửa bộ chấm.

## Từng file

| file | dòng | làm gì | phép kiểm |
|---|---|---|---|
| `agent/runner.py` | **1147** | Ghép mọi thứ thành một run. **Chỗ duy nhất biết thứ tự dựng** | `test_runner.py` 44 |
| `agent/record.py` | **1086** | Sổ ghi: `findings.json`, `run.json`, `poc/`. Vân tay mã | `test_record.py` 42 |
| `agent/tools.py` | 438 | Đăng ký tool cho model. **Chỗ `tools/` gặp backend** | trong nhiều file |
| `agent/doi_chieu.py` | 397 | Khớp sổ tool call với transcript để biết **agent nào** gọi | `test_doi_chieu.py` 33 |
| `agent/cli.py` | 296 | Dòng lệnh, cộng cổng tập giữ kín | `test_cli.py` 17 |
| `agent/judge.py` | 267 | Validator judge: một lượt model **context sạch** chấm một finding | `test_judge.py` 14 |
| `agent/tien_do.py` | 229 | In tiến độ ra **stderr** | `test_tien_do.py` 14 |
| `backends/agent_sdk.py` | **876** | Backend `claude-agent-sdk`, mặc định | `test_agent_sdk_translate.py` 43 |
| `backends/sdk_options.py` | 572 | Cấu hình SDK, và **cách đọc chi phí cho đúng** | `test_agent_sdk_options.py` 41 |
| `backends/base.py` | 450 | Kiểu dữ liệu chung. Biên giới với LLM | |
| `backends/litellm.py` | | Backend dự phòng: một agent (`LitellmBackend`) hoặc điều phối động qua tool `giao_viec` (`LitellmCoordBackend`, thêm 30/11/2026). **Đường thật chưa chạy lần nào** | không đi kèm bản này, xem "Bộ phép kiểm đơn vị" dưới |
| `backends/scripted.py` | 118 | Phát lại tool call viết sẵn. **0 token** | `test_scripted_backend.py` 8 |

## Cách tiếp cận của từng phần

### `runner.py`: thứ tự dựng, và thứ tự HẠ mới là chỗ khó

Dựng: đặc tả, danh tính, kho bằng chứng, ngân sách, sổ tool, prompt, backend, sổ ghi.

**Thứ tự hạ ở `finally` có lý do:** ghi sổ kết quả **trước** khi đóng kho bằng chứng. Đóng kho trước
thì `poc_script` không còn đọc được request để sinh PoC. Hình dạng này lấy từ Strix.

**Hệ quả bạn phải biết:** nếu run bị giết bằng tín hiệu thì khối `finally` **không chạy**, nên
`run.json` đứng ở `stop_reason="dang_chay"` với `turns=0` mãi mãi, cộng một container sandbox sống
tiếp. Đó là lý do **đừng bọc một run trong `timeout`**.

### `record.py`: ghi NGAY sau mỗi finding, không đợi cuối run

Một run tốn hạn mức và chạy 25 tới 50 phút, nên một lần backend timeout là mất sạch nếu chỉ ghi ở
cuối. Strix cũng ghi lại toàn bộ artifact sau mỗi lần add.

**Nhưng `run.json` thì cố ý KHÔNG flush mỗi lời gọi tool**, vì viết lại cả file vài trăm lần là tốn
vô ích. Hệ quả có thật: một run **đang bận** gọi tool suốt mười phút **không nhích** `mtime` của
`run.json` một lần nào, còn một run **vừa kết thúc** thì nhích. Nên đừng dùng `mtime` của `run.json`
để đoán run nào đang chạy.

**`code_sha256`:** vân tay nội dung của cây mã hành vi, ghi vào mỗi `run.json`. Hai run mang hai vân
tay khác nhau **không so được với nhau**. `tools/bao_phu_import.py` tính bao đóng theo import để
biết file nào thuộc phạm vi vân tay.

### `agent/tools.py`: ba luật của bề mặt tool

1. **Mọi kết quả bị chặn kích thước**, không chỉ HTTP. Inventory operation của một app sau khi nở
   `allOf` đủ lớn để phá context trong **một** lời gọi
2. Kết quả đi qua `tools/noi_dung_ngoai.py` để tách lời harness khỏi byte của mục tiêu
3. **Credential không đi vào ngoài `as_identity`**

**Hai cái bẫy của file này, và cả hai im lặng:**

- **Docstring KHÔNG tới model.** `tools/registry.py` dựng schema từ chữ ký và phần dưới `Args:`. Một
  lời dặn quan trọng viết trong thân docstring sẽ **không bao giờ** đến model
- **Tham số không có default là tham số BẮT BUỘC trong schema.** Muốn model được phép bỏ trống một
  trường thì nó phải có default, không chỉ cần kiểu `| None`

### `doi_chieu.py`: một thuật toán có thể sai IM LẶNG

Nó khớp sổ tool call với transcript để biết **agent nào** gọi mỗi lời gọi. Phải khớp chứ không phải truyền
thẳng id, vì `Registry` dùng chung cho cả run.

Tách thành hàm thuần, không đọc file, không gọi mạng, vì **chỗ chứng minh nó không sai là 33 phép
kiểm chứ không phải một run thật 9 usd**.

### `judge.py`: context sạch, và nó KHÔNG phải nguồn sự thật

Một lượt model mới chỉ thấy finding cộng cặp request và response **thô lấy từ kho**, không thấy
transcript, không thấy lập luận trung gian, không thấy finding nào khác. Câu hỏi duy nhất: *bằng
chứng này có đỡ được kết luận này không.*

**Kết quả của nó mang nhãn `model_tu_khai`**, khác `tools/replay.py` mang `may_do`. Đừng trộn hai
con số đó.

### `backends/sdk_options.py`: ba bẫy im lặng, và cả ba đã sập thật

| bẫy | triệu chứng |
|---|---|
| Chi phí đọc từ `.usage` thay vì `ResultMessage.model_usage` và `total_cost_usd` | `usage` **bỏ qua subagent**, nên chi phí báo thiếu mà không ai thấy |
| `model` để `None` cho chuyên gia | subagent chạy bằng **mặc định của SDK**, nên phép so trộn hai model |
| `tools` hay `disallowedTools` để `None` | thừa hưởng mặc định của SDK, nên bề mặt tool không còn là thứ bạn khai |

Cộng một bẫy nữa ở tầng trên: **`allowed_tools` phải có `Agent`.** Tắt hết built-in là tắt luôn tool
`Agent`, và subagent **im lặng không chạy**.

Và hai biến môi trường: `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS=4` cùng
`CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH=2`. Mặc định 20 subagent song song làm nhiễu số đo **và phá
phép đối chứng**, vì agent này ghi dữ liệu làm đổi thứ agent kia thấy.

### `backends/scripted.py`: 118 dòng, và nó là lý do cả bộ phép kiểm chạy được

Phát lại một dãy tool call viết sẵn, **không gọi model nào**. Với nó, phần khó của hệ thống, gồm
điều phối tool, ghi bằng chứng, đánh dấu độ phủ, kiểm finding, cưỡng chế ngân sách và xử lý lỗi, đều
test được bằng pytest **không cần mạng và không tốn hạn mức**.

**Đây là file bạn nên dùng nhiều nhất khi cải thiện khối khác.**

## Bất biến

1. **`backends/` là biên giới duy nhất với LLM.** Một `import anthropic` hay `import claude_agent_sdk`
   ở ngoài gói đó là một chỗ rò
2. **Chi phí lấy từ `model_usage` và `total_cost_usd`**, không từ `.usage`
3. **Ghi hiện vật ngay sau mỗi finding**, không đợi cuối run
4. **`finally` của runner phải chạy**, nên không bọc run trong `timeout` và không dùng `nohup`
5. **Kết quả judge không được trộn với kết quả replay**: một cái `model_tu_khai`, một cái `may_do`

## Chỗ đã sập thật

| chuyện | hậu quả |
|---|---|
| Mở kho SQLite ở thread này, SDK gọi tool ở thread khác | run thật đầu tiên chết ngay lời gọi tool đầu với `ProgrammingError`. Backend `scripted` gọi tool trên **chính** thread đó nên `make check-run` xanh suốt mà không bắt được |
| `submit` đọc `_by_key.get` rồi `setdefault` cách nhau một đoạn | hai chuyên gia nộp cùng khoá cùng lúc đều thấy khoá chưa có, nên `findings_duplicate` đếm thiếu. Đã thêm `RLock` |
| `runner` có **0** câu in trong lúc chạy | một run 35 tới 50 phút và terminal **trắng hoàn toàn**, nên không phân biệt được run khoẻ với run treo |
| Bọc run trong `timeout` | `run.json` đứng ở `dang_chay` mãi mãi, cộng container sống 47 phút và hai mạng docker mồ côi |
| Chạy run bằng `nohup` hay `setsid` | tiến trình bị giết khi lời gọi shell kết thúc. Triệu chứng trông như **bug của backend**, và đã mất hai lượt chạy vì chuyện này |

## Chỗ còn hở

1. **`backends/litellm.py` chưa chạy thật lần nào, kể cả `litellm_coord`.** Mọi phép kiểm bơm một
   `completion` giả, nên đường tích hợp thật là chỗ chưa ai đi. Dấu hiệu sẽ thấy: một lượt
   `--backend litellm` hoặc `--backend litellm_coord` ném ở **tầng litellm** chứ không phải ở vòng
   lặp. `litellm_coord` cộng thêm một chỗ chưa thử bằng model thật: agent gốc có gõ đúng tên
   chuyên gia vào `enum` của tool `giao_viec` hay không, và sub-loop chuyên gia có đọc đúng context
   hẹp của nó hay không
2. **Không có cơ chế cắt khi agent đứng yên**, chỉ có thiết bị **đo** nó,
   `Usage.khoang_lang_lon_nhat`
3. **Không giới hạn tổng số agent**, chỉ giới hạn song song và độ sâu
4. **Judge kiểm lần đọc lại CÓ THẬT, không kiểm nó ĐÚNG**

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


```bash
make check-run     # end-to-end trên lab thật, hai pha. CẦN Docker
```

**Vòng làm việc đúng cho khối này:** sửa, chạy `make check-run`, rồi một lượt `--backend scripted`
trên lab thật. Chỉ sau khi cả hai xanh thì mới chạy `agent_sdk`, vì mỗi lượt đó tốn hạn mức.

`agent/` và `backends/` **nằm trong phạm vi vân tay mã**, nên sửa chúng làm mọi run trước đó không
so được với run sau. **`scripts/dong_bang_code.py` KHÔNG đi kèm bản phát hành này**, nó là script đo đạc của nhóm phát triển. Thứ bạn làm được thay nó: đọc `code_sha256` trong `run.json` của hai lượt chạy rồi so bằng mắt. Hai giá trị khác nhau nghĩa là hai lượt **không so được với nhau**.
