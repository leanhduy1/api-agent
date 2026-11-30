# Khối `prompts/` và `skills/`: 67 file dữ liệu, 0 dòng Python

Tài liệu cho người **nhận khối này để cải thiện**. Đặc điểm: nó không có code, nên không có phép
kiểm nào chứng minh một thay đổi ở đây là **tốt**. Thứ duy nhất chứng minh được là một lượt đo, và
mỗi lượt đo tốn hạn mức. Nên đây là khối mà **một thay đổi sai đắt nhất**.

Phần cơ bản về *cách thêm* nằm ở `docs/MO_RONG_SKILL.md`. File này nói *hiện đang có gì và vì sao*.

## Trách nhiệm

**`prompts/`:** **25** file khối prompt, 20 cấu hình lắp chúng, và bảng phân việc cho chuyên gia.

**`skills/`:** 15 skill theo lớp lỗ hổng, cộng 4 skill framework.

## Hiện đang có gì

### 25 file khối, chia ba nhóm

| nhóm | khối |
|---|---|
| **nền**, gần như mọi cấu hình đều có | `role`, `scope`, `method`, `evidence`, `identity`, `budget` |
| **phương pháp luận**, là thứ đồ án đo | `spec_reasoning`, `resource_graph`, `differential_testing`, `response_misreading`, `closure`, `finding_granularity`, `severity`, `coordination` (và biến thể `coordination_litellm` cho backend `litellm_coord`, thêm 30/11/2026), `reporting`, `budget_discipline` |
| **thí nghiệm**, đặt trong thư mục riêng | `v2/` 2 khối, `v3/` 2 khối, `v5/` 2 khối |

Cộng `no_tools_notice.md` và `reference_lookup.md` cho hai cấu hình đặc biệt.

*(Sửa 12/10/2026: bản trước đếm "22 khối". Đếm bằng `find prompts/blocks -name '*.md' | wc -l` ra
**25**: 18 ở gốc cộng 7 trong `v2/` tới `v5/`. Con số 22 là số khối mà `full.json` lắp, không phải
số file.)*

### 20 cấu hình, và chúng có một hình dạng

| cấu hình | là gì |
|---|---|
| `full.json` | **mốc.** Mọi cấu hình khác đem so với nó |
| `minimal.json`, `no_tools.json`, `no_skills.json` | đầu dưới của thang |
| `no_<ten>.json`, 11 cái | `full` **trừ đúng một khối**. Đây là thang ablation |
| `full_v2` tới `full_v5` | `full` **cộng** một nhóm khối thí nghiệm |

**Luật của hình dạng này: một cấu hình khác `full` đúng MỘT thứ.** Hai cấu hình khác nhau hai thứ
thì hiệu số giữa chúng không quy về đâu được.

### 15 skill, phân cho 4 chuyên gia

Mỗi skill thuộc **đúng một** chuyên gia trong `prompts/experts.json`, và tập của các chuyên gia phải
**phủ kín và không chồng** tập của cấu hình. Có phép kiểm khoá điều đó, vì một skill không thuộc
chuyên gia nào là một **lớp lỗ hổng không ai được giao**, và triệu chứng là lớp đó im lặng chứ không phải báo
lỗi.

Chuyên gia khác nhau **đúng ở tập skill**, không ở khối prompt: `tools/prompt.load_expert` lấy khối
từ chính cấu hình đang chạy rồi bỏ khối điều phối (`coordination` hoặc `coordination_litellm`, so
bằng `startswith` chứ đúng chữ). Khai lại khối ở `experts.json` sẽ lệch khi cấu hình đổi, và lúc đó
chuyên gia chạy bằng luật cũ **mà không gì báo**.

### 4 skill framework, và chúng chỉ được khai sau khi ĐO

`django_drf`, `flask_connexion`, `go_gorilla`, `spring_boot`. Chúng vào theo `frameworks` của
`configs/<app>.yaml`.

**Đã đo được một lần rằng khai theo tên framework là sai:** một skill framework viết dựa trên **một**
app, rồi đo lại trên một app thứ hai cùng framework cho ba kết quả. Ba khẳng định của bản đầu hoá ra
là đặc tính của **app thứ nhất**, không phải của framework: ba dòng header CORS, khuôn lỗi RFC 7807,
và mã trả về cho form-urlencoded. Chúng đã bị hạ cấp xuống mục "chỉ đúng ở một app".

Cùng lượt đo đó tìm ra **một dấu mạnh hơn mọi dấu cũ**, bộ ba header chống cache, đo được y hệt trên
cả hai app dù hai cấu hình không có gì giống nhau. Và **một cái bẫy đọc sai response**: trên endpoint
công khai không token, bốn request rất khác nhau cho **bốn câu trả lời giống hệt nhau**, vì một cú
forward nội bộ bị chuỗi filter chặn.

## Cách tiếp cận: không nạp động, và đó là một lần cố ý đi khác Strix

Strix có `load_skill` cho model tự nạp thêm skill trong lúc chạy. Ở đây **không có**, vì nạp động
làm prompt phụ thuộc lựa chọn của model, và lúc đó một golden file của prompt mất nghĩa: hai lượt
chạy cùng cấu hình có thể nhận hai prompt khác nhau.

Đánh đổi: agent không tự tìm được skill cho một thứ nó gặp giữa đường. Đổi lại, prompt của một cấu
hình là **tất định**, nên hiệu số giữa hai cấu hình quy về đúng chỗ khác nhau.

## Bất biến

1. **Một cấu hình khác `full` đúng một thứ.** Và **đừng sửa `full`**, vì nó là mốc so: sửa mốc làm
   mọi con số đã đo không so được với con số sau
2. **Tập skill của chuyên gia phủ kín và không chồng** tập của cấu hình
3. **Prompt là tất định** với một cấu hình cho trước
4. **Skill framework chỉ khai sau khi đo trên chính app đó**
5. **Không dặn agent phải nộp cái gì.** Dặn lớp lỗ hổng là chỉnh theo bộ chấm chứ không phải theo mục tiêu

## Hai chuyện đã đo được, và chúng nên đổi kỳ vọng của bạn

**Một: gỡ một khối thường KHÔNG đổi được gì.** Đo trên 12 cấu hình, `so_khop` bằng nhau ở **11 trên
12** ô. Chỉ một khối khi gỡ làm nó tụt. Và cấu hình `full` **không đứng đầu cột nào** trong tám cột
đo: nó chỉ đồng hạng ở `so_khop` cùng 10 ô khác, và thua ở cả bảy cột còn lại.

Nên đừng kỳ vọng một khối mới nâng được số. Khả năng cao hơn là nó không đổi gì, và khả năng thật là
nó **đổi chỗ khác**.

**Hai: một khối có thể làm hỏng chỗ khác, và đã xảy ra hai lần.**

| khối | định làm gì | thật ra làm gì |
|---|---|---|
| `v2` | nâng một dòng từ 0/6 lên 3/6, và nó làm được | **mất** một dòng khác từ 3/6 xuống 0/6. Nên hiệu số tổng `+0,17` của nó là **cộng bốn trừ ba** |
| `v3/chon_lop` | dạy agent chọn lớp đúng | đưa đúng hai dòng đáp án mà nó mô tả lên 6/6, tức nó **nhồi đáp án**. Đã rút |
| `v5/ranh_gioi_harness` | mở một đường mà agent chưa bao giờ thử | làm một dòng khác **tụt từ 6/6 phán quyết xuống 2/6**, vì nó dạy agent **nhận ra** giới hạn của thiết bị đo, rồi agent dùng nhận thức đó để **giải thích vì sao không chứng minh được** thay vì tìm đường hợp lệ còn lại |

Dòng cuối là chỗ đáng đọc kỹ nhất của cả tài liệu này. Agent trong lượt đó đo **tốt hơn** mốc, nó
dựng **bốn** cặp đối chứng. Nó không thiếu bằng chứng, nó thiếu **một trường để điền bằng chứng
vào**, và khối prompt dạy nó nói ra chuyện đó thay vì đi tiếp.

**Hệ quả cho cách bạn đọc một thay đổi: đọc THEO DÒNG, không chỉ đọc tổng.** Một hiệu số tổng bằng 0
có thể là cộng ba trừ ba.

## Chỗ còn hở

1. **Không có phép kiểm nào chứng minh một thay đổi ở đây là tốt.** Thứ duy nhất chứng minh được là
   một lượt đo, và bảng công suất nói: hiệu số 0,67 cần **11 lượt mỗi nhóm**, hiệu số 0,17 cần
   **165**. Nên phần lớn thay đổi ở khối này **không chứng minh được** trong ngân sách thật
2. **Độ dài prompt là một biến chưa ai tách.** Một cấu hình dài hơn `full` 30 phần trăm thì bạn đang
   đo cả độ dài lẫn nội dung
3. **`no_tools_notice.md` chỉ dùng cho một cấu hình**, nên nó gần như không được đọc lại
4. **Bốn lớp lỗ hổng có skill mà không có cửa gác ở `tools/finding.py`**, nên `phan_quyet` của chúng
   là lời khai. Skill của chúng đang dạy một việc mà harness không kiểm được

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
python -m agent run --spec <...> --config <...> --backend scripted --script <...> --out runs/thu
```

Lượt `scripted` kiểm prompt **lắp đúng** và skill **nạp đúng**, 0 usd. Nó **không** kiểm được nội
dung tốt hay không, và không có lệnh nào kiểm được chuyện đó.

Bộ phép kiểm của cây nguồn có 44 phép khoá **hình thức**: khối tồn tại, cấu hình hợp lệ, skill phân
đủ và **phủ kín không chồng**, golden file của prompt khớp. Chúng không đi kèm bản phát hành.

**Sau đó thì chỉ còn một đường: đo.** Và trước khi đo, ghi trước dự đoán của bạn kèm **cả tầng thước
cả nhóm đối chứng**. Lý do đã đo: một dự đoán chỉ nêu "không dòng nào mất" được chấm là đúng bằng
cách đổi nhóm đối chứng **sau khi thấy số**, và nó vỡ ngay ở tầng rộng nhất khi đọc theo đúng chữ.
