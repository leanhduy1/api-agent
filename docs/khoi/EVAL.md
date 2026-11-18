# Khối `eval/`: 32 file, 7.181 dòng. Đo đạc, và nó là khối DUY NHẤT được đọc đáp án

Tài liệu cho người **nhận khối này để cải thiện**. Đặc điểm: nó không ảnh hưởng hành vi agent, nên
sửa nó **không** làm mọi run cũ mất giá trị. Đổi lại, một lỗi ở đây làm **mọi con số** sai mà
chương trình vẫn chạy bình thường.

## Trách nhiệm

Chấm finding với đáp án, tính độ phủ, chạy ma trận lặp, phát lại cassette, tái hiện PoC.

**Đây là khối duy nhất được `import` đáp án.** `agent/`, `tools/`, `backends/`, `proxy/`, `sandbox/`
thì không, và có một phép kiểm khoá chiều đó. Nếu bạn cần một thứ ở đây mà đường sản phẩm cũng cần,
**đừng** import ngược: hoặc chép tiêu chí, hoặc đưa nó vào một module trung lập.

**Một chuyện phải biết:** `eval/` **không bỏ được** dù trông như đồ đo. `agent/record.py` gọi
`eval.do_phu.dung_ma_tran` ở cuối mỗi run để dựng ma trận độ phủ.

## Từng file chính

| file | dòng | làm gì | phép kiểm |
|---|---|---|---|
| `ma_tran.py` | **1421** | Chạy cấu hình × app × lần lặp, chấm, gộp, xuất bảng | `test_ma_tran.py` **80** |
| `cham.py` | **1349** | **Bộ chấm.** Join finding với đáp án theo khoá | `test_cham.py` 57 |
| `do_phu.py` | 448 | Ma trận độ phủ, tính từ đặc tả cộng kho bằng chứng | `test_do_phu.py` 22 |
| `tai_hien.py` | 405 | Chạy lại `poc/<id>.sh` **bằng máy** và đối chiếu | `test_tai_hien.py` 20 |
| `cassette.py` | 175 | Phát lại một lời gọi tool **thật**, offline, 0 hạn mức | `test_cassette.py` 8 |
| `khoa_duoc.py` | 117 | Khoá join có **biểu diễn được** một dòng đáp án hay không | `test_soat_khoa_dap_an.py` |

Cộng `chan_doan.py`, `doc_claim.py`, `doi_chieu_so.py`, `bo_do.py`, `muc8.py`, `thuoc_dong.py`,
`dung_cho.py` và thư mục `scripts/` chứa kịch bản cho backend `scripted`.

## Cách tiếp cận: bộ chấm là một phép JOIN, không phải một bộ phán quyết

Finding mang khoá `(vuln_class, operation_key, parameter)`, đáp án ghi **cùng khoá**, và chấm là một
phép join. Thiết kế đó cố ý đơn giản, vì mọi thứ phức tạp hơn đều mở đường cho việc chấm theo cảm
tính.

`MucCham` trả **20 trường**, và lý do nhiều như vậy là **không có một con số duy nhất nào đúng**:

| nhóm trường | trả lời câu gì |
|---|---|
| `so_khop` | finding join được với một dòng đáp án |
| `so_khop_phan_quyet` | cộng điều kiện `verdict == "phan_quyet"` |
| `so_khop_phan_quyet_co_can_cu` | cộng điều kiện căn cứ thuộc tập **đo được** |
| `so_khop_phan_quyet_co_doi_chung` | cộng điều kiện có cặp đối chứng |
| `ngoai_dap_an` | finding không join được với dòng nào |
| `mau_so` và `mau_so_khoa_duoc` | **hai** mẫu số, xem dưới |

**Hai mẫu số, và đây là chỗ cần hiểu nhất của khối:** khoá join giả định mỗi lỗ hổng **thuộc một
operation**. Đo được **7 trên 43** dòng đáp án không thoả giả định ấy, vì lỗ hổng của chúng là một
**thuộc tính của app** đang mặc khoá của một operation. Nên bộ chấm báo thêm `mau_so_khoa_duoc`, chỉ
gồm những dòng mà khoá **biểu diễn được**. `eval/khoa_duoc.py` là một nguồn duy nhất cho tiêu chí
đó, và cả hai bên dùng nó.

**`eval/khoa_duoc.py` là một bộ TRIAGE, không phải bộ phán quyết.** Nó đọc chữ trong `notes`, và chữ
không quyết định được hình dạng của một lỗ hổng. Lượt rà đầu tiên tự chứng minh điều đó: nó gắn cờ
một dòng vì notes có cụm "mọi endpoint", mà đọc ra thì câu đó là **đối chứng** chứng minh lỗ hổng
chỉ thuộc một view. Nên có một danh sách `DA_SOAT` giữ kết luận của người đọc kèm lý do trích được.

### `do_phu.py`: ô được đánh dấu bởi REQUEST THẬT

Ma trận operation × tham số × lớp phép thử. Ô được đánh dấu khi kho bằng chứng có request thật,
**không** khi model tự khai. Đó là mục kiểm chứng 4 của plan: số operation trong ma trận phải bằng
số operation đếm được từ file đặc tả.

### `ma_tran.py`: chấm NGAY TRONG vòng lặp, và đó là một ràng buộc vận hành

Nó chấm từng lần lặp ngay sau khi lần đó xong, chứ không phải gom lại cuối. Hệ quả: **trong lúc một ma trận
đang bay, đừng sửa `eval/cham.py` hay `targets/*/ground_truth.json`**, vì các ô sau sẽ được chấm
bằng tiêu chí khác các ô trước.

Hai phép canh của nó, cả hai **khai vào bảng chứ không phải chặn**:

- **`code_sha256`**: mọi lần chạy của một ô phải cùng một bản mã
- **`gt_sha256`**: mọi lần chạy của một ô phải chấm trên cùng một file đáp án

Chọn khai chứ không phải chặn vì một ma trận đã chạy 20 giờ thì chặn ở ô 30 là phá cả lượt đo.

**`--tiep-tuc` chỉ bỏ qua lần đã `done`.** Một thư mục `lan-N` ở trạng thái `error` sẽ được chạy
lại, nhưng nếu nó còn hiện vật thì bạn phải xoá nó trước.

### `cassette.py`: hẹp hơn chữ "message trace", và nó nói rõ chỗ hẹp

Phát lại một lời gọi tool thật của model, offline. Dùng để test những chỗ mà **model giả quá sạch**:
model trả JSON hỏng, gọi tool với kiểu sai, hay bỏ giữa chừng.

### `tai_hien.py` khác `tools/replay.py` thế nào

| | `tools/replay.py` | `eval/tai_hien.py` |
|---|---|---|
| gửi qua | `HttpClient` của harness, tức **qua chokepoint** | `bash` chạy chính file `.sh` |
| đo gì | **quan hệ** giữa hai response | đúng **artifact** mà plan gọi tên |
| nhãn | `may_do` | mục kiểm chứng 11 |

Hai cái không thay nhau được. Replay chứng minh khác biệt còn đó, `tai_hien` chứng minh **file PoC
giao cho người khác thì chạy được**.

## Bất biến

1. **Chấm là một phép JOIN trên khoá.** Thêm một luật "thông minh" vào đây là mở đường cho chấm
   theo cảm tính
2. **Hai mẫu số phải cùng được báo.** Báo một mẫu số là che chỗ khoá join không biểu diễn được
3. **Ô độ phủ đánh dấu bởi request thật**, không bởi lời khai
4. **`eval/` đọc đáp án, mọi khối khác thì không.** Chiều này một chiều
5. **Không sửa tiêu chí chấm trong lúc một ma trận đang bay**

## Chỗ đã sập thật

| chuyện | hậu quả |
|---|---|
| `GT` và `SPEC` là **hằng số** trỏ vào một app | khi thêm nhóm run của app khác, bộ chấm chấm chúng bằng đáp án của app cũ. **Hỏng im lặng**: cùng một `findings.json` cho `so_khop` **9** với đáp án đúng và **0** với đáp án sai, vì join không khớp thì mọi cột ra 0 chứ không phải ném |
| Cờ dòng lệnh nhận bởi `argparse` mà **không truyền xuống** hàm chạy | ma trận chạy trên bản sai với **0 lần hỏng** và in một bảng trông hoàn toàn bình thường. Lộ ra không phải vì phép kiểm nào mà vì tình cờ gõ một lệnh `curl` |
| `MotLan.run` lọc chỉ giữ giá trị **số** | `code_sha256` là chuỗi nên nó không bao giờ tới bảng, và cảnh báo "không cùng một bản mã" bật trên **mọi** ô kèm câu tự mâu thuẫn "0 vân tay khác nhau" |
| Một con số từ phép **tìm cụm từ** đọc như một phép đo | khai "22 trên 46 finding nhắc harness làm lý do", đếm lại cho đúng thì là **2 trên 17**, và nó sai theo chiều làm lập luận của người viết to hơn |
| Nối chữ vào hàng bảng Markdown **sau** dấu `|` cuối | nó thành ô thứ 6, bộ đọc `len(o) == 5` bỏ qua cả hàng, và hai mục biến mất khỏi bảng |

**Mẫu chung của năm dòng trên: khối này hỏng bằng cách IM LẶNG cho ra số 0 hoặc số sai**, chứ không phải bằng
cách ném. Nên khi sửa, câu hỏi đúng là *"nếu phép này sai thì nó ra số nào, và số đó trông có bình
thường không"*.

## Chỗ còn hở

1. **`eval/khoa_duoc.py` là phép tìm cụm từ, nên nó có âm tính giả.** Con số 7 là **sàn**, không
   phải một phép đếm. Nó bỏ sót những dòng mà giới hạn của khoá được diễn đạt bằng chữ khác
2. **Bộ chấm không phân biệt được hai dòng đáp án cùng khoá** nếu chúng khác nhau ở thứ khoá không
   mang
3. **`cassette.py` không chép bảng `ket_cuc`**, nên một finding dựa trên lần gửi treo không phát lại
   được
4. **`ra_lop.json` và `so_moc.json` ghim theo toàn bộ `runs/` trên đĩa**, nên thêm một run mới làm
   bản ghim lệch và vòng kiểm của cây nguồn đỏ. Chạy lại lệnh `--ghim` tương ứng là đủ, nhưng nó là một chỗ
   gây nhiễu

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
.venv/bin/python -m eval.ma_tran --app vampi --cau-hinh full --ban co_lo_hong \
  --so-lan 1 --backend scripted --script vampi=eval/scripts/<kich-ban>.json \
  --khong-dung-muc-tieu --ra runs/thu
```

Lượt đó **0 usd**, và nó là cách rẻ nhất kiểm đường chấm còn hoạt động. Chạy nó cho **cả ba** app
thì bắt được chuyện đường chấm hỏng với một app cụ thể. Hai đích `check-matran-3app` và `cham` nằm trong `Makefile` của **cây nguồn**, không trong
bản phát hành.

**Và một luật áp cho khối này:** mọi con số bạn đưa vào tài liệu phải **dựng lại được bằng một
lệnh**. Lý do đã đo: các con số vào tài liệu dưới dạng chữ, tính bằng một đoạn mã dùng một lần, đã
sinh ra hai chỗ hỏng thật, trong đó một con số là **nhãn của một phép tìm cụm từ** mà người viết đọc
như một phép đo.
