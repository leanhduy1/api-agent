# Khối `proxy/` và `sandbox/`: 8 file, 2.127 dòng. Chokepoint và cách ly

Tài liệu cho người **nhận khối này để cải thiện**. Đây là khối **dễ làm vỡ chốt thiết kế nhất**, vì
một thay đổi ở đây có thể làm một request đi tới mục tiêu mà không để lại dấu, và triệu chứng là
**im lặng**.

## Trách nhiệm

**`proxy/`:** mọi traffic đi ra đều qua đây, luật cho phép hay chặn, và **ghi kho bằng chứng**.

**`sandbox/`:** container của agent, mạng cách ly, CA cert, và chạy lệnh shell của agent **bên
trong** container chứ không phải trên máy bạn.

## Từng file

| file | dòng | làm gì | phép kiểm |
|---|---|---|---|
| `proxy/store.py` | 547 | Kho bằng chứng, một SQLite cho mỗi run | `test_proxy_store.py` 20, `test_bang_chung_treo.py` 23 |
| `proxy/supervisor.py` | 398 | Dựng và hạ `mitmdump` cho một run | `test_proxy_supervisor.py` 22 |
| `proxy/policy.py` | 373 | **Luật**, viết thuần Python | `test_proxy_policy.py` **47** |
| `proxy/addon.py` | 357 | Addon mitmproxy. **Mỏng có chủ ý**, chỉ nối dây | trong `test_bang_chung_treo.py` |
| `sandbox/supervisor.py` | 452 | Dựng, hạ container, chạy shell bên trong | `test_sandbox_supervisor.py` 40 |
| `sandbox/Dockerfile` | | ảnh của agent | `make check-sandbox` |
| `sandbox/certs/` | | CA cert của mitmproxy | `make proxy-ca` |

Cộng `test_sigterm_va_don_sandbox.py` 14 phép cho đường dọn tài nguyên.

## Cách tiếp cận: hai tầng, và lý do chia

**Luật tách khỏi addon**, `policy.py` tách khỏi `addon.py`, vì hai lý do:

1. Test được bằng pytest trong **vài mili giây**, không cần chạy mitmproxy. Đó là lý do
   `test_proxy_policy.py` có **47 phép** trong khi addon gần như không có phép riêng
2. **Cùng một luật dùng được cho cả addon lẫn phần kiểm sau run**, nên không có chuyện hai nơi hiểu
   luật khác nhau

`supervisor.py` chia cùng kiểu: phần **thuần** dựng dòng lệnh và biến môi trường thì test bằng
pytest, phần **chạy thật** thì không.

**Hệ quả cho bạn:** muốn đổi một luật thì sửa `policy.py` và viết phép kiểm ở đó. Sửa trong
`addon.py` là đặt luật vào chỗ không test được.

## Kho bằng chứng: ba bảng

```
requests(id, ts, method, url, host, port, path, identity,
         headers, body, source, tier, blocked, block_reason)
responses(id, request_id, ...)
ket_cuc(request_id, loai, chi_tiet, ...)      -- thêm 12/10/2026
```

**Vì sao nó ở proxy chứ không phải ở `tools/http.py`:** agent gửi bằng tool hay gửi bằng `curl` trong shell đều
rơi vào **cùng một log với cùng một dãy id**, nên câu hỏi *"request này đi đường nào"* biến mất. Nếu
bạn chuyển việc ghi sang tool thì mọi request qua shell thành vô hình.

**Ba cột đáng hiểu trước khi sửa:**

| cột | nghĩa |
|---|---|
| `source` | `tool` hay `shell`. Đây là thứ cho phép đếm chokepoint |
| `tier` | bậc của host: mục tiêu, hay tham khảo ngoài allowlist. Request bậc tham khảo **không dùng được làm bằng chứng** |
| `blocked`, `block_reason` | request bị chính sách chặn. Chúng **vẫn được ghi**, vì một lần chặn là dữ kiện |

**Bảng `ket_cuc` dành cho lần gửi KHÔNG có response.** Trước khi có nó, ba nguyên nhân rất khác
nhau trông giống hệt: mục tiêu treo, proxy chết, tiến trình bị giết. Nó mới, và nó là chỗ đáng đọc
kỹ nhất của khối này, xem mục "chỗ đã sập".

### Ba `PRAGMA` không được bỏ

| pragma | vì sao |
|---|---|
| `foreign_keys = ON` | SQLite **mặc định tắt**. Không bật thì một response trỏ tới request không tồn tại vẫn ghi được, và bằng chứng mất giá trị |
| `journal_mode = WAL` | cho tiến trình agent đọc trong khi mitmdump đang ghi. Không có nó, model nộp finding đúng lúc proxy commit sẽ nhận `database is locked` và một finding **hợp lệ** bị đánh trượt |
| `busy_timeout = 5000` | cùng lý do |

**Và phải gộp WAL vào file chính trước khi đóng.** Thiếu bước đó thì một thư mục run được chép đi
nơi khác sẽ mất vài dòng cuối.

## Cách ly: mạng `--internal`, không phải iptables

`sandbox/supervisor.py` dựng container gắn vào một mạng docker `--internal`, nên nó **không có
default route**. Cộng `--cap-drop=ALL`.

**Vấn đề nó chữa:** tool `Bash` của SDK chạy trong môi trường của tiến trình gọi SDK, tức **trên máy
bạn**. Plan thì mô tả một sandbox có `NET_ADMIN`. Hai câu đó ghép lại ngầm giả định `Bash` chạy
trong sandbox, và **nó không**.

**Đánh đổi đã khai, và bạn nên biết trước khi đổi cách:** mạnh hơn iptables ở chỗ giữ được
`--cap-drop=ALL`, **kém hơn** ở chỗ một lần lách hỏng **im lặng** và không vào kho bằng chứng. Nên
bạn biết agent không lách được, mà **không biết nó có thử**.

## Bất biến: làm vỡ một trong bốn câu này là làm vỡ tool

1. **Không có đường nào gửi request tới mục tiêu mà không qua proxy.** Và không đường nào ghi một
   dòng kho mà không gửi request thật
2. **Allowlist rút từ mảng `servers` của CHÍNH đặc tả đang nạp**, không từ một danh sách gõ tay.
   Đây là chỗ cưỡng chế phạm vi kiểm thử bằng code
3. **Host ngoài allowlist chỉ đọc được bằng `GET`, `HEAD`, `OPTIONS`, không kèm thân request**, và
   response của chúng **không dùng được làm bằng chứng**
4. **Request bị chặn vẫn được ghi.** Một lần chặn là dữ kiện, không phải chuyện bỏ đi

## Chỗ đã sập thật, đừng dẫm lại

| chuyện | hậu quả |
|---|---|
| Chép cách dò sẵn sàng của Strix sang | request dò thành **dòng số 1** của kho bằng chứng và đẩy lệch **mọi** `request_id`. Proxy ở đây đồng thời là bộ ghi bằng chứng, của Strix thì không |
| Nhãn kết cục phân `timeout` với `loi` bằng **chữ** của `flow.error` | **nhãn đảo.** mitmproxy không phát chuỗi nào chứa `timeout` cho ca mục tiêu ngừng trả lời, vì trần thời gian nằm ở client của agent nên proxy chỉ thấy `"Client disconnected."`. Còn `"[Errno 110] Connection timed out"` là lỗi **mở** kết nối, tức một sự cố hạ tầng, lại là thứ duy nhất mở được cửa bằng chứng |
| Ba phép kiểm hook dùng flow **giả** với thông điệp tự gõ | cả ba xanh trên một hình dạng mà đường thật **không bao giờ sinh ra** |
| Container mục tiêu của lượt bị cắt sống tiếp | giữ cổng, nên bộ kiểm setup không chạy được cho tới khi dọn tay. Đo được một lần: container sống **47 phút** |

**Bài học của hai dòng giữa:** khi phân loại một sự cố, **đo** thay vì **đọc chữ**. Nhãn hiện tại
hỏi *"bắt tay TCP đã xong chưa"* qua `flow.server_conn.timestamp_tcp_setup`, vì xong nghĩa là
request **đã tới** mục tiêu. Chiều an toàn là `loi`, vì `timeout` là nhãn **mở cửa** cho căn cứ.

## Chỗ còn hở

1. **Addon không phân biệt được ba lớp treo:** mục tiêu nghẽn, mạng docker nghẽn, proxy nghẽn. Cả
   ba vào cùng nhãn `timeout`. Cặp đối chứng là thứ bù cho chỗ đó chứ không xoá nó
2. **Một lần lách cách ly hỏng im lặng**, xem đánh đổi ở trên
3. **Thân response của mục tiêu vào context model ở dạng trần**, không bọc, không gắn dấu nguồn.
   `tools/noi_dung_ngoai.py` bọc **kết quả tool**, không bọc thân bên trong nó
4. **`ket_cuc` chưa được cassette chép lại**, nên một finding dựa trên lần treo **không phát lại
   được** bằng cassette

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
make check-proxy           # chokepoint và phép đếm request. CẦN Docker
make check-sandbox         # cách ly container. CẦN Docker
make proxy-ca              # cài lại CA cert nếu HTTPS hỏng trong container
make don-sandbox           # dọn container và mạng mồ côi
```

Bốn lệnh trên **có thật** trong `Makefile` của bản phát hành.

`make check-proxy` là phép kiểm quan trọng nhất của khối này: nó khẳng định **số request tool nhận
được khớp số dòng trong SQLite**, tức chokepoint còn nguyên. Một thay đổi làm phép đẳng thức đó đỏ
là một thay đổi làm vỡ bất biến 1.

Hai phép kiểm cần Docker ghi chứng nhận vào `docs/chung_nhan_docker.json`, và vòng kiểm đơn vị
của cây nguồn sẽ **đỏ**
cho tới khi bạn chạy lại chúng sau khi sửa file trong khối này. Đó là cơ chế làm đúng việc, không
phải bug.
